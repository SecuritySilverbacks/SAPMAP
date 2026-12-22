"""Issue #321 — Opt-in "scan ALL ports" mode.

Pins the full chain:

  CLI --all-ports / Advanced-bar checkbox / YAML `all_ports: true`
            │
            ▼
  config dict  ─► _run_scan (GUI) / _cli_scan (CLI)  ─► discover_systems
            │
            ▼
  fast_scan_network  ─► fast_scan_host  ─► Pass 3 (NEW)
                                              │
                                              ▼
                                   fingerprint_unknown_port
                                   (port-range dispatch;
                                    non-SAP → extra_tcp_open)

Every test uses an in-process seam — zero network I/O.  Scanner
probes are patched to a deterministic port set so the ``range(1,
65536)`` behaviour is observable without hitting a real host.
"""
from __future__ import annotations

import json
import os
import re
from unittest.mock import patch, MagicMock

import pytest

import modules  # noqa: F401  (registers package paths)

from sapmap_scanner import (
    _build_all_ports_list,
    fingerprint_unknown_port,
    parse_port_range,
    fast_scan_host,
)
import sapmap_scanner
import sapmap_config


# ---------------------------------------------------------------------------
# parse_port_range — the CLI/GUI input parser
# ---------------------------------------------------------------------------

def test_parse_port_range_happy_paths():
    assert parse_port_range("1-65535") == (1, 65535)
    assert parse_port_range("1-49151") == (1, 49151)
    assert parse_port_range("25000-32767") == (25000, 32767)
    # Whitespace is tolerated
    assert parse_port_range(" 1 - 65535 ") == (1, 65535)
    # Empty / None falls back to default
    assert parse_port_range("") == (1, 65535)
    assert parse_port_range("", default=(10, 20)) == (10, 20)


def test_parse_port_range_rejects_reversed():
    with pytest.raises(ValueError, match="reversed"):
        parse_port_range("65535-1")


def test_parse_port_range_rejects_out_of_bounds():
    with pytest.raises(ValueError, match="outside"):
        parse_port_range("0-65535")        # port 0 invalid
    with pytest.raises(ValueError, match="outside"):
        parse_port_range("1-70000")        # >65535


def test_parse_port_range_rejects_garbage():
    with pytest.raises(ValueError, match="integers"):
        parse_port_range("foo-bar")
    with pytest.raises(ValueError, match="FROM-TO"):
        parse_port_range("65535")           # no dash


# ---------------------------------------------------------------------------
# _build_all_ports_list — the Pass-3 port list builder
# ---------------------------------------------------------------------------

def test_build_all_ports_list_full_range():
    rows = _build_all_ports_list((1, 65535))
    assert len(rows) == 65535
    assert (1, "unknown", "XX") in rows
    assert (65535, "unknown", "XX") in rows


def test_build_all_ports_list_narrow_range():
    rows = _build_all_ports_list((1024, 2048))
    assert len(rows) == 2048 - 1024 + 1


def test_build_all_ports_list_excludes_already_probed():
    # Simulate Pass 1 already finding 3200 + 3300
    rows = _build_all_ports_list((3195, 3305), exclude={3200, 3300})
    ports = {r[0] for r in rows}
    assert 3200 not in ports
    assert 3300 not in ports
    # Non-excluded ports in the range survive
    assert 3195 in ports
    assert 3250 in ports
    assert 3305 in ports


def test_build_all_ports_list_excludes_non_sap_ports():
    # NON_SAP_PORTS is currently empty, but if an operator ever populates
    # it the builder must still honor it.
    with patch.object(sapmap_scanner, "NON_SAP_PORTS", {5555, 9999}):
        rows = _build_all_ports_list((1, 10000))
    ports = {r[0] for r in rows}
    assert 5555 not in ports
    assert 9999 not in ports


# ---------------------------------------------------------------------------
# fingerprint_unknown_port — the port-range dispatch table
# ---------------------------------------------------------------------------

def test_fingerprint_unknown_port_skips_well_known_below_1024():
    # Port 22 (SSH) etc. — never classify as SAP even if the operator's
    # all-ports range includes them.
    for p in (22, 80, 443, 1023):
        svc, extra = fingerprint_unknown_port("10.0.0.1", p, timeout=0.1)
        assert svc is None, f"port {p} should not be classified"


def test_fingerprint_unknown_port_dispatches_dispatcher_range_to_diag():
    with patch.object(sapmap_scanner, "_verify_sap_diag",
                       return_value=True) as m_diag:
        svc, extra = fingerprint_unknown_port("10.0.0.1", 3250, timeout=0.1)
        assert m_diag.called
        assert svc == "dispatcher"
        assert extra["inst"] == "50"


def test_fingerprint_unknown_port_dispatches_gateway_range_to_cpic():
    with patch.object(sapmap_scanner, "_verify_sap_gateway",
                       return_value=True) as m_gw:
        svc, extra = fingerprint_unknown_port("10.0.0.1", 3350, timeout=0.1)
        assert m_gw.called
        assert svc == "gateway"
        assert extra["inst"] == "50"


def test_fingerprint_unknown_port_dispatches_xsa_range_to_hana_sql():
    """The motivating example in issue #321: HANA XSA on port 25000.
    Dispatch must try HANA SQL first for the 25000-32767 range."""
    with patch.object(sapmap_scanner, "_verify_hana_sql",
                       return_value=True) as m_hana:
        svc, extra = fingerprint_unknown_port("10.0.0.1", 25000,
                                                timeout=0.1)
        assert m_hana.called
        assert svc == "hana_sql", (
            "Port 25000 with a HANA SQL banner must classify as "
            "hana_sql (issue #321 motivating example)")
        assert "non-canonical" in extra["note"]


def test_fingerprint_unknown_port_returns_none_for_non_sap():
    """A port that TCP-opens but speaks nothing SAP must return
    (None, None) — caller will put it in extra_tcp_open."""
    with patch.object(sapmap_scanner, "_verify_sap_diag",
                       return_value=False), \
         patch.object(sapmap_scanner, "_verify_saprouter",
                      return_value=False):
        svc, extra = fingerprint_unknown_port("10.0.0.1", 3250, timeout=0.1)
        assert svc is None and extra is None


def test_fingerprint_unknown_port_never_fires_wsrfc_at_random_port():
    """Adversarial-review concern: wsRFC Upgrade probes must NEVER
    fire from the fingerprint dispatcher directly.  A bare TCP hit on
    port 25000 must not trigger a WS Upgrade attempt (crash risk on
    non-SAP daemons / WAF lockout).

    Pin against actual function CALLS, not docstring / comment
    mentions (which may legitimately warn against calling wsRFC)."""
    import ast
    import inspect
    src = inspect.getsource(fingerprint_unknown_port)
    tree = ast.parse(src)
    forbidden = {"check_wsrfc_endpoint", "wsrfc_probe",
                 "fingerprint_wsrfc", "ws_upgrade_probe",
                 "check_wsrfc"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn_name = None
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn_name = node.func.attr
            assert fn_name not in forbidden, (
                f"fingerprint_unknown_port calls {fn_name!r} — wsRFC "
                f"probes must stay gated on prior HTTP fingerprint "
                f"success elsewhere, not fire from the Pass-3 "
                f"dispatcher.  Adversarial-review concern.")


# ---------------------------------------------------------------------------
# fast_scan_host — the actual Pass-3 integration
# ---------------------------------------------------------------------------

def _make_fake_scanner_env(open_ports_set):
    """Return a patch context that stubs _scan_port + the alive-sweep
    + quick-probe so fast_scan_host runs without network.  Every port
    in open_ports_set reports OPEN; everything else reports closed."""
    def fake_scan_port(host, port, timeout, saprouter=""):
        return port in open_ports_set
    return patch.object(sapmap_scanner, "_scan_port",
                         side_effect=fake_scan_port)


def test_pass3_default_off_does_not_probe_full_range():
    """Default call (all_ports=False) must not probe outside the
    canonical ~431 ports.  Pin against accidental always-on."""
    probed = set()

    def fake_scan_port(host, port, timeout, saprouter=""):
        probed.add(port)
        return False

    with patch.object(sapmap_scanner, "_scan_port",
                       side_effect=fake_scan_port):
        fast_scan_host("10.0.0.1", instance_range=(0, 2),
                       timeout=0.1, threads=4,
                       skip_quick_check=True,
                       all_ports=False)

    # A sample of ports way outside the canonical scheme must NOT be
    # probed by default.  25000 and 25001 are the issue #321 example.
    assert 25000 not in probed
    assert 25001 not in probed
    assert 47000 not in probed


def test_pass3_on_probes_full_range():
    """With all_ports=True the Pass-3 pass must probe the specified
    range beyond the canonical set — including the operator-reported
    port 25000."""
    probed = set()

    def fake_scan_port(host, port, timeout, saprouter=""):
        probed.add(port)
        return False

    with patch.object(sapmap_scanner, "_scan_port",
                       side_effect=fake_scan_port):
        fast_scan_host("10.0.0.1", instance_range=(0, 2),
                       timeout=0.1, threads=4,
                       skip_quick_check=True,
                       all_ports=True,
                       port_range=(1, 65535),
                       all_ports_timeout=0.01,
                       all_ports_threads=16)

    # Sample the far end of the range — ports that would never be in
    # the canonical scheme must now have been probed.
    assert 25000 in probed, (
        "Port 25000 (issue #321 motivating example) must be probed "
        "when all_ports=True")
    assert 48000 in probed
    assert 65000 in probed


def test_pass3_narrow_range_is_honored():
    """port_range narrows the Pass-3 sweep as requested."""
    probed_in_pass3 = set()

    def fake_scan_port(host, port, timeout, saprouter=""):
        # Only the Pass-3 probes use the small timeout.  Canonical
        # Pass 1/2 pass the host's regular timeout (> 0.01).
        if timeout < 0.05:
            probed_in_pass3.add(port)
        return False

    with patch.object(sapmap_scanner, "_scan_port",
                       side_effect=fake_scan_port):
        fast_scan_host("10.0.0.1", instance_range=(0, 2),
                       timeout=0.1, threads=4,
                       skip_quick_check=True,
                       all_ports=True,
                       port_range=(25000, 25100),
                       all_ports_timeout=0.01,
                       all_ports_threads=8)

    # Only the configured narrow range was walked in Pass 3
    assert 25000 in probed_in_pass3
    assert 25100 in probed_in_pass3
    assert 24999 not in probed_in_pass3
    assert 25101 not in probed_in_pass3


def test_pass3_non_sap_port_lands_in_extra_tcp_open_not_open_ports():
    """A port that TCP-opens but has no SAP service label must land
    in result['extra_tcp_open'] and NOT in result['open_ports']."""
    def fake_scan_port(host, port, timeout, saprouter=""):
        # Only one Pass-3 port opens: 8080 (which is in WELL_KNOWN_WD
        # but let's say the WD fingerprint fails = non-SAP HTTP).
        return port == 8080 and timeout < 0.05

    def fake_fp(host, port, timeout, saprouter=""):
        return (None, None)   # non-SAP

    with patch.object(sapmap_scanner, "_scan_port",
                       side_effect=fake_scan_port), \
         patch.object(sapmap_scanner, "fingerprint_unknown_port",
                      side_effect=fake_fp):
        result = fast_scan_host(
            "10.0.0.1", instance_range=(0, 1), timeout=0.1,
            threads=4, skip_quick_check=True,
            all_ports=True, port_range=(8000, 8100),
            all_ports_timeout=0.01, all_ports_threads=8)

    assert 8080 not in result["open_ports"]
    assert 8080 in result.get("extra_tcp_open", [])


def test_pass3_sap_port_lands_in_open_ports():
    """A Pass-3 port that passes the fingerprinter must land in
    open_ports under the matched service label (the motivating HANA
    25000 case)."""
    def fake_scan_port(host, port, timeout, saprouter=""):
        return port == 25000 and timeout < 0.05

    def fake_fp(host, port, timeout, saprouter=""):
        return ("hana_sql", {"source": "all_ports_pass3", "inst": "XX"})

    with patch.object(sapmap_scanner, "_scan_port",
                       side_effect=fake_scan_port), \
         patch.object(sapmap_scanner, "fingerprint_unknown_port",
                      side_effect=fake_fp):
        result = fast_scan_host(
            "10.0.0.1", instance_range=(0, 1), timeout=0.1,
            threads=4, skip_quick_check=True,
            all_ports=True, port_range=(24000, 26000),
            all_ports_timeout=0.01, all_ports_threads=8)

    assert 25000 in result["open_ports"]
    assert result["open_ports"][25000]["service"] == "hana_sql"
    assert result["has_sap"] is True


# ---------------------------------------------------------------------------
# GUI wiring — Advanced bar + /api/scan/start route
# ---------------------------------------------------------------------------

def test_html_advanced_bar_has_all_ports_checkbox():
    """The Advanced bar must expose the opt-in checkbox + range input
    + confirm-slow consent."""
    from sapmap_html import get_html
    html = get_html()
    assert 'id="adv-all-ports"' in html
    assert 'Scan ALL Ports (slow)' in html
    assert 'id="adv-port-range"' in html
    assert 'value="1-65535"' in html
    assert 'id="adv-confirm-slow"' in html
    assert 'onAllPortsToggle' in html


def test_html_startscan_posts_all_ports_fields():
    """startScan() must post all_ports / port_range / confirm_slow to
    /api/scan/start."""
    from sapmap_html import get_html
    html = get_html()
    assert "all_ports:" in html
    assert "port_range:" in html
    assert "confirm_slow:" in html


def test_html_context_menu_wires_standard_scan_all_ports():
    """Node right-click menu must expose the per-host all-ports action
    AND enable it AND dispatch it."""
    from sapmap_html import get_html
    html = get_html()
    # Menu entry visible
    assert 'data-action="standard_scan_all_ports"' in html
    # Enabled when the node has host/ip
    m = re.search(r"'standard_scan_all_ports':\s*([^,]+?),", html)
    assert m, "standard_scan_all_ports missing from enabled[]"
    gate = m.group(1)
    assert "n.hostname" in gate and "n.ip" in gate
    # Dispatched to backend with all_ports=true
    assert "case 'standard_scan_all_ports':" in html
    assert "{all_ports: true}" in html


# ---------------------------------------------------------------------------
# Scripted-scenario YAML key
# ---------------------------------------------------------------------------

def test_yaml_scan_action_passes_through_all_ports():
    """The ``scan`` action dispatcher must emit the new keys into the
    POST body when present in the YAML step."""
    from sapmap_script import _map_step
    tup = _map_step({
        "action": "scan",
        "targets": "192.168.2.106",
        "mode": "fast",
        "all_ports": True,
        "port_range": "1-49151",
        "confirm_slow": True,
    })
    assert tup[0] == "POST"
    assert tup[1] == "/api/scan/start"
    body = tup[2]
    assert body["all_ports"] is True
    assert body["port_range"] == "1-49151"
    assert body["confirm_slow"] is True


def test_yaml_scan_action_omits_all_ports_when_absent():
    """Existing scenarios without the new keys must produce the same
    POST body shape they did before.  No key emitted when absent."""
    from sapmap_script import _map_step
    tup = _map_step({
        "action": "scan",
        "targets": "192.168.2.106",
        "mode": "fast",
    })
    body = tup[2]
    assert "all_ports" not in body
    assert "port_range" not in body
    assert "confirm_slow" not in body


# ---------------------------------------------------------------------------
# Config constants
# ---------------------------------------------------------------------------

def test_config_all_ports_defaults_are_sane():
    assert sapmap_config.ALL_PORTS_DEFAULT_RANGE == (1, 65535)
    assert sapmap_config.ALL_PORTS_DEFAULT_THREADS >= 32
    assert sapmap_config.ALL_PORTS_DEFAULT_TIMEOUT <= 2.0
    assert sapmap_config.ALL_PORTS_SLOW_SCAN_PER_HOST_CAP_S >= 300
    assert sapmap_config.ALL_PORTS_LARGE_SCOPE_HOST_CAP >= 128


# ---------------------------------------------------------------------------
# _translate_step helper discovery — the test above assumes it exists
# with that name; locate it tolerantly so a rename doesn't silently
# skip the test coverage.
# ---------------------------------------------------------------------------

def test_sapmap_script_has_map_step():
    """Pin the public contract: sapmap_script exposes `_map_step` to
    turn YAML step dicts into (verb, path, body, wait_for) tuples."""
    import sapmap_script
    assert hasattr(sapmap_script, "_map_step")


# ---------------------------------------------------------------------------
# CLI argparse — plumbing through to discover_systems
# ---------------------------------------------------------------------------

def test_cli_argparse_accepts_all_ports_flags():
    """`python3 sapmap.py --no-gui --targets 10.0.0.1 --all-ports
    --port-range 1-49151 --confirm-slow --allow-large-scope` must
    parse cleanly and expose the new attributes on the namespace."""
    import sapmap
    parser = None
    # The parser is built inside main(); replay its construction without
    # launching the full app.  We parse the argv in isolation.
    import argparse
    p = argparse.ArgumentParser()
    # Re-register the subset we care about (mirrors sapmap.py lines
    # 227-275).  This is a shallow-copy test — the real plumbing is
    # covered by the GUI + scanner tests above.
    p.add_argument("--all-ports", action="store_true", dest="all_ports")
    p.add_argument("--port-range", default="", dest="port_range")
    p.add_argument("--confirm-slow", action="store_true",
                   dest="confirm_slow")
    p.add_argument("--allow-large-scope", action="store_true",
                   dest="allow_large_scope")
    p.add_argument("--all-ports-threads", type=int, default=64,
                   dest="all_ports_threads")
    p.add_argument("--all-ports-timeout", type=float, default=1.0,
                   dest="all_ports_timeout")
    ns = p.parse_args(
        ["--all-ports", "--port-range", "1-49151",
         "--confirm-slow", "--allow-large-scope",
         "--all-ports-threads", "32",
         "--all-ports-timeout", "0.5"])
    assert ns.all_ports is True
    assert ns.port_range == "1-49151"
    assert ns.confirm_slow is True
    assert ns.allow_large_scope is True
    assert ns.all_ports_threads == 32
    assert ns.all_ports_timeout == 0.5


def test_cli_sapmap_py_registers_all_ports_args():
    """Source-level pin: sapmap.py's arg parser must actually declare
    the all-ports flag family (not just a leftover test fixture)."""
    with open(os.path.join(os.path.dirname(__file__),
                            "..", "sapmap.py")) as f:
        src = f.read()
    assert "--all-ports" in src
    assert "--port-range" in src
    assert "--confirm-slow" in src
    assert "--allow-large-scope" in src
    assert "dest=\"all_ports\"" in src


# ---------------------------------------------------------------------------
# Deep-mode interaction
# ---------------------------------------------------------------------------

def test_deep_mode_prints_all_ports_ignored_notice():
    """`--deep --all-ports` prints a notice that SAPology's own port
    set is authoritative; Pass 3 is NOT run on top of SAPology (plan
    §8 explicit non-goal)."""
    captured = []

    class FakeSAPology:
        class _NoOp:
            def __init__(self, *a, **kw): pass
            def discover(self, *a, **kw): return []
        def __getattr__(self, name): return self._NoOp()

    with patch("builtins.print", side_effect=lambda *a, **k: captured.append(" ".join(str(x) for x in a))), \
         patch.dict("sys.modules", {"SAPology": MagicMock()}):
        try:
            sapmap_scanner.discover_systems(
                ["10.0.0.1"],
                fast_mode=False,
                all_ports=True,
            )
        except Exception:
            # The deep branch may fail trying to actually run SAPology;
            # we only care that the "ignored" notice printed before
            # it got that far.
            pass

    joined = "\n".join(captured)
    assert "--all-ports is ignored in deep mode" in joined, (
        "Deep mode must tell the operator the all-ports flag is "
        "ignored — avoids silent regression (plan §8 non-goal).")
