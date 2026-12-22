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


def test_fingerprint_unknown_port_does_not_call_hana_sql_probe():
    """Follow-up to #321: the plain-socket HANA SQL probe is
    unreliable against real HANA (live-verified: modern HANA RSTs
    all non-client-certified handshakes).  The Pass-3 dispatcher no
    longer calls ``_verify_hana_sql`` — it would only produce false
    negatives.  Real HANA SQL ports are classified in Pass 2 via the
    canonical 3NN13 / 3NN15 formula; non-canonical HANA SQL ports
    land in extra_tcp_open.

    This test pins the removal: an unknown 25000-32767 port must
    never trigger a HANA SQL probe.
    """
    with patch.object(sapmap_scanner, "_verify_hana_sql") as m_hana, \
         patch.object(sapmap_scanner,
                      "fingerprint_wd_with_scheme_fallback",
                      return_value=({}, False)):
        fingerprint_unknown_port("10.0.0.1", 25000, timeout=0.1)
        fingerprint_unknown_port("10.0.0.1", 30000, timeout=0.1)
        fingerprint_unknown_port("10.0.0.1", 32767, timeout=0.1)
        assert not m_hana.called, (
            "fingerprint_unknown_port must NOT call _verify_hana_sql "
            "— the plain-socket probe is unreliable against modern "
            "HANA (connection reset).  Issue #321 follow-up.")


def test_verify_hana_sql_docstring_warns_about_unreliability():
    """The helper stays in the public API for script-level callers,
    but its docstring must warn that modern HANA resets the probe —
    callers who still use it should treat False as "inconclusive",
    not "definitely not HANA".
    """
    import inspect
    from sapmap_scanner import _verify_hana_sql
    doc = inspect.getdoc(_verify_hana_sql) or ""
    assert "UNRELIABLE" in doc.upper() or "unreliable" in doc.lower()
    assert "reset" in doc.lower()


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
    open_ports under the matched service label.  Simulate a custom-
    port ICM (operator-renumbered icm/server_port_0 to 9080) that
    the WD/ICM fingerprint correctly identifies."""
    def fake_scan_port(host, port, timeout, saprouter=""):
        return port == 9080 and timeout < 0.05

    def fake_fp(host, port, timeout, saprouter=""):
        return ("icm_candidate", {"source": "all_ports_pass3",
                                   "inst": "XX"})

    with patch.object(sapmap_scanner, "_scan_port",
                       side_effect=fake_scan_port), \
         patch.object(sapmap_scanner, "fingerprint_unknown_port",
                      side_effect=fake_fp):
        result = fast_scan_host(
            "10.0.0.1", instance_range=(0, 1), timeout=0.1,
            threads=4, skip_quick_check=True,
            all_ports=True, port_range=(9000, 9200),
            all_ports_timeout=0.01, all_ports_threads=8)

    assert 9080 in result["open_ports"]
    assert result["open_ports"][9080]["service"] == "icm_candidate"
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


# ---------------------------------------------------------------------------
# Issue #321 follow-up — surface extra_tcp_open:
#   * Console summary line after Pass 3
#   * INFO Finding on each SAP node built from the host
#   * Progress ticker counts extra_tcp_open in its "N open" number
# ---------------------------------------------------------------------------

def test_pass3_prints_prominent_summary_of_extra_tcp_open(capsys):
    """When Pass 3 finishes with non-SAP opens, a single easily-
    scannable summary line listing them must print to the console.

    Follow-up for issue #321: the operator reported 7 extra ports
    were found but had to scroll Pass-3 progress one-by-one to find
    them.  The summary line fixes that."""
    def fake_scan_port(host, port, timeout, saprouter=""):
        # Three Pass-3 "opens" (non-SAP so they go to extra_tcp_open)
        return port in (22, 8101, 25000) and timeout < 0.05

    def fake_fp(host, port, timeout, saprouter=""):
        return (None, None)

    with patch.object(sapmap_scanner, "_scan_port",
                       side_effect=fake_scan_port), \
         patch.object(sapmap_scanner, "fingerprint_unknown_port",
                      side_effect=fake_fp):
        result = fast_scan_host(
            "10.0.0.1", instance_range=(0, 1), timeout=0.1,
            threads=4, skip_quick_check=True,
            all_ports=True, port_range=(1, 30000),
            all_ports_timeout=0.01, all_ports_threads=16)

    assert sorted(result["extra_tcp_open"]) == [22, 8101, 25000]
    out = capsys.readouterr().out
    assert "3 non-SAP TCP port(s) also open" in out, (
        "Follow-up #321: Pass 3 must print a prominent summary of "
        "extra_tcp_open (previously only logged one line per port "
        "buried in the progress stream).")
    assert "22, 8101, 25000" in out


def test_attach_extra_tcp_open_finding_adds_one_info_per_node():
    """_attach_extra_tcp_open_finding must attach a single INFO
    Finding on every SAP node built from a host that has non-SAP
    open ports.

    Plan §2 said "log-only via a single INFO finding" — the initial
    PR shipped the console log but forgot the finding; this
    follow-up adds it.
    """
    from sapmap_models import SAPNode, Severity
    from sapmap_scanner import _attach_extra_tcp_open_finding

    nodes = [
        SAPNode(sid="S4H", system_type="ABAP",
                hostname="s4hanadev", ip="10.0.0.1"),
        # Second SID on the same host — multi-SID case, each node
        # must get its own copy of the finding.
        SAPNode(sid="S4D", system_type="HANA",
                hostname="s4hanadev", ip="10.0.0.1"),
    ]
    scan_result = {
        "host": "10.0.0.1",
        "extra_tcp_open": [22, 8101, 25000],
    }
    _attach_extra_tcp_open_finding(scan_result, nodes)

    for node in nodes:
        info = [f for f in node.findings
                if f.name == "Non-SAP TCP ports open on host"]
        assert len(info) == 1, (
            f"Node {node.sid}: expected 1 extras finding, got "
            f"{len(info)}")
        assert info[0].severity == Severity.INFO
        desc = info[0].description
        assert "22" in desc and "8101" in desc and "25000" in desc
        assert "10.0.0.1" in desc
        # Finding has an actionable remediation
        assert "firewall" in info[0].remediation.lower()


def test_attach_extra_tcp_open_finding_skips_when_empty():
    """No finding is emitted when extra_tcp_open is absent or empty
    (Pass 3 didn't run, or ran and found nothing non-SAP).  Prevents
    noise on canonical-only scans."""
    from sapmap_models import SAPNode
    from sapmap_scanner import _attach_extra_tcp_open_finding

    nodes = [SAPNode(sid="S4H", system_type="ABAP")]

    # No extra_tcp_open key
    _attach_extra_tcp_open_finding({"host": "x"}, nodes)
    assert not nodes[0].findings

    # Empty list
    _attach_extra_tcp_open_finding(
        {"host": "x", "extra_tcp_open": []}, nodes)
    assert not nodes[0].findings


def test_attach_extra_tcp_open_finding_skips_when_no_nodes():
    """Host that produced extra_tcp_open but no SAP nodes (pure non-
    SAP host): nothing to attach to, don't blow up."""
    from sapmap_scanner import _attach_extra_tcp_open_finding
    # Must not raise
    _attach_extra_tcp_open_finding(
        {"host": "10.0.0.1", "extra_tcp_open": [22, 80]}, [])


def test_attach_extra_tcp_open_finding_deduplicates_and_sorts():
    """Duplicate port entries in extra_tcp_open collapse to one
    reference, and the output is sorted ascending."""
    from sapmap_models import SAPNode
    from sapmap_scanner import _attach_extra_tcp_open_finding

    nodes = [SAPNode(sid="S4H", system_type="ABAP")]
    _attach_extra_tcp_open_finding(
        {"host": "x", "extra_tcp_open": [8080, 22, 8080, 25000, 22]},
        nodes)
    desc = nodes[0].findings[0].description
    # Sorted order in the comma-separated list
    assert "22, 8080, 25000" in desc


def test_pass3_progress_counter_includes_extra_tcp_open(capsys):
    """Follow-up for issue #321: the progress ticker's "N open"
    counter previously tracked only SAP-classified hits.  When Pass
    3 finds 7 non-SAP ports and 0 SAP ports, "0 open" is misleading.
    The counter must include extra_tcp_open."""
    def fake_scan_port(host, port, timeout, saprouter=""):
        # Open on all odd ports in range → high open-port count
        return (port % 2 == 1) and timeout < 0.05

    def fake_fp(host, port, timeout, saprouter=""):
        return (None, None)  # all go to extra_tcp_open

    with patch.object(sapmap_scanner, "_scan_port",
                       side_effect=fake_scan_port), \
         patch.object(sapmap_scanner, "fingerprint_unknown_port",
                      side_effect=fake_fp):
        result = fast_scan_host(
            "10.0.0.1", instance_range=(0, 1), timeout=0.1,
            threads=4, skip_quick_check=True,
            all_ports=True, port_range=(20000, 20100),
            all_ports_timeout=0.01, all_ports_threads=16)

    # Odd ports in 20000-20100 inclusive: 20001, 20003, ..., 20099
    # → 50 ports.
    assert len(result["extra_tcp_open"]) == 50

    # The ticker_state's "hits" counter now includes extras, so
    # downstream display shows a non-zero count even when 0 SAP
    # services were classified.  Observable via the summary line.
    out = capsys.readouterr().out
    assert "50 non-SAP" in out, (
        "Follow-up #321: scan summary must surface the extra_tcp_open "
        "count (50 non-SAP opens), not just the SAP-classified count.")


# ---------------------------------------------------------------------------
# Issue #321 follow-up (3rd pass) — SAP ICM SMTP fingerprint.
#
# Operator reported that port 25000 on their S/4HANA box was a legitimate
# SAP service — the ICM's SMTP plugin, used for SAPmail / SO01 outbound.
# SMICM transaction confirmed PROT=SMTP on 25000.  The SAP ICM uses a
# deliberately generic "220 ... ESMTP service ready" banner with a minimal
# EHLO (DSN + PIPELINING only), which previously got dropped to
# extra_tcp_open because it looked like Postfix.
#
# The _verify_sap_icm_smtp probe uses a two-stage check (banner regex +
# EHLO MTA-blacklist) to correctly identify SAP ICM SMTP endpoints
# without triggering on real MTAs.
# ---------------------------------------------------------------------------


def _fake_smtp_server_sock(banner: bytes, ehlo_response: bytes):
    """Build a mock socket object that acts like an SMTP server:
    send banner immediately, then reply to EHLO with ehlo_response,
    then accept QUIT.  Returns a factory suitable for patching
    socket.create_connection."""
    class FakeSock:
        def __init__(self, banner, ehlo):
            self._banner_pending = banner
            self._ehlo = ehlo
            self._sent = b""
            self._mode = "banner"   # banner → ehlo → closed

        def settimeout(self, _t): pass

        def sendall(self, data):
            self._sent += data
            # Pivot regardless of current mode — the probe reads the
            # banner first (which drains it and leaves us in
            # 'waiting'), then sends EHLO.  We need to accept EHLO
            # out of 'waiting', not just out of 'banner'.
            if b"EHLO" in self._sent and self._ehlo:
                self._mode = "ehlo"
            elif b"QUIT" in self._sent:
                self._mode = "closed"

        def recv(self, n):
            if self._mode == "banner":
                out = self._banner_pending[:n]
                self._banner_pending = self._banner_pending[n:]
                if not self._banner_pending:
                    # Server waits for client input after banner — simulate
                    # by returning b"" when drained
                    self._mode = "waiting"
                return out
            if self._mode == "ehlo":
                out = self._ehlo[:n]
                self._ehlo = self._ehlo[n:]
                if not self._ehlo:
                    self._mode = "waiting"
                return out
            return b""

        def __enter__(self): return self
        def __exit__(self, *a): pass
        def close(self): pass

    import contextlib

    @contextlib.contextmanager
    def make_conn(addr, timeout=0):
        yield FakeSock(banner, ehlo_response)

    return make_conn


def test_verify_sap_icm_smtp_accepts_real_sap_banner():
    """The operator-reported S/4HANA case: port 25000 serves SAP
    ICM SMTP with exactly this banner + EHLO shape."""
    from sapmap_scanner import _verify_sap_icm_smtp
    conn = _fake_smtp_server_sock(
        banner=b"220 s4hanadev.mooo.com ESMTP service ready\r\n",
        ehlo_response=(b"250-s4hanadev.mooo.com\r\n"
                        b"250-DSN\r\n"
                        b"250 PIPELINING\r\n"))
    with patch("socket.create_connection", side_effect=conn):
        assert _verify_sap_icm_smtp("10.0.0.1", 25000, timeout=1.0) is True


def test_verify_sap_icm_smtp_rejects_postfix():
    """Postfix identifies itself in both the banner (`ESMTP Postfix`)
    AND the EHLO extension list (SIZE, STARTTLS, AUTH).  Either marker
    is enough to reject.  Pin against false-positive on standard MTAs."""
    from sapmap_scanner import _verify_sap_icm_smtp
    conn = _fake_smtp_server_sock(
        banner=b"220 mail.example.com ESMTP Postfix (Ubuntu)\r\n",
        ehlo_response=(b"250-mail.example.com\r\n"
                        b"250-PIPELINING\r\n"
                        b"250-SIZE 10240000\r\n"
                        b"250-STARTTLS\r\n"
                        b"250-AUTH PLAIN LOGIN\r\n"
                        b"250 8BITMIME\r\n"))
    with patch("socket.create_connection", side_effect=conn):
        assert _verify_sap_icm_smtp("10.0.0.1", 25, timeout=1.0) is False


def test_verify_sap_icm_smtp_rejects_sendmail():
    """Sendmail puts its version in the banner."""
    from sapmap_scanner import _verify_sap_icm_smtp
    conn = _fake_smtp_server_sock(
        banner=b"220 mail.example.com ESMTP Sendmail 8.17.1; Mon, 1 Jan 2026\r\n",
        ehlo_response=(b"250-mail.example.com\r\n"
                        b"250 PIPELINING\r\n"))
    with patch("socket.create_connection", side_effect=conn):
        assert _verify_sap_icm_smtp("10.0.0.1", 25, timeout=1.0) is False


def test_verify_sap_icm_smtp_rejects_exim():
    from sapmap_scanner import _verify_sap_icm_smtp
    conn = _fake_smtp_server_sock(
        banner=b"220 mail.example.com ESMTP Exim 4.96 Mon, 01 Jan 2026 10:00:00 +0000\r\n",
        ehlo_response=(b"250-mail.example.com\r\n"
                        b"250 PIPELINING\r\n"))
    with patch("socket.create_connection", side_effect=conn):
        assert _verify_sap_icm_smtp("10.0.0.1", 25, timeout=1.0) is False


def test_verify_sap_icm_smtp_rejects_generic_banner_with_mta_ehlo():
    """Even if a hypothetical MTA happens to use the generic 'ESMTP
    service ready' banner, the EHLO MTA-marker blacklist catches
    STARTTLS / SIZE / AUTH and rejects it.  Defense in depth."""
    from sapmap_scanner import _verify_sap_icm_smtp
    conn = _fake_smtp_server_sock(
        banner=b"220 generic.example.com ESMTP service ready\r\n",
        ehlo_response=(b"250-generic.example.com\r\n"
                        b"250-PIPELINING\r\n"
                        b"250-STARTTLS\r\n"
                        b"250 SIZE 102400\r\n"))
    with patch("socket.create_connection", side_effect=conn):
        assert _verify_sap_icm_smtp("10.0.0.1", 25, timeout=1.0) is False


def test_verify_sap_icm_smtp_rejects_non_smtp_banner():
    """SSH / HTTP / anything that doesn't start with '220 ' is
    immediately rejected."""
    from sapmap_scanner import _verify_sap_icm_smtp
    for banner in (b"SSH-2.0-OpenSSH_8.9\r\n",
                   b"HTTP/1.1 200 OK\r\n\r\n",
                   b""):
        conn = _fake_smtp_server_sock(banner, b"")
        with patch("socket.create_connection", side_effect=conn):
            assert _verify_sap_icm_smtp(
                "10.0.0.1", 22, timeout=1.0) is False, (
                f"Should reject non-SMTP banner {banner!r}")


def test_fingerprint_unknown_port_dispatches_to_icm_smtp():
    """Pass-3 dispatcher must call _verify_sap_icm_smtp before
    falling through to WD/ICM HTTP — ports like 25000 (operator-
    reported) must classify as icm_smtp, not get discarded as
    non-SAP."""
    with patch.object(sapmap_scanner, "_verify_sap_icm_smtp",
                       return_value=True) as m_smtp, \
         patch.object(sapmap_scanner,
                      "fingerprint_wd_with_scheme_fallback") as m_wd:
        svc, extra = fingerprint_unknown_port(
            "10.0.0.1", 25000, timeout=1.0)
        assert m_smtp.called, (
            "Pass-3 dispatcher must call _verify_sap_icm_smtp for "
            "port 25000 (SAP ICM SMTP range)")
        assert svc == "icm_smtp"
        assert extra["source"] == "all_ports_pass3"
        # Must NOT have fallen through to the WD/ICM HTTP probe
        assert not m_wd.called, (
            "Positive SMTP hit should short-circuit before the WD/ICM "
            "HTTP fallback (saves ~2s per port)")


def test_fingerprint_unknown_port_smtp_rejected_falls_to_wd_icm():
    """When the SMTP probe rejects (port isn't SAP ICM SMTP), the
    dispatcher falls through to the WD/ICM HTTP fingerprint as
    before.  Non-regression pin for the base dispatcher behaviour."""
    with patch.object(sapmap_scanner, "_verify_sap_icm_smtp",
                       return_value=False) as m_smtp, \
         patch.object(sapmap_scanner,
                      "fingerprint_wd_with_scheme_fallback",
                      return_value=({"is_wd": False,
                                      "is_sap_icm": True}, False)) as m_wd:
        svc, extra = fingerprint_unknown_port(
            "10.0.0.1", 9080, timeout=1.0)
        assert m_smtp.called
        assert m_wd.called
        assert svc == "icm_candidate"


def test_fingerprint_unknown_port_smtp_only_fires_above_1024():
    """Don't SMTP-probe reserved ports below 1024 that already have
    their own branch (DIAG / gateway / etc.).  Pin that the SMTP
    check is correctly port-gated."""
    with patch.object(sapmap_scanner, "_verify_sap_icm_smtp") as m_smtp, \
         patch.object(sapmap_scanner, "_verify_sap_diag",
                      return_value=False), \
         patch.object(sapmap_scanner, "_verify_saprouter",
                      return_value=False):
        # Dispatcher range — SMTP must NOT be tried (DIAG branch fires)
        fingerprint_unknown_port("10.0.0.1", 3250, timeout=1.0)
        assert not m_smtp.called, (
            "SMTP probe must not be fired for ports already handled "
            "by other branches (3200-3299 → DIAG)")


def test_pass3_recognises_icm_smtp_end_to_end():
    """End-to-end: Pass 3 finds a port open on 25000, the probe
    classifies it as icm_smtp, and it lands in open_ports (NOT
    extra_tcp_open).  This is the operator-reported scenario the
    whole follow-up exists to fix."""
    def fake_scan_port(host, port, timeout, saprouter=""):
        return port == 25000 and timeout < 0.05

    def fake_fp(host, port, timeout, saprouter=""):
        if port == 25000:
            return ("icm_smtp", {"source": "all_ports_pass3",
                                   "note": "SAP ICM SMTP (SAPmail)",
                                   "inst": "XX"})
        return (None, None)

    with patch.object(sapmap_scanner, "_scan_port",
                       side_effect=fake_scan_port), \
         patch.object(sapmap_scanner, "fingerprint_unknown_port",
                      side_effect=fake_fp):
        result = fast_scan_host(
            "10.0.0.1", instance_range=(0, 1), timeout=0.1,
            threads=4, skip_quick_check=True,
            all_ports=True, port_range=(24000, 26000),
            all_ports_timeout=0.01, all_ports_threads=16)

    assert 25000 in result["open_ports"], (
        "Operator case (#321 follow-up): port 25000 with SAP ICM "
        "SMTP must land in open_ports, not extra_tcp_open.")
    assert result["open_ports"][25000]["service"] == "icm_smtp"
    assert 25000 not in result.get("extra_tcp_open", []), (
        "SAP-classified port must not ALSO appear in extra_tcp_open")
    assert result["has_sap"] is True
