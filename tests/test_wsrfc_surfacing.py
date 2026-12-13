"""Feature-surfacing matrix tests for WebSocket RFC detection (issue #305).

Mirrors ``tests/test_cve_42884_surfacing.py``: pins the contract that a
new SAPMAP capability must reach every operator interface — scripting
engine, MCP server (source level, since the mcp SDK is an optional dep),
engagement report (MD + HTML symmetric sections), CLAUDE.md module
listing, README capability bullet, port-scheme negative-space, and the
SAPNode round-trip.

A refactor that silently drops any one of these surfaces trips a test
here, not a missed-feature follow-up PR.
"""
from __future__ import annotations
import os, sys
from pathlib import Path
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modules  # noqa: F401

_ROOT = Path(__file__).resolve().parent.parent

from sapmap_script import _map_step, _ACTION_LABELS, DESTRUCTIVE_ACTIONS


# ---------------------------------------------------------------------------
# Scripting engine
# ---------------------------------------------------------------------------

def test_scripting_check_wsrfc_maps_to_rest_route():
    m, p, body, wait = _map_step({"action": "check_wsrfc", "target": "SJJ"})
    assert (m, p) == ("POST", "/api/node/SJJ/check_wsrfc")
    assert body == {} and wait is True


def test_scripting_check_all_wsrfc_sweep_route():
    m, p, body, wait = _map_step({"action": "check_all_wsrfc"})
    assert (m, p, body) == ("POST", "/api/actions/check_all_wsrfc", {})


def test_scripting_set_wsrfc_override_body_shape():
    m, p, body, _ = _map_step({
        "action": "set_wsrfc_override", "target": "SJJ",
        "wsrfc_override": "wss://proxy:443/alt",
    })
    assert m == "POST" and p == "/api/node/SJJ/set_wsrfc_override"
    assert body == {"wsrfc_override": "wss://proxy:443/alt"}


def test_scripting_set_wsrfc_override_defaults_to_empty():
    _, _, body, _ = _map_step({"action": "set_wsrfc_override", "target": "SJJ"})
    assert body == {"wsrfc_override": ""}


def test_scripting_action_labels_present():
    for verb, label in (
        ("check_wsrfc", "Checking WebSocket RFC endpoint"),
        ("check_all_wsrfc", "Sweeping WebSocket RFC endpoints"),
        ("set_wsrfc_override", "Setting WSRFC URL override"),
    ):
        assert _ACTION_LABELS[verb] == label


def test_scripting_verbs_not_confirm_gated():
    # Detection/config only — no --confirm needed.
    for verb in ("check_wsrfc", "check_all_wsrfc", "set_wsrfc_override"):
        assert verb not in DESTRUCTIVE_ACTIONS


def test_scripting_verbs_in_docstring():
    src = (_ROOT / "modules/automation/sapmap_script.py").read_text()
    head = src[:src.index("def ")]
    for verb in ("check_wsrfc", "check_all_wsrfc", "set_wsrfc_override"):
        assert verb in head, f"{verb} missing from module docstring"


# ---------------------------------------------------------------------------
# MCP server — source-level (SDK is optional)
# ---------------------------------------------------------------------------

def test_mcp_check_vulnerability_has_wsrfc_entries():
    src = (_ROOT / "modules/mcp/sapmap_mcp_server.py").read_text()
    assert '"wsrfc": f"/api/node/{sid}/check_wsrfc"' in src
    assert '"all_wsrfc": "/api/actions/check_all_wsrfc"' in src


def test_mcp_configure_system_has_wsrfc_override_kwarg():
    src = (_ROOT / "modules/mcp/sapmap_mcp_server.py").read_text()
    assert 'wsrfc_override: str = ""' in src
    assert "/api/node/{sid}/set_wsrfc_override" in src


# ---------------------------------------------------------------------------
# Engagement report — MD + HTML symmetric section pair
# ---------------------------------------------------------------------------

def test_report_has_md_and_html_wsrfc_sections():
    src = (_ROOT / "modules/core/sapmap_report.py").read_text()
    # Function definitions
    assert "def _wsrfc_section(" in src
    assert "def _html_wsrfc_section(" in src
    # KPI / classifier tables
    assert "_WSRFC_POSTURE_LABEL" in src
    assert "_WSRFC_POSTURE_BADGE" in src
    assert "def _count_wsrfc_available(" in src
    # TOC entry + f-string placeholder are both present (symmetry)
    assert '"sec-wsrfc"' in src
    assert "{wsrfc_section_html}" in src


def test_report_section_round_trip():
    """Smoke: a 2-node landscape round-trips through _wsrfc_section +
    _html_wsrfc_section and both contain the expected cell values."""
    from sapmap_models import SAPMAPState, SAPNode
    from sapmap_report import (_wsrfc_section, _html_wsrfc_section,
                                _count_wsrfc_available)
    state = SAPMAPState()
    n = SAPNode(sid="S4H", system_type="ABAP", ip="10.0.0.1")
    n.wsrfc_checked = True
    n.wsrfc_available = True
    n.wsrfc_info = {
        "endpoint_url": "wss://10.0.0.1:443/sap/bc/rfc",
        "scheme": "wss", "classification": "confirmed_wsrfc",
        "tls_version": "TLSv1.3", "cipher": "TLS_AES_128",
    }
    state.add_node(n)
    md = "\n".join(_wsrfc_section(state))
    html = _html_wsrfc_section(state)
    assert "wss://10.0.0.1:443/sap/bc/rfc" in md
    assert "Reachable" in md
    assert 'id="sec-wsrfc"' in html
    assert "TLS_AES_128" in html
    assert _count_wsrfc_available(state) == 1


# ---------------------------------------------------------------------------
# ATT&CK + compliance maps
# ---------------------------------------------------------------------------

def test_attack_map_has_wsrfc_capability():
    import sapmap_attack as a
    techs = a.CAPABILITY_MAP.get("recon.wsrfc_endpoint_check", [])
    assert "T1082" in techs
    assert "T1046" in techs


def test_compliance_map_has_wsrfc_capability():
    import sapmap_compliance as c
    frameworks = c.COMPLIANCE_MAP.get("recon.wsrfc_endpoint_check", [])
    assert "NIS2" in frameworks
    assert "ISO27001" in frameworks


# ---------------------------------------------------------------------------
# Port scheme — negative-space (no new SAPPortSpec, path constant exported)
# ---------------------------------------------------------------------------

def test_port_scheme_exports_wsrfc_path_constant():
    import sap_port_scheme as sp
    assert sp.WSRFC_DEFAULT_PATH == "/sap/bc/rfc"


def test_port_scheme_has_no_wsrfc_service_entry():
    """The #249 invariant: one service per per-instance port formula.
    wsRFC must stay out of SAP_PORT_SCHEME because it shares the ICM
    ports.  A future accidental alias add would be a regression.
    """
    import sap_port_scheme as sp
    for svc in sp.SAP_PORT_SCHEME:
        assert "wsrfc" not in svc.lower(), (
            f"SAPPortSpec {svc!r} looks like a wsRFC entry — "
            "wsRFC shares ICM ports and must not have its own formula.")


# ---------------------------------------------------------------------------
# AutoPwn config flag
# ---------------------------------------------------------------------------

def test_autopwn_config_has_scan_wsrfc_default_true():
    from sapmap_autopwn import AutoPwnConfig
    assert AutoPwnConfig().scan_wsrfc is True


# ---------------------------------------------------------------------------
# Docs
# ---------------------------------------------------------------------------

def test_claude_md_lists_wsrfc_probe_module():
    txt = (_ROOT / "CLAUDE.md").read_text()
    assert "sap_wsrfc_probe.py" in txt


def test_readme_mentions_websocket_rfc_capability():
    txt = (_ROOT / "README.md").read_text()
    assert "WebSocket RFC" in txt
    assert "issue #305" in txt


# ---------------------------------------------------------------------------
# SAPNode round-trip — all five wsRFC fields survive save/load
# ---------------------------------------------------------------------------

def test_sapnode_wsrfc_fields_round_trip():
    from sapmap_models import SAPNode
    n = SAPNode(sid="SJJ")
    n.wsrfc_checked = True
    n.wsrfc_available = True
    n.wsrfc_info = {"endpoint_url": "wss://h:443/sap/bc/rfc",
                    "scheme": "wss", "classification": "confirmed_wsrfc"}
    n.wsrfc_override = "wss://proxy:443/alt"
    n.wsrfc_rfcdes_entries = [{"RFCDEST": "FOO", "RFCTYPE": "W"}]
    d = n.to_dict()
    n2 = SAPNode.from_dict(d)
    assert n2.wsrfc_checked is True
    assert n2.wsrfc_available is True
    assert n2.wsrfc_info == n.wsrfc_info
    assert n2.wsrfc_override == "wss://proxy:443/alt"
    assert n2.wsrfc_rfcdes_entries == [{"RFCDEST": "FOO", "RFCTYPE": "W"}]


def test_sapnode_backward_compat_without_wsrfc_fields():
    """A .sapmap file saved before issue #305 has no wsrfc_* keys.
    SAPNode.from_dict must load it cleanly with defaults, no KeyError."""
    from sapmap_models import SAPNode
    # Construct a minimal dict that mirrors a pre-#305 SAPNode save.
    n = SAPNode(sid="OLD")
    d = n.to_dict()
    for k in ("wsrfc_checked", "wsrfc_available", "wsrfc_info",
              "wsrfc_override", "wsrfc_rfcdes_entries"):
        d.pop(k, None)
    n2 = SAPNode.from_dict(d)
    assert n2.wsrfc_checked is False
    assert n2.wsrfc_info == {}
    assert n2.wsrfc_override == ""


# ---------------------------------------------------------------------------
# GUI — context-menu triad entries for check_wsrfc + set_wsrfc_override
# ---------------------------------------------------------------------------

def test_gui_menu_item_present():
    src = (_ROOT / "modules/core/sapmap_html.py").read_text()
    assert 'data-action="check_wsrfc"' in src
    assert 'data-action="set_wsrfc_override"' in src
    assert 'data-action="map_check_all_wsrfc"' in src


def test_gui_context_menu_triad_entries():
    src = (_ROOT / "modules/core/sapmap_html.py").read_text()
    # rules[]
    assert "'check_wsrfc':" in src and "hasIcmHttpOrHttps" in src
    assert "'set_wsrfc_override':" in src
    # reasonTexts[]
    assert "No ICM HTTP/HTTPS port labelled on this node" in src
    # hidden[] — both items hidden on SAProuters
    assert "'check_wsrfc':       isSaprouter" in src
    assert "'set_wsrfc_override': isSaprouter" in src
