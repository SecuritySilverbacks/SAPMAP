"""PR 5g of #305 — wsRFC becomes opt-in; classic CPIC is the default.

Pins the semantic flip across:
- Model: ``SAPNode.wsrfc_opt_in: bool = False`` + round-trip + back-compat.
- Dispatch helper: ``_wsrfc_params_for`` returns ``{}`` unless an operator
  override is set OR ``wsrfc_opt_in=True``.
- ``_wsrfc_resolve_route(prefer="wsrfc")``: error-reason names the opt-in
  flag when the scanner found an endpoint but no opt-in.
- LEGACY-branch log in ``_get_connection``: distinguishes "wsRFC never
  detected" from "detected but opt-in required" from "detected but
  disabled".
- REST handler, scripting ``_map_step``, MCP ``configure_system``:
  accept + forward ``wsrfc_opt_in``.
- GUI ctx-menu triad (``enable_wsrfc``), modal, detail-panel dispatch-
  routing row, credential-modal banner 4th state.
- Scanner log ("WSRFC AVAILABLE … INACTIVE (opt-in required)").
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

import sapmap_rfc
from sapmap_models import SAPNode


def _mk_node(**kw) -> SAPNode:
    n = SAPNode(sid=kw.pop("sid", "S4H"), ip=kw.pop("ip", "1.2.3.4"))
    for k, v in kw.items():
        setattr(n, k, v)
    return n


# ---------------------------------------------------------------------------
# (1) Model: default + round-trip + back-compat
# ---------------------------------------------------------------------------

def test_sapnode_wsrfc_opt_in_default_false():
    """The whole point of PR 5g — default off."""
    n = SAPNode(sid="X")
    assert n.wsrfc_opt_in is False


def test_sapnode_wsrfc_opt_in_round_trip():
    n = SAPNode(sid="X", wsrfc_opt_in=True)
    d = n.to_dict()
    assert d["wsrfc_opt_in"] is True
    back = SAPNode.from_dict(d)
    assert back.wsrfc_opt_in is True


def test_sapnode_wsrfc_opt_in_back_compat_legacy_dict():
    """Loading a .sapmap written BEFORE PR 5g (no wsrfc_opt_in key) must
    default to False — this is the operator-visible behavioural flip."""
    legacy = {"sid": "X", "ip": "1.2.3.4", "wsrfc_available": True,
              "wsrfc_info": {"host": "1.2.3.4", "port": 8000,
                              "path": "/sap/bc/rfc", "scheme": "wss"}}
    n = SAPNode.from_dict(legacy)
    assert n.wsrfc_opt_in is False, \
        "legacy .sapmap must default to opt-in=False — this is the flip"


# ---------------------------------------------------------------------------
# (2) Dispatch helper semantics — the central behavioural flip
# ---------------------------------------------------------------------------

def test_params_for_scanner_verdict_without_opt_in_returns_empty():
    """PR 5g default: scanner found wsRFC but no opt-in → ``{}``."""
    n = _mk_node(wsrfc_available=True,
                 wsrfc_info={"host": "1.2.3.4", "port": 8000,
                              "path": "/sap/bc/rfc", "scheme": "wss"})
    assert sapmap_rfc._wsrfc_params_for(n) == {}


def test_params_for_scanner_verdict_with_opt_in_returns_payload():
    """Operator flipped opt-in → wsRFC payload returned."""
    n = _mk_node(wsrfc_available=True, wsrfc_opt_in=True,
                 wsrfc_info={"host": "1.2.3.4", "port": 8000,
                              "path": "/sap/bc/rfc", "scheme": "wss"})
    p = sapmap_rfc._wsrfc_params_for(n)
    assert p["wshost"] == "1.2.3.4"
    assert p["wsport"] == 8000


def test_params_for_override_alone_is_implicit_opt_in():
    """Pinning an operator override endpoint IS itself an opt-in."""
    n = _mk_node(wsrfc_override="wss://proxy.example:443/sap/bc/rfc",
                 wsrfc_available=False)  # no scanner verdict at all
    p = sapmap_rfc._wsrfc_params_for(n)
    assert p["wshost"] == "proxy.example"
    assert p["wsport"] == 443


def test_params_for_disabled_wins_over_opt_in():
    """Hard-off ``wsrfc_disabled=True`` wins over opt-in."""
    n = _mk_node(wsrfc_available=True, wsrfc_opt_in=True,
                 wsrfc_disabled=True,
                 wsrfc_info={"host": "h", "port": 8000,
                              "path": "/sap/bc/rfc", "scheme": "wss"})
    assert sapmap_rfc._wsrfc_params_for(n) == {}


def test_params_for_disabled_wins_over_override():
    """Hard-off ``wsrfc_disabled=True`` wins over a pinned override too."""
    n = _mk_node(wsrfc_override="wss://proxy:443/alt",
                 wsrfc_disabled=True)
    assert sapmap_rfc._wsrfc_params_for(n) == {}


def test_resolve_route_opt_in_off_returns_legacy():
    n = _mk_node(wsrfc_available=True,
                 wsrfc_info={"host": "h", "port": 8000,
                              "path": "/sap/bc/rfc", "scheme": "wss"})
    route, _ = sapmap_rfc._wsrfc_resolve_route(n, prefer="")
    assert route == sapmap_rfc.WSRFC_ROUTE_LEGACY


def test_resolve_route_opt_in_on_returns_wsrfc():
    n = _mk_node(wsrfc_available=True, wsrfc_opt_in=True,
                 wsrfc_info={"host": "h", "port": 8000,
                              "path": "/sap/bc/rfc", "scheme": "wss"})
    route, _ = sapmap_rfc._wsrfc_resolve_route(n, prefer="")
    assert route == sapmap_rfc.WSRFC_ROUTE_WSRFC


def test_resolve_route_prefer_wsrfc_without_opt_in_names_the_flag():
    """The error message must tell the operator exactly which knob to flip."""
    n = _mk_node(wsrfc_available=True,
                 wsrfc_info={"host": "h", "port": 8000,
                              "path": "/sap/bc/rfc", "scheme": "wss"})
    route, reason = sapmap_rfc._wsrfc_resolve_route(n, prefer="wsrfc")
    assert route == sapmap_rfc.WSRFC_ROUTE_ERROR
    assert "wsrfc_opt_in" in str(reason)
    assert "Enable wsRFC for this host" in str(reason)


# ---------------------------------------------------------------------------
# (3) _get_connection LEGACY-branch log explains opt-in state
# ---------------------------------------------------------------------------

def test_get_connection_legacy_branch_logs_opt_in_hint(monkeypatch, capsys):
    """When the scanner found a wsRFC endpoint but no opt-in / no override,
    _get_connection prints one line explaining why CPIC fires instead."""
    from sapmap_models import InstanceInfo, Credentials
    node = SAPNode(sid="S4H", ip="192.168.2.209")
    node.instances = [InstanceInfo(hostname="h", instance_nr="00",
                                   ports={3300: "gateway", 8000: "icm_https"})]
    node.wsrfc_available = True
    node.wsrfc_info = {"scheme": "wss", "host": "192.168.2.209",
                       "port": 8000, "path": "/sap/bc/rfc"}
    # opt-in and override both OFF — PR 5g default state
    creds = Credentials(username="SAPMAP00", password="x", client="001",
                        instance_nr="00")

    class _OkConn:
        def __init__(self, sdk_path=None, **params): pass
        def open(self): return
        def close(self): return
        def __enter__(self): return self
        def __exit__(self, *a): return False
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend", lambda: _OkConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend", lambda: _OkConn)

    sapmap_rfc._get_connection(node, creds)
    out = capsys.readouterr().out
    assert "INACTIVE" in out or "opt-in" in out, \
        f"Expected opt-in hint in LEGACY-branch log, got:\n{out}"
    assert "Enable wsRFC" in out


def test_get_connection_legacy_branch_silent_when_no_scanner_verdict(monkeypatch, capsys):
    """When there's no scanner verdict at all, don't spam the log about
    opt-in — there's nothing to opt into."""
    from sapmap_models import InstanceInfo, Credentials
    node = SAPNode(sid="OTHER", ip="10.0.0.1")
    node.instances = [InstanceInfo(hostname="h", instance_nr="00",
                                   ports={3300: "gateway"})]
    # wsrfc_available stays False
    creds = Credentials(username="u", password="p", client="001",
                        instance_nr="00")

    class _OkConn:
        def __init__(self, sdk_path=None, **params): pass
        def open(self): return
        def close(self): return
        def __enter__(self): return self
        def __exit__(self, *a): return False
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend", lambda: _OkConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend", lambda: _OkConn)

    sapmap_rfc._get_connection(node, creds)
    out = capsys.readouterr().out
    assert "INACTIVE" not in out
    assert "opt-in" not in out


# ---------------------------------------------------------------------------
# (4) REST handler + scripting + MCP parity for wsrfc_opt_in
# ---------------------------------------------------------------------------

_GUI_PATH = Path(__file__).resolve().parent.parent / "modules" / "core" / "sapmap_gui.py"
_HTML_PATH = Path(__file__).resolve().parent.parent / "modules" / "core" / "sapmap_html.py"


def test_rest_handler_accepts_wsrfc_opt_in():
    src = _GUI_PATH.read_text()
    assert 'if "wsrfc_opt_in" in data' in src
    assert "node.wsrfc_opt_in = opt_in" in src
    # Response must include the field so the GUI can re-render after a POST.
    assert '"wsrfc_opt_in": node.wsrfc_opt_in' in src


def test_rest_handler_opt_in_counts_as_posture_write():
    """Clearing wsrfc_last_dial_error on opt-in flip too."""
    src = _GUI_PATH.read_text()
    # The _wrote_posture tuple must include wsrfc_opt_in.
    assert '"wsrfc_opt_in"' in src
    # Sanity: the tuple is still there with the other fields.
    assert '"wsrfc_override", "wsrfc_tls_verify"' in src


def test_scripting_accepts_wsrfc_opt_in():
    import sapmap_script as _script
    step = {"action": "set_wsrfc_override", "target": "S4H",
            "wsrfc_override": "", "wsrfc_opt_in": True}
    method, path, body, _ = _script._map_step(step)
    assert body.get("wsrfc_opt_in") is True


def test_mcp_configure_system_accepts_wsrfc_opt_in():
    src = (Path(__file__).resolve().parent.parent / "modules" / "mcp" /
           "sapmap_mcp_server.py").read_text()
    assert "wsrfc_opt_in: str = \"\"" in src
    assert '"wsrfc_opt_in": o' in src


# ---------------------------------------------------------------------------
# (5) GUI surfaces
# ---------------------------------------------------------------------------

def test_ctx_menu_enable_wsrfc_present():
    src = _HTML_PATH.read_text()
    assert 'data-action="enable_wsrfc"' in src
    assert "&#128225; Enable wsRFC for this host" in src


def test_ctx_menu_triad_wires_enable_wsrfc():
    src = _HTML_PATH.read_text()
    assert "'enable_wsrfc':          true," in src
    assert "'enable_wsrfc':      isSaprouter," in src
    assert "case 'enable_wsrfc':" in src


def test_ctx_menu_enable_wsrfc_toasts_on_flip():
    src = _HTML_PATH.read_text()
    assert "wsRFC ENABLED for" in src
    assert "wsRFC opt-in OFF for" in src


# ---------------------------------------------------------------------------
# (5b) PR 5g follow-up (2026-12-14 lab bug) — mutex invariant across every
# surface.  Enable→Disable→Enable was leaving both wsrfc_opt_in=True and
# wsrfc_disabled=True in the stored state, so the detail-panel dispatchRow
# kept reporting "pinned on classic CPIC (hard-off)".  The fix:
#   - ctx-menu Enable  anchors on EFFECTIVE dispatch state + co-clears
#                      wsrfc_disabled  (single-click recovery for legacy
#                      (T,T) nodes loaded from pre-fix .sapmap files).
#   - ctx-menu Disable  anchors on stored wsrfc_disabled + co-clears
#                      wsrfc_opt_in.
#   - Set-WSRFC-Override modal: non-empty URL save co-clears wsrfc_disabled
#                      (pinning an override is an implicit opt-in).
#   - Scripting _map_step: when only one flag is set ON, co-write the paired
#                      False.  Honor both-set verbatim (explicit intent).
#   - MCP configure_system: same, per branch, so sequential calls can't drift.
# ---------------------------------------------------------------------------

def test_ctx_menu_enable_wsrfc_clears_hard_off_mutex():
    """Flipping opt-in ON must simultaneously clear ``wsrfc_disabled``,
    otherwise Disable→Enable leaves both flags True and the detail-panel
    dispatchRow keeps reporting "pinned on classic CPIC (hard-off)"."""
    src = _HTML_PATH.read_text()
    # Enable ON branch sends both fields.
    assert "{ wsrfc_opt_in: true, wsrfc_disabled: false }" in src
    # Enable OFF branch only clears opt-in (keep-if-missing semantic
    # on wsrfc_disabled).
    assert "{ wsrfc_opt_in: false }" in src


def test_ctx_menu_disable_wsrfc_clears_opt_in_mutex():
    """Symmetric mutex invariant — flipping hard-off ON must clear
    ``wsrfc_opt_in`` so Enable→Disable→<clear hard-off> doesn't
    silently re-route via wsRFC on a stale opt-in."""
    src = _HTML_PATH.read_text()
    # Disable ON branch sends both fields.
    assert "{ wsrfc_disabled: true, wsrfc_opt_in: false }" in src
    # Disable OFF branch only clears the hard-off.
    assert "{ wsrfc_disabled: false }" in src


def test_ctx_menu_enable_anchors_on_effective_dispatch_state():
    """Legacy ``.sapmap`` files written before the mutex fix can load
    with (opt_in=True, disabled=True); the effective dispatch is
    hard-off.  Anchoring ``next`` on the stored opt_in flag alone
    reads True and flips to OFF — the opposite of what the operator
    just asked for.  Pin the effective-state anchor."""
    src = _HTML_PATH.read_text()
    assert "const effectivelyOn = _optIn && !_disabled;" in src
    assert "const next = !effectivelyOn;" in src


def test_wsrfc_override_modal_clears_hard_off_on_url_pin():
    """Pinning a non-empty override URL in the Set-WSRFC-Override
    modal is an implicit opt-in gesture.  If the node is in
    ``wsrfc_disabled=True``, the dispatcher's hard-off gate silently
    nullifies the pinned URL.  The modal save must co-clear hard-off
    whenever a non-empty URL is being saved.  An empty-URL save
    (clearing the override) leaves hard-off alone."""
    src = _HTML_PATH.read_text()
    # The body is built conditionally on val non-empty.
    assert ("const body = { wsrfc_override: val, wsrfc_tls_verify: !insecure };"
            in src)
    assert "if (val) {\n    body.wsrfc_disabled = false;\n  }" in src


def test_scripting_set_wsrfc_override_enforces_mutex():
    """Parity across surfaces — a scripted engagement that sets
    ``wsrfc_opt_in: true`` without an explicit ``wsrfc_disabled``
    must have ``wsrfc_disabled: False`` co-written, otherwise a stale
    pre-step hard-off keeps the dispatch on classic CPIC.  Symmetric
    for the hard-off direction.  If the author sets BOTH in the same
    step, honor each verbatim (explicit intent)."""
    import importlib
    try:
        import sapmap_script as _ss
    except ImportError:
        _ss = importlib.import_module("modules.automation.sapmap_script")

    # opt_in=True → auto-include wsrfc_disabled=False
    _m, _p, body, _ = _ss._map_step({
        "action": "set_wsrfc_override", "target": "S4H",
        "wsrfc_opt_in": True,
    })
    assert body.get("wsrfc_opt_in") is True
    assert body.get("wsrfc_disabled") is False

    # wsrfc_disabled=True → auto-include wsrfc_opt_in=False
    _m, _p, body, _ = _ss._map_step({
        "action": "set_wsrfc_override", "target": "S4H",
        "wsrfc_disabled": True,
    })
    assert body.get("wsrfc_disabled") is True
    assert body.get("wsrfc_opt_in") is False

    # Both set explicitly → honored verbatim (no override).
    _m, _p, body, _ = _ss._map_step({
        "action": "set_wsrfc_override", "target": "S4H",
        "wsrfc_opt_in": True, "wsrfc_disabled": True,
    })
    assert body["wsrfc_opt_in"] is True
    assert body["wsrfc_disabled"] is True

    # Neither set → neither included (keep-if-missing semantic).
    _m, _p, body, _ = _ss._map_step({
        "action": "set_wsrfc_override", "target": "S4H",
    })
    assert "wsrfc_opt_in" not in body
    assert "wsrfc_disabled" not in body


def test_mcp_configure_system_enforces_mutex():
    """MCP ``configure_system`` sends each wsRFC flag in a SEPARATE
    REST call, so without mutex enforcement the sequence
    ``configure_system(wsrfc_disabled='true')`` then
    ``configure_system(wsrfc_opt_in='true')`` could leave the stored
    pair at (True, True).  Pin that each hot branch co-writes the
    paired False when the other kwarg is not set in the SAME call."""
    src = (Path(__file__).resolve().parent.parent / "modules" /
           "mcp" / "sapmap_mcp_server.py").read_text()
    # The hot branch co-writes the paired False.
    assert 'if d and not wsrfc_opt_in:' in src
    assert 'body["wsrfc_opt_in"] = False' in src
    assert 'if o and not wsrfc_disabled:' in src
    assert 'body["wsrfc_disabled"] = False' in src


def test_credential_modal_banner_fourth_state_opt_in_required():
    """PR 5g — the cred-modal banner has 4 states; the NEW 4th is the
    default (scanner found wsRFC, operator hasn't opted in)."""
    src = _HTML_PATH.read_text()
    assert "wsrfcOptInOff = hasWsrfcEndpoint && !n.wsrfc_disabled && !operatorOptedIn" in src
    assert "INACTIVE (opt-in required)" in src
    assert "else if (wsrfcOptInOff)" in src


def test_detail_panel_dispatch_routing_row_three_variants():
    """PR 5g — detail panel shows one-of-three dispatch states."""
    src = _HTML_PATH.read_text()
    assert "Dispatch routing" in src
    assert "classic CPIC (default — opt-in required for wsRFC)" in src
    assert "wsRFC (operator opted in)" in src
    assert "pinned on classic CPIC (hard-off)" in src


# ---------------------------------------------------------------------------
# (6) Scanner log — "WSRFC AVAILABLE" line names opt-in state
# ---------------------------------------------------------------------------

def test_scanner_wsrfc_available_log_names_opt_in_state():
    src = _GUI_PATH.read_text()
    assert "INACTIVE (opt-in required" in src
    assert "IN USE (operator opted in)" in src
