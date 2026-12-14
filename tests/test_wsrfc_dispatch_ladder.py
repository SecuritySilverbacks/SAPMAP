"""Transport-selection ladder tests for PR 3 of issue #305.

Covers:

  * ``is_wsrfc`` / ``is_http_like`` / ``is_rfc_like`` module-level
    predicates — the single source of truth replacing 18 open-coded
    ``conn.conn_type == "http"`` checks.
  * ``find_wsrfc_route_for_node(state, target_node)`` — route-resolver
    mirror of ``find_soap_rfc_route_for_node``.
  * ``execute_os_command`` — ``wsrfc_route`` kwarg + ``prefer="wsrfc"``
    + ``_cached_wsrfc_route`` auto-pickup.
  * ``_wsrfc_route_override`` — context manager that temporarily
    mutates the four wsrfc_* fields on a SAPNode and restores them.
  * MCP ``exec_command`` tool documents the new ``wsrfc`` method
    (source-level, since the SDK is optional).
  * GUI exec modal ships the new option in the method picker.

Follows memory ``flaky_test_patterns_clock_and_tls``: no real sockets,
mock every I/O.  Uses module-object monkeypatch form per memory
``wsrfc_305_detection`` to survive the ``del sys.modules["sapmap_rfc"]``
pollution in ``test_rfc_auto_fallback.py`` / ``test_pwspray_purple.py``.
"""
from __future__ import annotations
import os, sys
from pathlib import Path
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modules  # noqa: F401

_ROOT = Path(__file__).resolve().parent.parent

import sapmap_exploit
from sapmap_models import (
    SAPMAPState, SAPNode, Credentials, RFCConnection, CreatedUser,
    is_wsrfc, is_http_like, is_rfc_like,
)
from sapmap_gui import find_wsrfc_route_for_node


# ---------------------------------------------------------------------------
# conn_type predicates
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("ct, wsrfc, http, rfc", [
    ("rfc",   False, False, True),
    ("http",  False, True,  False),
    ("wsrfc", True,  False, True),
    ("",      False, False, False),
    ("WSRFC", True,  False, True),     # case-insensitive
    ("HTTP",  False, True,  False),
    ("unknown", False, False, False),  # unknown -> all False (safe default)
])
def test_conn_type_predicates(ct, wsrfc, http, rfc):
    c = RFCConnection(source_sid="S", source_host="h", conn_type=ct)
    assert is_wsrfc(c) is wsrfc
    assert is_http_like(c) is http
    assert is_rfc_like(c) is rfc


def test_conn_type_predicates_handle_missing_field():
    """Duck-typed inputs (dicts, plain objects) shouldn't crash."""
    class _Bare: pass
    b = _Bare()
    assert is_wsrfc(b) is False
    assert is_http_like(b) is False
    assert is_rfc_like(b) is False


def test_conn_type_predicates_rejects_wsrfc_from_http_handlers():
    """A wsRFC conn must NOT be dispatched to HTTP-specific handlers —
    wsRFC uses ABAP CALL FUNCTION, not REST/SOAP.  This is the entire
    reason is_http_like deliberately excludes "wsrfc"."""
    c = RFCConnection(source_sid="S", source_host="h", conn_type="wsrfc",
                      http_url="https://irrelevant.example/")
    assert not is_http_like(c), (
        "wsRFC must not match the HTTP dispatch — an http_url field "
        "set by a fixture / stale state must not fool the predicate")
    # But it IS an RFC-family conn (BAPI calls go through)
    assert is_rfc_like(c)


# ---------------------------------------------------------------------------
# find_wsrfc_route_for_node
# ---------------------------------------------------------------------------

def _state_with_node(**node_kw):
    state = SAPMAPState()
    n = SAPNode(sid="S4H", ip="10.0.0.1", **node_kw)
    state.add_node(n)
    return state, n


def test_route_returns_full_dict_with_verified_cred():
    state, n = _state_with_node()
    n.wsrfc_available = True
    n.wsrfc_info = {"host": "10.0.0.1", "port": 8000, "path": "/sap/bc/rfc"}
    n.wsrfc_opt_in = True  # PR 5g — opt-in required for wsRFC route
    n.credentials = [Credentials(username="SAPMAP00", password="x",
                                  client="001", instance_nr="00", verified=True)]
    route = find_wsrfc_route_for_node(state, n)
    assert route == {
        "host": "10.0.0.1", "port": 8000, "path": "/sap/bc/rfc",
        "tls_verify": True,
        "client": "001", "user": "SAPMAP00", "password": "x",
        "via_destination": "wsrfc",
    }


def test_route_falls_back_to_created_user_when_no_verified_cred():
    state, n = _state_with_node()
    n.wsrfc_available = True
    n.wsrfc_info = {"host": "10.0.0.1", "port": 443, "path": "/sap/bc/rfc"}
    n.wsrfc_opt_in = True  # PR 5g — opt-in required for wsRFC route
    n.created_users = [CreatedUser(
        username="SAPMAP00", sid="S4H", client="001", hostname="h",
        ip="10.0.0.1", instance_nr="00", method="gw_exploit", password="y")]
    route = find_wsrfc_route_for_node(state, n)
    assert route is not None
    assert route["user"] == "SAPMAP00"
    assert route["password"] == "y"


def test_route_none_without_wsrfc_endpoint():
    state, n = _state_with_node()
    n.credentials = [Credentials(username="u", password="p", verified=True)]
    assert find_wsrfc_route_for_node(state, n) is None


def test_route_none_without_any_credential():
    state, n = _state_with_node()
    n.wsrfc_available = True
    n.wsrfc_info = {"host": "10.0.0.1", "port": 8000, "path": "/sap/bc/rfc"}
    n.wsrfc_opt_in = True  # PR 5g — opt-in required for wsRFC route
    # No credentials, no created users
    assert find_wsrfc_route_for_node(state, n) is None


def test_route_rejects_unverified_credentials():
    state, n = _state_with_node()
    n.wsrfc_available = True
    n.wsrfc_info = {"host": "10.0.0.1", "port": 8000, "path": "/sap/bc/rfc"}
    n.wsrfc_opt_in = True  # PR 5g — opt-in required for wsRFC route
    n.credentials = [Credentials(username="u", password="p", verified=False)]
    assert find_wsrfc_route_for_node(state, n) is None


def test_route_handles_operator_override_only():
    """wsrfc_available=False but wsrfc_override set → route still resolvable
    from the override."""
    state, n = _state_with_node()
    n.wsrfc_override = "wss://proxy.example:443/alt/rfc"
    n.credentials = [Credentials(username="u", password="p", verified=True)]
    route = find_wsrfc_route_for_node(state, n)
    assert route is not None
    assert route["host"] == "proxy.example"
    assert route["port"] == 443
    assert route["path"] == "/alt/rfc"


def test_route_tls_verify_default_true():
    state, n = _state_with_node()
    n.wsrfc_available = True
    n.wsrfc_info = {"host": "10.0.0.1", "port": 8000, "path": "/sap/bc/rfc"}
    n.wsrfc_opt_in = True  # PR 5g — opt-in required for wsRFC route
    n.credentials = [Credentials(username="u", password="p", verified=True)]
    # Default — wsrfc_tls_verify not set explicitly, defaults to True
    route = find_wsrfc_route_for_node(state, n)
    assert route["tls_verify"] is True


def test_route_tls_verify_propagates_false():
    state, n = _state_with_node()
    n.wsrfc_available = True
    n.wsrfc_tls_verify = False
    n.wsrfc_info = {"host": "10.0.0.1", "port": 8000, "path": "/sap/bc/rfc"}
    n.wsrfc_opt_in = True  # PR 5g — opt-in required for wsRFC route
    n.credentials = [Credentials(username="u", password="p", verified=True)]
    route = find_wsrfc_route_for_node(state, n)
    assert route["tls_verify"] is False


# ---------------------------------------------------------------------------
# _wsrfc_route_override — context manager
# ---------------------------------------------------------------------------

def test_override_mutates_and_restores_all_four_fields():
    n = SAPNode(sid="S4H", ip="10.0.0.1")
    n.wsrfc_override = "wss://orig:443/old"
    n.wsrfc_tls_verify = True
    n.wsrfc_available = False
    n.wsrfc_info = {"foo": "bar"}
    route = {"host": "new.example", "port": 9999, "path": "/new/rfc",
             "tls_verify": False, "client": "001", "user": "u", "password": "p"}
    with sapmap_exploit._wsrfc_route_override(n, route):
        assert n.wsrfc_override == "wss://new.example:9999/new/rfc"
        assert n.wsrfc_tls_verify is False
        assert n.wsrfc_available is True
        # Prior info is preserved alongside the new keys
        assert n.wsrfc_info["foo"] == "bar"
        assert n.wsrfc_info["host"] == "new.example"
        assert n.wsrfc_info["port"] == 9999
    # All four restored
    assert n.wsrfc_override == "wss://orig:443/old"
    assert n.wsrfc_tls_verify is True
    assert n.wsrfc_available is False
    assert n.wsrfc_info == {"foo": "bar"}


def test_override_noop_on_none_route():
    """route=None is a signal that the node's own wsRFC state is what
    should fire — the context manager must NOT touch the fields."""
    n = SAPNode(sid="S4H", ip="10.0.0.1")
    n.wsrfc_override = "wss://orig:443/old"
    n.wsrfc_tls_verify = False
    before = (n.wsrfc_override, n.wsrfc_tls_verify,
              n.wsrfc_available, dict(n.wsrfc_info))
    with sapmap_exploit._wsrfc_route_override(n, None):
        pass
    after = (n.wsrfc_override, n.wsrfc_tls_verify,
             n.wsrfc_available, dict(n.wsrfc_info))
    assert before == after


def test_override_restores_even_on_exception():
    n = SAPNode(sid="S4H", ip="10.0.0.1")
    n.wsrfc_override = "wss://orig:443/old"
    route = {"host": "x", "port": 1, "path": "/p", "tls_verify": True,
             "client": "", "user": "", "password": ""}
    try:
        with sapmap_exploit._wsrfc_route_override(n, route):
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    assert n.wsrfc_override == "wss://orig:443/old"


# ---------------------------------------------------------------------------
# execute_os_command — prefer="wsrfc" / wsrfc_route= routing
# ---------------------------------------------------------------------------

def _mock_execute_local_command(monkeypatch, captured):
    """Replace sapmap_rfc.execute_local_command with a capturing stub.

    Deliberately does NOT set a ``channel`` key — that's the dispatcher's
    job via ``setdefault``, and setting it here would mask a regression
    where the dispatcher stops tagging the channel.  Mirrors the real
    ``execute_local_command`` return shape (which is channel-agnostic).
    """
    def _factory(node, command, params, creds=None, long_params=None):
        captured["node_wshost_during_call"]  = getattr(
            node, "wsrfc_override", "")
        captured["node_wsrfc_available"]     = getattr(
            node, "wsrfc_available", False)
        captured["command"]                   = command
        captured["params"]                    = params
        captured["creds"]                     = creds
        return {"success": True, "output": [f"ran: {command}"], "error": ""}
    # module-object form per project memory wsrfc_305_detection
    monkeypatch.setattr(sapmap_exploit.sapmap_rfc,
                        "execute_local_command", _factory)


def test_execute_os_command_prefer_wsrfc_uses_route(monkeypatch):
    captured = {}
    _mock_execute_local_command(monkeypatch, captured)
    # Mock gateway probe to say gateway IS reachable — explicit prefer
    # must still route via wsRFC regardless.
    monkeypatch.setattr(sapmap_exploit, "_gateway_port_reachable",
                        lambda n, timeout=2.0: True)
    n = SAPNode(sid="S4H", ip="10.0.0.1")
    n.wsrfc_available = False  # no node-side wsrfc; the ROUTE is what drives
    route = {"host": "new.example", "port": 9999, "path": "/alt/rfc",
             "tls_verify": False, "client": "001",
             "user": "SAPMAP00", "password": "x"}
    creds = Credentials(username="SAPMAP00", password="x", client="001",
                         instance_nr="00")
    res = sapmap_exploit.execute_os_command(
        n, "whoami", "", creds=creds, prefer="wsrfc", wsrfc_route=route)
    assert res["success"] is True
    assert res["channel"] == "wsrfc"
    # Inside the call the override was set; it's restored on exit
    assert captured["node_wshost_during_call"] == "wss://new.example:9999/alt/rfc"
    assert captured["node_wsrfc_available"] is True
    # Restored after the call
    assert n.wsrfc_override == ""
    assert n.wsrfc_available is False


def test_execute_os_command_cached_wsrfc_route_picked_up(monkeypatch):
    captured = {}
    _mock_execute_local_command(monkeypatch, captured)
    monkeypatch.setattr(sapmap_exploit, "_gateway_port_reachable",
                        lambda n, timeout=2.0: False)
    n = SAPNode(sid="S4H", ip="10.0.0.1")
    # Mimic an orchestrator stashing a route:
    n._cached_wsrfc_route = {
        "host": "cached.example", "port": 443, "path": "/sap/bc/rfc",
        "tls_verify": True, "client": "001",
        "user": "SAPMAP00", "password": "x"}
    creds = Credentials(username="SAPMAP00", password="x", client="001",
                         instance_nr="00")
    res = sapmap_exploit.execute_os_command(n, "id", "", creds=creds)
    # Gateway is "down", cached route picked up → dispatcher took wsrfc path
    assert res["channel"] == "wsrfc"
    assert "cached.example" in captured["node_wshost_during_call"]


def test_execute_os_command_without_wsrfc_hints_skips_wsrfc_branch(monkeypatch):
    """A node with no wsrfc state + no explicit route + no cached route
    must NOT enter the wsrfc branch — regression guard."""
    captured = {}
    _mock_execute_local_command(monkeypatch, captured)
    monkeypatch.setattr(sapmap_exploit, "_gateway_port_reachable",
                        lambda n, timeout=2.0: True)
    # execute_gw_command returns a sentinel so we can tell which branch ran
    monkeypatch.setattr(sapmap_exploit, "execute_gw_command",
                        lambda n, c, p, long_params=None:
                        {"success": True, "output": ["gw-branch"],
                         "error": "", "channel": "gw_sapxpg"})
    # Also ensure the selector default doesn't route us via sxpg
    import sapmap_evasion
    monkeypatch.setattr(sapmap_evasion, "effective_os_exec_channel",
                        lambda *a, **k: ("gw_sapxpg", "test-default"))
    n = SAPNode(sid="S4H", ip="10.0.0.1")
    res = sapmap_exploit.execute_os_command(n, "whoami", "")
    # The wsrfc branch should NOT have been taken
    assert captured == {}
    assert res["channel"] == "gw_sapxpg"


# ---------------------------------------------------------------------------
# MCP exec_command source-level: method=wsrfc documented
# ---------------------------------------------------------------------------

def test_mcp_exec_command_documents_wsrfc_method():
    src = (_ROOT / "modules/mcp/sapmap_mcp_server.py").read_text()
    # Both the method enum (gateway, sxpg, ..., wsrfc) and the per-method
    # paragraph should mention wsrfc.
    assert "soap_rfc, wsrfc" in src
    assert "WebSocket RFC" in src
    assert "/sap/bc/rfc" in src
    assert "SAP KBA 3333728" in src


# ---------------------------------------------------------------------------
# GUI exec modal source-level: option and visibility gate
# ---------------------------------------------------------------------------

def test_gui_exec_modal_has_wsrfc_option():
    import sapmap_html
    html = sapmap_html.get_html()
    assert 'option value="wsrfc"' in html
    assert 'SXPG over WebSocket RFC' in html


def test_gui_exec_modal_wsrfc_visibility_gate_present():
    import sapmap_html
    html = sapmap_html.get_html()
    # The gate logic should reference wsrfc_available / wsrfc_override
    # + a verified cred predicate.
    assert "wsrfc_available" in html and "wsrfc_override" in html
    assert "hasWsrfcRoute" in html
