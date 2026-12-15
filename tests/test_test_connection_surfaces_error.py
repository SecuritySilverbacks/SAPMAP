"""Regression: Test Connection must surface the full remedy text on failure.

The Provide Credentials modal's "Test Connection" button hits
POST /api/node/<sid>/credentials with test_only=True and renders
``res.message`` verbatim.  Prior to this fix the handler returned the
hardcoded string ``"Failed"`` on any failure, throwing away the
multi-paragraph remedy text SAPMAP's wsRFC dial seam raises for the
embedded-LOGON pattern (sapmap_rfc.py around the
``_is_wsrfc_embedded_logon`` branch — password-expiration /
security-policy / ``rfc/websocket/external_active`` / UCON / "Disable
wsRFC for this host").  This left the operator with nothing actionable
in the modal even though the dial seam HAD produced a crisp remedy.

Two layers are pinned:

1. ``sapmap_rfc.test_connection(..., return_error=True)`` must return a
   ``(bool, str)`` tuple with the full exception text on failure.
2. The ``/api/node/<sid>/credentials`` endpoint with ``test_only=True``
   must pass that string through as ``message`` instead of "Failed".
"""

from __future__ import annotations

import json
import re
from unittest.mock import patch, MagicMock

from sapmap_models import SAPNode, Credentials
import sapmap_rfc


_WSRFC_REMEDY = (
    "S4H: wsRFC LOGON authenticated but the embedded RFCPING was "
    "rejected by the server (ABAPRuntimeError: Name or password is "
    "incorrect (repeat logon)).\n"
    "  See the usual contributing factors: password past "
    "login/password_expiration_time, SECURITY POLICY, UCON WebSocket "
    "RFC scenario, rfc/websocket/external_active."
)


def _make_node():
    return SAPNode(sid="S4H", hostname="s4h.lab", ip="192.168.2.209")


def test_test_connection_returns_tuple_when_return_error_true_and_fails():
    """return_error=True + ping failure → (False, err_msg) with the
    dial seam's own text, not a hardcoded placeholder."""
    node = _make_node()
    creds = Credentials(username="joris", password="x", client="001",
                        instance_nr="00")

    with patch.object(sapmap_rfc, "_get_connection") as mock_gc:
        mock_gc.side_effect = RuntimeError(_WSRFC_REMEDY)
        ok, err_msg = sapmap_rfc.test_connection(
            node, creds, return_error=True)

    assert ok is False
    assert isinstance(err_msg, str) and err_msg
    # The whole remedy paragraph must flow through — not just a word of it.
    assert "wsRFC LOGON authenticated" in err_msg
    assert "rfc/websocket/external_active" in err_msg
    assert "UCON" in err_msg
    # And it must NOT have been replaced by a placeholder.
    assert err_msg.lower() != "failed"


def test_test_connection_returns_tuple_when_return_error_true_and_succeeds():
    """return_error=True + ping success → (True, "")."""
    node = _make_node()
    creds = Credentials(username="joris", password="x", client="001",
                        instance_nr="00")

    fake_conn = MagicMock()
    fake_conn.ping_verbose.return_value = (True, "", "")
    cm = MagicMock()
    cm.__enter__ = MagicMock(return_value=fake_conn)
    cm.__exit__ = MagicMock(return_value=False)

    with patch.object(sapmap_rfc, "_get_connection", return_value=cm):
        ok, err_msg = sapmap_rfc.test_connection(
            node, creds, return_error=True)

    assert ok is True
    assert err_msg == ""


def test_test_connection_default_signature_still_returns_bool():
    """Backward-compat: without return_error, keep the bool signature
    (~200 call sites across the codebase depend on it)."""
    node = _make_node()
    creds = Credentials(username="joris", password="x", client="001",
                        instance_nr="00")

    with patch.object(sapmap_rfc, "_get_connection") as mock_gc:
        mock_gc.side_effect = RuntimeError("boom")
        result = sapmap_rfc.test_connection(node, creds)

    assert result is False  # NOT a tuple


def test_credentials_endpoint_surfaces_wsrfc_remedy_in_message():
    """The /api/node/<sid>/credentials endpoint with test_only=True must
    put the dial seam's full remedy text into `message`, not "Failed".

    Uses the real `create_app(SAPMAPApi())` wiring so the regression is
    pinned at the HTTP seam the browser actually hits, not a unit mock
    of the handler closure.
    """
    from unittest.mock import patch
    import sapmap_gui
    import sapmap_exploit

    api = sapmap_gui.SAPMAPApi()
    api.state.add_node(_make_node())
    app = sapmap_gui.create_app(api)

    body = {
        "username": "joris", "password": "x",
        "client": "001", "instance_nr": "00",
        "test_only": True,
    }

    # Force the gateway-reachable path so we hit sapmap_rfc.test_connection
    # (not the SOAP RFC_PING fallback).  Patch request/response on the
    # `sapmap_gui` module itself — the handler imports them at module
    # load time (`from bottle import request, response`), so patching
    # `bottle.request` would not reach the handler's bound name.
    with patch.object(sapmap_exploit, "_gateway_port_reachable",
                      return_value=True), \
         patch.object(sapmap_rfc, "_get_connection") as mock_gc, \
         patch.object(sapmap_gui, "request") as mock_req, \
         patch.object(sapmap_gui, "response") as mock_resp:
        mock_gc.side_effect = RuntimeError(_WSRFC_REMEDY)
        mock_req.json = body
        mock_resp.content_type = None

        route = None
        for r in app.routes:
            if r.rule == "/api/node/<sid>/credentials" and r.method == "POST":
                route = r
                break
        assert route is not None, "credentials route not found"
        raw = route.callback("S4H")
        payload = json.loads(raw)

    assert payload["success"] is False
    msg = payload["message"]
    assert isinstance(msg, str) and msg
    # The whole remedy paragraph flows through to the modal.
    assert "wsRFC LOGON authenticated" in msg
    assert "rfc/websocket/external_active" in msg
    # Must NOT be the old placeholder.
    assert msg.lower() != "failed"
