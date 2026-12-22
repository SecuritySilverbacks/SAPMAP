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


def _fake_connection_cm(ping_verbose_return):
    """Build a context-manager stand-in whose ``ping_verbose()`` returns
    whatever the test needs — simulates the LOGON having succeeded
    (`__enter__` returns normally) while the standalone RFCPING behaves
    per the test case."""
    fake_conn = MagicMock()
    fake_conn.ping_verbose.return_value = ping_verbose_return
    cm = MagicMock()
    cm.__enter__ = MagicMock(return_value=fake_conn)
    cm.__exit__ = MagicMock(return_value=False)
    return cm, fake_conn


def test_test_connection_tolerates_rfc_ping_parse_error_on_old_kernel():
    """WAS 7.00 / kernel 700 regression: saprfclib's standalone
    ``_rfcping_ok`` raises ValueError when the server's RFCPING reply
    lacks the expected 0x0420 return-code TLV.  Since the LOGON
    embedding already authenticated the session (otherwise LogonError
    would have raised from ``__enter__`` first), the credentials are
    confirmed — ``test_connection`` must mirror the ``RFC_NO_AUTHORITY``
    whitelist pattern and return success with just an advisory, not a
    bogus failure that the Provide Credentials modal shows as a crash.
    """
    node = _make_node()
    creds = Credentials(username="sapadm", password="x", client="001",
                        instance_nr="00")

    cm, _fake = _fake_connection_cm((
        False,
        "RFC_PING_PARSE_ERROR",
        "RFCPING response missing return-code TLV 0x0420",
    ))
    with patch.object(sapmap_rfc, "_get_connection", return_value=cm):
        ok, err_msg = sapmap_rfc.test_connection(
            node, creds, return_error=True)

    assert ok is True, f"expected success, got detail={err_msg!r}"
    assert err_msg == ""
    assert creds.verified is True


def test_test_connection_tolerates_rfc_no_authority():
    """Sibling pin for the existing RFC_NO_AUTHORITY whitelist — also
    previously unpinned.  A role-limited user (e.g. TMSADM) whose
    credentials are correct but who lacks S_RFC on function group
    SRFC/RFCPING must still be treated as logon-confirmed.
    """
    node = _make_node()
    creds = Credentials(username="TMSADM", password="x", client="001",
                        instance_nr="00")

    cm, _fake = _fake_connection_cm((
        False,
        "RFC_NO_AUTHORITY",
        "No RFC authorization for function module RFCPING.",
    ))
    with patch.object(sapmap_rfc, "_get_connection", return_value=cm):
        ok, err_msg = sapmap_rfc.test_connection(
            node, creds, return_error=True)

    assert ok is True
    assert err_msg == ""
    assert creds.verified is True


def test_test_connection_still_fails_on_generic_ping_error():
    """Negative pin — a genuinely novel ping failure (neither the auth-
    deny nor the TLV-parse whitelist) must still land in the fail path
    with the err_key carried through, so the operator sees what the
    backend reported instead of a silent false success."""
    node = _make_node()
    creds = Credentials(username="sapadm", password="x", client="001",
                        instance_nr="00")

    cm, _fake = _fake_connection_cm((
        False,
        "RFC_COMMUNICATION_FAILURE",
        "Connection closed by remote peer",
    ))
    with patch.object(sapmap_rfc, "_get_connection", return_value=cm):
        ok, err_msg = sapmap_rfc.test_connection(
            node, creds, return_error=True)

    assert ok is False
    assert "RFC_COMMUNICATION_FAILURE" in err_msg
    assert "Connection closed" in err_msg
    assert creds.verified is False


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
