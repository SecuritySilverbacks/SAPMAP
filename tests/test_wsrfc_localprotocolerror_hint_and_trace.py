"""Regressions for the two UX fixes around saprfclib's opaque wsRFC
``LocalProtocolError`` (upstream randomstr1ng/saprfclib#135):

1. ``_hint_for_wsrfc_local_protocol_error`` translates the opaque
   wrapper string into actionable guidance (fallback-method pointer,
   Disable-wsRFC ctx-menu, upstream issue link, trace-capture env var).
   Pinned so a future refactor that re-opaques the message is caught.

2. ``create_tcpip_destination``'s error path surfaces the hinted text
   when the raw exception matches, keeping bulk callers'
   ``result["message"]`` operator-readable.

3. ``sap_rfc_pure._resolve_saprfclib_trace_path`` honors
   ``SAPMAP_SAPRFCLIB_TRACE`` — directory → per-connection filename,
   specific path → shared file, unset → disabled, bad path → warns +
   disabled rather than crashing the connection.
"""

from __future__ import annotations

import os
import re
from unittest.mock import patch, MagicMock

import pytest

import sapmap_rfc
from sapmap_models import SAPNode, Credentials
from sapmap_rfc import (
    _hint_for_wsrfc_local_protocol_error,
    _WSRFC_LOCAL_PROTOCOL_MARKER,
    create_tcpip_destination,
)


# Pre-0.2.5 wrapper: opaque LocalProtocolError, no server-side detail.
_SAMPLE_OPAQUE_ERROR = (
    "WebSocketError: WebSocket send failed: LocalProtocolError")

# saprfclib 0.2.5+ (randomstr1ng/saprfclib#135): send after the peer closed
# the session now carries the close code and reason verbatim.
_SAMPLE_025_PEER_CLOSED = (
    "WebSocketError: WebSocket send failed: the session was already closed "
    "(WebSocket closed by peer (code 1000) reason='session over'); "
    "connection state REMOTE_CLOSING")

# saprfclib 0.2.5+: send after the local state left OPEN but no close
# frame was yet received — the connection state and wsproto's own message
# are named instead.
_SAMPLE_025_STATE_ONLY = (
    "WebSocketError: WebSocket send failed in connection state "
    "LOCAL_CLOSING: Event CloseConnection cannot be sent in state "
    "LOCAL_CLOSING.")


def _make_node():
    return SAPNode(sid="S4H", hostname="s4h.lab", ip="192.168.2.209")


# ---------------------------------------------------------------------------
# Hint formatter
# ---------------------------------------------------------------------------

def test_hint_returns_empty_string_when_pattern_does_not_match():
    """Non-matching errors must not trigger the hint — callers rely on
    the empty-string sentinel to decide whether to keep the raw text."""
    node = _make_node()
    for msg in (
        "",
        "LogonError: Name or password is incorrect",
        "CommunicationError: connection refused",
        "WebSocketError: WebSocket closed by peer (code 1000)",  # different shape
    ):
        assert _hint_for_wsrfc_local_protocol_error(
            node, "DEST_RFC_TCPIP_CREATE", msg) == "", f"{msg!r} matched"


def test_hint_fires_on_the_opaque_marker_string():
    node = _make_node()
    hint = _hint_for_wsrfc_local_protocol_error(
        node, "DEST_RFC_TCPIP_CREATE", _SAMPLE_OPAQUE_ERROR)
    assert hint, "hint must be non-empty when the marker matches"

    # Everything an operator needs to act on must appear.
    hint_lower = hint.lower()
    assert "S4H" in hint
    assert "DEST_RFC_TCPIP_CREATE" in hint
    assert "classic cpic" in hint_lower
    assert "disable wsrfc" in hint_lower
    assert "SAPMAP_SAPRFCLIB_TRACE" in hint
    assert "randomstr1ng/saprfclib#135" in hint

    # The raw opaque marker survives embedded (for operator Ctrl-F) but is
    # NOT the whole message.
    assert _WSRFC_LOCAL_PROTOCOL_MARKER in hint
    assert len(hint) > len(_SAMPLE_OPAQUE_ERROR) * 3


@pytest.mark.parametrize("raw_error, expected_detail", [
    pytest.param(
        _SAMPLE_025_PEER_CLOSED,
        "code 1000",
        id="peer-close-with-code-and-reason",
    ),
    pytest.param(
        _SAMPLE_025_STATE_ONLY,
        "LOCAL_CLOSING",
        id="state-only-no-close-frame-yet",
    ),
])
def test_hint_fires_on_saprfclib_025_error_shapes(raw_error, expected_detail):
    """0.2.5+ enriched the opaque LocalProtocolError into two concrete
    shapes (see randomstr1ng/saprfclib#135).  The hint helper must match
    both — the ``WebSocket send failed`` prefix is the invariant — AND
    pass the server's own detail through verbatim via ``Raw:`` so a
    technical user still sees what the peer said."""
    node = _make_node()
    hint = _hint_for_wsrfc_local_protocol_error(
        node, "DEST_RFC_TCPIP_CREATE", raw_error)

    assert hint, f"hint must fire on 0.2.5 shape: {raw_error!r}"
    assert expected_detail in hint, (
        f"server's own detail must survive in the hint; "
        f"missing {expected_detail!r} from:\n{hint}")

    # Core operator-facing content still appears regardless of shape.
    hint_lower = hint.lower()
    assert "S4H" in hint
    assert "DEST_RFC_TCPIP_CREATE" in hint
    assert "classic cpic" in hint_lower
    assert "disable wsrfc" in hint_lower
    assert "SAPMAP_SAPRFCLIB_TRACE" in hint
    assert "randomstr1ng/saprfclib#135" in hint


def test_create_tcpip_destination_surfaces_hint_on_opaque_error():
    """End-to-end: the public result["message"] must carry the hint
    text when the underlying saprfclib call raises LocalProtocolError,
    not the raw wrapper string."""
    node = _make_node()
    creds = Credentials(username="joris", password="x", client="001",
                        instance_nr="00")

    with patch.object(sapmap_rfc, "_get_connection") as mock_gc:
        mock_gc.side_effect = RuntimeError(_SAMPLE_OPAQUE_ERROR)
        result = create_tcpip_destination(
            node, target_host="192.168.2.209", target_sid="S4H",
            target_gw_port="3300", creds=creds)

    assert result["success"] is False
    msg = result["message"]
    msg_lower = msg.lower()
    assert "DEST_RFC_TCPIP_CREATE" in msg
    assert "classic cpic" in msg_lower
    assert "disable wsrfc" in msg_lower
    # The raw sentinel is NOT what the operator ends up reading in
    # isolation — it's embedded in the richer hint.
    assert msg != _SAMPLE_OPAQUE_ERROR
    assert len(msg) > len(_SAMPLE_OPAQUE_ERROR) * 3


def test_create_tcpip_destination_keeps_raw_text_for_other_errors():
    """Non-matching errors must pass through unchanged — the hint is
    opt-in and must not swallow unrelated failure modes."""
    node = _make_node()
    creds = Credentials(username="joris", password="x", client="001",
                        instance_nr="00")

    other = "LogonError: Name or password is incorrect"
    with patch.object(sapmap_rfc, "_get_connection") as mock_gc:
        mock_gc.side_effect = RuntimeError(other)
        result = create_tcpip_destination(
            node, target_host="192.168.2.209", target_sid="S4H",
            target_gw_port="3300", creds=creds)

    assert result["success"] is False
    assert other in result["message"]


# ---------------------------------------------------------------------------
# RfcTrace env-var resolver
# ---------------------------------------------------------------------------

def test_trace_path_unset_env_returns_empty(monkeypatch):
    import sap_rfc_pure
    monkeypatch.delenv(sap_rfc_pure._SAPRFCLIB_TRACE_ENV, raising=False)
    assert sap_rfc_pure._resolve_saprfclib_trace_path() == ""


def test_trace_path_directory_yields_unique_file_per_call(tmp_path,
                                                           monkeypatch):
    import sap_rfc_pure
    monkeypatch.setenv(sap_rfc_pure._SAPRFCLIB_TRACE_ENV, str(tmp_path))

    paths = {sap_rfc_pure._resolve_saprfclib_trace_path()
             for _ in range(5)}

    assert len(paths) == 5, "each connection must get its own trace file"
    for p in paths:
        assert p.startswith(str(tmp_path))
        # rfc_<pid>_<ts>_<counter>.trc — pid is positive, ts and counter
        # are non-negative integers; the counter is global and may be
        # anywhere > 0 depending on other tests in the session.
        assert re.search(r"rfc_\d+_\d+_\d+\.trc$", p), p


def test_trace_path_specific_file_returns_that_file(tmp_path,
                                                     monkeypatch):
    import sap_rfc_pure
    target = str(tmp_path / "sapmap_trace.trc")
    monkeypatch.setenv(sap_rfc_pure._SAPRFCLIB_TRACE_ENV, target)
    # Same specific path returned on every call — RfcTrace serialises
    # writes internally so sharing is safe.
    assert sap_rfc_pure._resolve_saprfclib_trace_path() == target
    assert sap_rfc_pure._resolve_saprfclib_trace_path() == target


def test_trace_path_creates_missing_parent_directory(tmp_path,
                                                      monkeypatch):
    import sap_rfc_pure
    target = str(tmp_path / "nested" / "deeper" / "trace.trc")
    monkeypatch.setenv(sap_rfc_pure._SAPRFCLIB_TRACE_ENV, target)

    assert sap_rfc_pure._resolve_saprfclib_trace_path() == target
    assert os.path.isdir(os.path.dirname(target)), \
        "parent dir must be created so RfcTrace can open the file"
