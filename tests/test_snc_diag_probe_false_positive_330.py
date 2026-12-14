"""Issue #330 — DIAG-based SNC "enabled" false-positive tests.

A4H lab run 2026-12-14 proved that SAPMAP was stamping ``SNC: enabled``
on systems with ``snc/enable=0`` and SNC gateway port 4800 closed.
The DIAG dispatcher at 32NN echoes a SAPSNCFrame regardless of
``snc/enable`` (kernel links SNC wire handlers unconditionally), and
the previous probe promoted any such echo — plus a loose text match
on dispatcher diagnostic text — to ``enabled=True``.

The fix centralizes the gate in ``_result_from_frame``:
    enabled = (frame_type == SNC_FRAME_ACCEPT) AND any_qop_bit_set
Non-ACCEPT frames (REJECTED 0x0c, INIT_ACK 0x03) are recorded with a
``non_accept_frame_type_*`` error marker. ACCEPT-with-all-zero-QoP
(the A4H smoking gun) is treated as a carrier echo, not a real
negotiation, and downgraded to ``enabled=False`` with
``accepted_frame_with_zero_qop`` error.

Tests exercise the parser gate end-to-end without opening a socket.
"""
from __future__ import annotations

import pytest

from modules.protocols import sap_snc
from modules.protocols.sap_snc import (
    SNC_FRAME_ACCEPT, SNC_FRAME_INIT_ACK, SNC_FRAME_REJECTED,
    _build_snc_frame, _parse_snc_frame, _result_from_frame,
    _empty_result, _diag_snc_error, scan_snc_diag, scan_snc_router,
)


# --------------------------------------------------------------------------
# _result_from_frame — direct unit tests on the gate
# --------------------------------------------------------------------------


def _parse(blob: bytes) -> dict:
    """Helper — parse a crafted SNCFrame and return its dict."""
    out = _parse_snc_frame(blob)
    assert out is not None, "test-crafted frame must parse"
    return out


def test_accept_with_qop_privacy_is_enabled():
    """A real ACCEPT handshake carries non-zero QoP — positive."""
    # QoP byte layout (from _parse_snc_frame):
    #   use = (byte & 0b1100000) >> 5    → put 3 in bits 5-6: 0b1100000 = 0x60
    #   max = (byte & 0b0011000) >> 3    → put 3 in bits 3-4: 0b0011000 = 0x18
    #   min = (byte & 0b0000110) >> 1    → put 3 in bits 1-2: 0b0000110 = 0x06
    # flags high byte is other metadata; QoP sits in the low byte.
    flags = 0x60 | 0x18 | 0x06   # QoP use=max=min=3 (PRIVACY)
    frame_blob = _build_snc_frame(
        flags=flags, ext_fields=b"",
        frame_type=SNC_FRAME_ACCEPT)
    frame = _parse(frame_blob)
    base = _empty_result("diag", "h", 0)
    _result_from_frame(base, frame)
    assert base["enabled"] is True
    assert base["frame_type"] == SNC_FRAME_ACCEPT
    assert base["qop_use"] == 3
    assert base["qop_max"] == 3
    assert base["qop_min"] == 3
    assert base["error"] == ""


def test_accept_with_zero_qop_is_downgraded_to_disabled():
    """The A4H smoking gun — ACCEPT frame echoed by a non-SNC
    dispatcher, all-zero QoP. Previously greenlit; now downgraded."""
    frame_blob = _build_snc_frame(
        flags=0x00, ext_fields=b"",
        frame_type=SNC_FRAME_ACCEPT)
    frame = _parse(frame_blob)
    base = _empty_result("diag", "h", 0)
    _result_from_frame(base, frame)
    assert base["enabled"] is False, \
        "zero-QoP ACCEPT must be downgraded — no real negotiation"
    assert base["qop_use"] == 0
    assert base["qop_max"] == 0
    assert base["qop_min"] == 0
    assert "accepted_frame_with_zero_qop" in base["error"]


def test_rejected_frame_is_not_enabled():
    """REJECTED (0x0c) means the carrier speaks SNCFrame but did NOT
    complete the handshake. Previously greenlit by the unconditional
    override; now correctly reports enabled=False with a visible
    frame-type marker."""
    flags = 0x60 | 0x18 | 0x06   # non-zero QoP, still shouldn't matter
    frame_blob = _build_snc_frame(
        flags=flags, ext_fields=b"",
        frame_type=SNC_FRAME_REJECTED)
    frame = _parse(frame_blob)
    base = _empty_result("diag", "h", 0)
    _result_from_frame(base, frame)
    assert base["enabled"] is False
    assert base["frame_type"] == SNC_FRAME_REJECTED
    assert "non_accept_frame_type_0x0c" in base["error"]


def test_init_ack_frame_is_not_enabled():
    """INIT_ACK (0x03) is a mid-handshake acknowledgement. The
    dispatcher may echo one on a probe without ever completing an
    ACCEPT — also NOT positive confirmation."""
    frame_blob = _build_snc_frame(
        flags=0x00, ext_fields=b"",
        frame_type=SNC_FRAME_INIT_ACK)
    frame = _parse(frame_blob)
    base = _empty_result("diag", "h", 0)
    _result_from_frame(base, frame)
    assert base["enabled"] is False
    assert base["frame_type"] == SNC_FRAME_INIT_ACK
    assert "non_accept_frame_type_0x03" in base["error"]


# --------------------------------------------------------------------------
# scan_snc_diag — end-to-end via monkeypatched socket
# --------------------------------------------------------------------------


class _MockSocket:
    """Minimal socket stub: records the last send() and returns a
    pre-canned reply on recv()."""

    def __init__(self, reply: bytes):
        self._reply = reply
        self._sent = False

    def settimeout(self, _t):
        pass

    def sendall(self, _data):
        pass

    def recv(self, _n):
        if self._sent:
            return b""
        self._sent = True
        return self._reply

    def close(self):
        pass


def _make_diag_reply_with_frame(frame_blob: bytes) -> bytes:
    """Build the NI-length-prefixed byte string the DIAG probe expects
    to parse: just needs _parse_snc_frame to find the SNCFRAME eye-
    catcher inside ``reply``. Strict shape not required — the parser
    greps for the eye-catcher."""
    import struct
    # Ensure len(reply) >= 12 (scan_snc_diag requires 12-byte minimum)
    envelope = b"\x00" * 20 + frame_blob
    return struct.pack("!I", len(envelope)) + envelope


def _patch_socket(monkeypatch, reply: bytes):
    """Patch _open_socket + _send_recv so scan_snc_diag returns ``reply``
    verbatim from a single send/recv cycle."""
    monkeypatch.setattr(sap_snc, "_open_socket",
                         lambda *a, **k: _MockSocket(reply))
    monkeypatch.setattr(sap_snc, "_send_recv",
                         lambda sock, _msg: reply)


def test_scan_snc_diag_a4h_replay_zero_qop_accept_not_enabled(monkeypatch):
    """Simulate the A4H trace: dispatcher echoes an ACCEPT frame with
    zero QoP. Previously stamped enabled=True; now correctly False."""
    frame_blob = _build_snc_frame(
        flags=0x00, ext_fields=b"",
        frame_type=SNC_FRAME_ACCEPT)
    _patch_socket(monkeypatch,
                   _make_diag_reply_with_frame(frame_blob))

    result = scan_snc_diag("192.168.2.136", 3200, timeout=1.0)

    assert result["enabled"] is False, \
        "A4H-shape trace must produce enabled=False after #330 fix"
    assert result["frame_type"] == SNC_FRAME_ACCEPT
    assert "accepted_frame_with_zero_qop" in result["error"]


def test_scan_snc_diag_rejected_frame_not_enabled(monkeypatch):
    """REJECTED SNCFrame echo must not greenlight."""
    frame_blob = _build_snc_frame(
        flags=0x00, ext_fields=b"",
        frame_type=SNC_FRAME_REJECTED)
    _patch_socket(monkeypatch,
                   _make_diag_reply_with_frame(frame_blob))

    result = scan_snc_diag("192.168.2.136", 3200, timeout=1.0)

    assert result["enabled"] is False
    assert result["frame_type"] == SNC_FRAME_REJECTED
    assert "non_accept_frame_type" in result["error"]


def test_scan_snc_diag_real_accept_still_detected(monkeypatch):
    """A genuine ACCEPT handshake with non-zero QoP still greenlights
    — the fix tightens the gate without breaking the positive path.
    Skips Probe 2 (only_encrypted_gui) by failing its socket open —
    scan_snc_diag preserves the enabled=True verdict in that case."""
    flags = 0x60 | 0x18 | 0x06   # QoP 3/3/3 (PRIVACY)
    frame_blob = _build_snc_frame(
        flags=flags, ext_fields=b"",
        frame_type=SNC_FRAME_ACCEPT)
    reply = _make_diag_reply_with_frame(frame_blob)

    # First open returns the mock socket; second open (Probe 2)
    # raises so the probe path short-circuits with enabled=True
    # already locked in.
    opens = {"n": 0}

    def _open(*a, **k):
        opens["n"] += 1
        if opens["n"] == 1:
            return _MockSocket(reply)
        raise OSError("mock — second probe not under test")

    monkeypatch.setattr(sap_snc, "_open_socket", _open)
    monkeypatch.setattr(sap_snc, "_send_recv",
                         lambda sock, _msg: reply)

    result = scan_snc_diag("snc.enabled.target", 3200, timeout=1.0)

    assert result["enabled"] is True
    assert result["frame_type"] == SNC_FRAME_ACCEPT
    assert result["qop_use"] == 3
    assert result["qop_max"] == 3
    assert result["qop_min"] == 3
    # No error marker on a clean positive
    assert result["error"] == ""


def test_scan_snc_diag_text_only_signal_no_longer_greenlights(monkeypatch):
    """When the dispatcher returns NO SNCFrame but its text carries
    one of the ``_diag_snc_error`` phrases, the previous code
    stamped enabled=True. #330 downgrades to enabled=False with a
    visible error marker so operators know the signal was seen but
    isn't trusted standalone."""
    reply = b"\x00" * 20 + \
        "Security Network Layer (SNC) error — probe rejected".encode(
            "utf-16-le")
    import struct
    envelope = struct.pack("!I", len(reply)) + reply
    _patch_socket(monkeypatch, envelope)

    # Sanity: _diag_snc_error itself still returns True — we didn't
    # delete the function, just changed what the probe does with it.
    assert _diag_snc_error(reply) is True

    result = scan_snc_diag("noisy.disp", 3200, timeout=1.0)

    assert result["enabled"] is False
    assert "snc_text_marker_without_frame" in result["error"]


# --------------------------------------------------------------------------
# scan_snc_router — mirror fix
# --------------------------------------------------------------------------


def test_scan_snc_router_zero_qop_accept_not_enabled(monkeypatch):
    frame_blob = _build_snc_frame(
        flags=0x00, ext_fields=b"",
        frame_type=SNC_FRAME_ACCEPT)
    _patch_socket(monkeypatch,
                   _make_diag_reply_with_frame(frame_blob))

    result = scan_snc_router("192.168.2.209", 3299, timeout=1.0)

    assert result["enabled"] is False
    assert result["frame_type"] == SNC_FRAME_ACCEPT
    assert "accepted_frame_with_zero_qop" in result["error"]


def test_scan_snc_router_rejected_frame_not_enabled(monkeypatch):
    frame_blob = _build_snc_frame(
        flags=0x00, ext_fields=b"",
        frame_type=SNC_FRAME_REJECTED)
    _patch_socket(monkeypatch,
                   _make_diag_reply_with_frame(frame_blob))

    result = scan_snc_router("192.168.2.209", 3299, timeout=1.0)

    assert result["enabled"] is False
    assert result["frame_type"] == SNC_FRAME_REJECTED
    assert "non_accept_frame_type" in result["error"]


def test_scan_snc_router_real_accept_still_detected(monkeypatch):
    flags = 0x60 | 0x18 | 0x06   # QoP 3/3/3
    frame_blob = _build_snc_frame(
        flags=flags, ext_fields=b"",
        frame_type=SNC_FRAME_ACCEPT)
    _patch_socket(monkeypatch,
                   _make_diag_reply_with_frame(frame_blob))

    result = scan_snc_router("snc.router", 3299, timeout=1.0)

    assert result["enabled"] is True
    assert result["frame_type"] == SNC_FRAME_ACCEPT
    assert result["qop_use"] == 3


# --------------------------------------------------------------------------
# frame_type is always present in _empty_result (new field, must not
# be omitted by downstream callers that construct results manually)
# --------------------------------------------------------------------------


def test_empty_result_has_frame_type_key():
    r = _empty_result("diag", "h", 3200)
    assert "frame_type" in r
    assert r["frame_type"] == 0
