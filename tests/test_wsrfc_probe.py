"""Unit tests for the pre-auth WebSocket-RFC probe (issue #305).

All network I/O is mocked — no real sockets, no real TLS handshake.
See memory ``flaky_test_patterns_clock_and_tls`` for why: real-loopback
TLS handshakes race under suite load, so the project standard is to
mock ``socket.socket`` and ``ssl.SSLContext.wrap_socket``.
"""
from __future__ import annotations

import base64
import hashlib
import ssl
import socket
import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modules  # noqa: F401 — registers modules/* subdir paths

from sap_wsrfc_probe import (
    fingerprint_wsrfc,
    WSRFC_DEFAULT_PATH,
    CLASS_CONFIRMED, CLASS_INVALID_ACCEPT, CLASS_ENDPOINT_DISABLED,
    CLASS_UPGRADE_DENIED, CLASS_NON_SAP, CLASS_ERROR,
    _expected_accept, _parse_http_response, _classify,
)


# ---------------------------------------------------------------------------
# Internal-helper correctness
# ---------------------------------------------------------------------------

def test_expected_accept_matches_rfc_6455_example():
    # RFC 6455 § 1.3 worked example: key "dGhlIHNhbXBsZSBub25jZQ==" →
    # expected accept "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".
    assert _expected_accept("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


def test_parse_http_response_lower_cases_headers():
    hdr = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: Upgrade"
    status, reason, headers = _parse_http_response(hdr)
    assert status == 101 and reason == "Switching Protocols"
    assert headers["upgrade"] == "WebSocket"
    assert headers["connection"] == "Upgrade"


def test_parse_http_response_malformed_returns_minus_one():
    # Bytes that don't start with an HTTP status line.
    status, reason, headers = _parse_http_response(b"garbage not http at all")
    assert status == -1
    assert headers == {}


def test_classify_101_with_valid_accept():
    key = "dGhlIHNhbXBsZSBub25jZQ=="
    expected = _expected_accept(key)
    headers = {"sec-websocket-accept": expected, "upgrade": "websocket"}
    assert _classify(101, headers, expected) == CLASS_CONFIRMED


def test_classify_101_with_invalid_accept_detects_impostor():
    headers = {"sec-websocket-accept": "WRONG=", "upgrade": "websocket"}
    assert _classify(101, headers, "RIGHT=") == CLASS_INVALID_ACCEPT


def test_classify_404_with_icm_err_id_is_endpoint_disabled():
    headers = {"x-sap-icm-err-id": "some_icm_err", "content-type": "text/html"}
    assert _classify(404, headers, "") == CLASS_ENDPOINT_DISABLED


def test_classify_400_with_upgrade_hint_is_upgrade_denied():
    headers = {"upgrade": "websocket", "content-type": "text/html"}
    assert _classify(400, headers, "") == CLASS_UPGRADE_DENIED


def test_classify_401_without_sap_hints_is_non_sap():
    # 401 WWW-Authenticate challenge on wsRFC path: on NW 7.54 the ICM
    # issues 101 unauthenticated (no challenge), so a 401 here is either a
    # Web-Dispatcher terminating the request or a non-SAP server.  Either
    # way it is NOT a confirmed wsRFC, so the classifier must say so.
    headers = {"www-authenticate": 'Basic realm="x"', "content-type": "text/html"}
    assert _classify(401, headers, "") == CLASS_NON_SAP


# ---------------------------------------------------------------------------
# End-to-end fingerprint_wsrfc with mocked transport
# ---------------------------------------------------------------------------

class _FakeSocket:
    """Minimal in-memory socket for the probe.  Records what was sent
    and returns a canned response as the next ``recv`` output.
    """
    def __init__(self, response: bytes):
        self._sent = bytearray()
        self._response = response
        self._reads = 0
        self._closed = False

    def settimeout(self, _t):   # pragma: no cover
        pass

    def connect(self, _addr):   # pragma: no cover
        pass

    def sendall(self, data):
        self._sent.extend(data)

    def recv(self, n):
        if self._reads == 0:
            self._reads += 1
            return self._response
        return b""

    def close(self):
        self._closed = True


def _canned_101(extracted_key: bytes) -> bytes:
    """Build a proper 101 with the Accept hash derived from the sent key."""
    import re as _re
    m = _re.search(rb"Sec-WebSocket-Key:\s*([A-Za-z0-9+/=]+)", extracted_key)
    key = m.group(1).decode("ascii") if m else "FAKEKEY"
    accept = base64.b64encode(hashlib.sha1(
        key.encode("ascii") + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    ).digest()).decode("ascii")
    hdr = (
        f"HTTP/1.1 101 Switching Protocols\r\n"
        f"upgrade: websocket\r\n"
        f"connection: Upgrade\r\n"
        f"sec-websocket-accept: {accept}\r\n"
        f"\r\n"
    ).encode("ascii")
    return hdr


class _TwoShotSocket:
    """Captures the sent request, then emits a canned 101 derived from the
    actual key we sent.  Lets us test the end-to-end valid-accept path with
    a real random key without racing network I/O.
    """
    def __init__(self):
        self._sent = bytearray()
        self._response = b""
        self._emitted = False
        self._closed = False
    def settimeout(self, _t): pass
    def connect(self, _addr): pass
    def sendall(self, data):
        self._sent.extend(data)
        self._response = _canned_101(bytes(self._sent))
    def recv(self, n):
        if not self._emitted:
            self._emitted = True
            return self._response
        return b""
    def close(self): self._closed = True


def test_fingerprint_confirmed_over_wss(monkeypatch):
    # First TLS attempt returns a proper 101.
    sock = _TwoShotSocket()
    monkeypatch.setattr("sap_wsrfc_probe.socket.socket", lambda *a, **k: sock)

    class _FakeSSL:
        def __init__(self, s): self._s = s
        def version(self): return "TLSv1.2"
        def cipher(self): return ("TLS_AES_128_GCM_SHA256", "TLSv1.2", 128)
        def getpeercert(self, binary_form=False):
            return b"DERBYTES" if binary_form else {"subject": [[("commonName", "s4h.example")]]}
        def settimeout(self, _t): pass
        def sendall(self, data): self._s.sendall(data)
        def recv(self, n): return self._s.recv(n)
        def close(self): self._s.close()

    def _wrap(sock_, server_hostname=None):
        return _FakeSSL(sock_)

    monkeypatch.setattr("ssl.SSLContext.wrap_socket", lambda self, s, server_hostname=None: _wrap(s, server_hostname))

    r = fingerprint_wsrfc("10.0.0.1", 443, timeout=1.0)
    assert r["classification"] == CLASS_CONFIRMED
    assert r["scheme"] == "wss"
    assert r["endpoint_url"] == "wss://10.0.0.1:443/sap/bc/rfc"
    assert r["tls"]["version"] == "TLSv1.2"
    assert r["tls"]["cipher"].startswith("TLS_")
    assert len(r["tls"]["cert_sha256_fp"]) == 64  # sha256 hex


def test_fingerprint_falls_back_to_plain_on_wrong_version_number(monkeypatch):
    # First TLS attempt raises WRONG_VERSION_NUMBER; second plain attempt
    # returns a proper 101.
    sockets = []
    def _new_socket(*a, **k):
        s = _TwoShotSocket()
        sockets.append(s)
        return s
    monkeypatch.setattr("sap_wsrfc_probe.socket.socket", _new_socket)

    def _tls_boom(self, s, server_hostname=None):
        raise ssl.SSLError("[SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1147)")
    monkeypatch.setattr("ssl.SSLContext.wrap_socket", _tls_boom)

    r = fingerprint_wsrfc("10.0.0.1", 8080, timeout=1.0)
    assert r["classification"] == CLASS_CONFIRMED
    assert r["scheme"] == "ws"                # fell back to plain
    assert r["endpoint_url"] == "ws://10.0.0.1:8080/sap/bc/rfc"
    assert r["tls"] == {}                     # no TLS facts on the plain path
    # attempts trail records both attempts in order
    assert [a["scheme"] for a in r["attempts"]] == ["wss", "ws"]
    assert r["attempts"][0]["classification"] == CLASS_ERROR
    assert "WRONG_VERSION_NUMBER" in r["attempts"][0]["error"]


def test_fingerprint_does_not_retry_on_cert_chain_failure(monkeypatch):
    # ssl error UNKNOWN_CA (or CERTIFICATE_VERIFY_FAILED) is NOT a
    # "plain HTTP" signal — it's a real TLS problem.  The probe must
    # return the TLS failure directly rather than retrying over plain,
    # which would downgrade security-bearing traffic.
    monkeypatch.setattr("sap_wsrfc_probe.socket.socket",
                         lambda *a, **k: _TwoShotSocket())
    def _tls_badcert(self, s, server_hostname=None):
        raise ssl.SSLError("[SSL: CERTIFICATE_VERIFY_FAILED] bad cert")
    monkeypatch.setattr("ssl.SSLContext.wrap_socket", _tls_badcert)

    r = fingerprint_wsrfc("10.0.0.1", 443, timeout=1.0)
    assert r["classification"] == CLASS_ERROR
    assert r["scheme"] == "wss"       # didn't fall back
    assert [a["scheme"] for a in r["attempts"]] == ["wss"]


def test_fingerprint_connection_refused(monkeypatch):
    class _Refusing:
        def settimeout(self, _t): pass
        def connect(self, _a): raise ConnectionRefusedError(61, "nope")
        def close(self): pass
    monkeypatch.setattr("sap_wsrfc_probe.socket.socket",
                         lambda *a, **k: _Refusing())
    r = fingerprint_wsrfc("10.0.0.99", 9999, timeout=0.5)
    assert r["classification"] == CLASS_ERROR
    assert "ConnectionRefusedError" in r["error"]
