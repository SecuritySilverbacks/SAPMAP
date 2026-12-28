"""Issue #385 — a hardened SAP ICM must not be dropped during WD-candidate
fingerprinting.

A SAP ICM with icm/HTTP/server_header_suppression + suppressed ICM error
pages + access-restricted /sap/public/* emits NONE of the positive markers
the fingerprint keys on (no Server banner, no x-sap-icm-err-id, no ICF-NF
frame, no CSRF, and /sap/public/ping answers 200 but WITHOUT the "server
reached successfully" body).  It still ROUTES the SAP-specific ICF paths,
though — so the fingerprint now recognises the differential: an SAP ICF path
answers non-404 while the deliberately-unknown bogus path 404s.

Live-verified on the SecurityBridge lab (172.31.14.107 :8000/:44300): ICM
HTTP/HTTPS ports that were previously dropped as "non-SAP service (<no Server
header>)" are now kept as icm_http / icm_https.
"""
from __future__ import annotations

import pytest

from sapmap_scanner import _sap_icf_differential, _FP_BOGUS_PATH


def _ps(**kw):
    """Build a path->status map using readable keys."""
    m = {}
    if "info" in kw:  m["/sap/public/info"] = kw["info"]
    if "ping" in kw:  m["/sap/public/ping"] = kw["ping"]
    if "soap" in kw:  m["/sap/bc/soap/rfc"] = kw["soap"]
    if "bogus" in kw: m[_FP_BOGUS_PATH] = kw["bogus"]
    return m


# ---------------------------------------------------------------------------
# The hardened-ICM signal fires
# ---------------------------------------------------------------------------

def test_hardened_icm_live_shape_fires():
    # Exactly what 172.31.14.107:8000 and :44300 return.
    assert _sap_icf_differential(
        _ps(info=403, ping=200, soap=403, bogus=404)) is True


@pytest.mark.parametrize("status", [200, 401, 403])
def test_single_icf_path_non_404_with_bogus_404_fires(status):
    assert _sap_icf_differential(_ps(info=status, bogus=404)) is True
    assert _sap_icf_differential(_ps(ping=status, bogus=404)) is True
    assert _sap_icf_differential(_ps(soap=status, bogus=404)) is True


# ---------------------------------------------------------------------------
# No false positives
# ---------------------------------------------------------------------------

def test_blanket_403_server_does_not_fire():
    # A server that 403s everything (incl. the bogus path) is not an ICM.
    assert _sap_icf_differential(_ps(info=403, bogus=403)) is False


def test_catch_all_200_server_does_not_fire():
    assert _sap_icf_differential(_ps(ping=200, bogus=200)) is False


def test_global_basic_auth_does_not_fire():
    # 401 on every path, including the bogus one.
    assert _sap_icf_differential(_ps(info=401, bogus=401)) is False


def test_all_404_non_sap_does_not_fire():
    assert _sap_icf_differential(_ps(info=404, ping=404, bogus=404)) is False


def test_missing_bogus_probe_does_not_fire():
    # Without the control 404 we cannot distinguish a real ICM from a
    # blanket-4xx server, so stay conservative.
    assert _sap_icf_differential(_ps(info=403)) is False


def test_icf_404_but_bogus_404_does_not_fire():
    # ICF paths 404 too (SICF services inactive / not an ICM) → no signal.
    assert _sap_icf_differential(_ps(info=404, ping=404, soap=404, bogus=404)) is False


def test_empty_status_map_does_not_fire():
    assert _sap_icf_differential({}) is False


# ---------------------------------------------------------------------------
# Wiring: the fingerprint keeps the port (is_sap_icm) when the differential
# fires, so the Pass-1 loop takes the `elif fp["is_sap_icm"]` keep-branch
# instead of deleting the port.
# ---------------------------------------------------------------------------

def test_fingerprint_sets_is_sap_icm_on_differential(monkeypatch):
    import sapmap_scanner as sc

    # Stub the network: return canned HTTP responses per path so no socket
    # is opened.  We patch socket.socket at the module level the fingerprint
    # uses; simplest is to intercept at the response-shaping layer by faking
    # the per-path status via a tiny fake transport.
    responses = {
        "/": b"HTTP/1.0 404 Not found\r\n\r\n",
        "/sap/wdisp/admin": b"HTTP/1.0 404 Not found\r\n\r\n",
        "/sap/wdisp/admin/public/default.html": b"HTTP/1.0 404 Not found\r\n\r\n",
        sc._FP_BOGUS_PATH: b"HTTP/1.0 404 Not found\r\n\r\n",
        "/sap/public/info": b"HTTP/1.0 403 Forbidden\r\n\r\n",
        "/sap/public/ping": b"HTTP/1.0 200 OK\r\n\r\nirrelevant body",
        "/sap/bc/soap/rfc": b"HTTP/1.0 403 Forbidden\r\n\r\n",
    }

    class _FakeSock:
        def __init__(self, *a, **k): self._buf = b""
        def settimeout(self, *a): pass
        def connect(self, *a): pass
        def sendall(self, data):
            req = data.decode("latin1", "replace")
            path = req.split(" ", 2)[1] if " " in req else "/"
            self._buf = responses.get(path, b"HTTP/1.0 404 Not found\r\n\r\n")
        def recv(self, n):
            b, self._buf = self._buf, b""
            return b
        def close(self): pass

    monkeypatch.setattr(sc.socket, "socket", lambda *a, **k: _FakeSock())
    fp = sc.fingerprint_web_dispatcher("10.0.0.9", 8000, https=False, timeout=1)
    assert fp["is_sap_icm"] is True
    assert fp["is_wd"] is False
    assert fp["evidence"] == "sap_icf_paths_routed"
