"""BTP local-cert mint TLS parity — extend the issue #238 / PR #239
fail-closed TLS discipline to ``mint_btp_token_via_local_cert``.

PR #239 converted the urllib mint/enumerate paths (``mint_btp_token`` +
``_btp_get``) from blanket ``CERT_NONE`` to verify-by-default + fail-closed +
explicit ``insecure=True`` opt-in.  The ``requests``-based local-cert mint was
missed and kept a hardcoded ``verify=False`` — same module, same threat shape.
This file pins the parity fix.

Because the local-cert path uses ``requests`` (for client-cert mTLS) rather
than ``urllib``, the trust policy is expressed through two ``requests``-side
helpers that mirror ``btp_ssl_context`` / ``btp_is_cert_verify_error``:

  * ``btp_requests_verify(insecure)`` → the ``verify=`` value (CA bundle path
    honouring SSL_CERT_FILE/DIR, else certifi; ``False`` only when insecure).
  * ``btp_requests_is_cert_verify_error(exc)`` → True only for a wrapped
    ``CERTIFICATE_VERIFY_FAILED``.

Design pinned (secure-by-default), matching mint_btp_token:
  * verified first; the client cert + request NEVER traverse an unverified
    channel on a cert-verify error unless the caller passes ``insecure=True``.
  * a non-verification TLS error (handshake / protocol — a possible MITM
    indicator) is NEVER downgraded, even with the opt-in set.
  * the GUI route threads an ``insecure`` body flag through (default False).
"""
from __future__ import annotations

import io
import json
import os
import sys
from unittest.mock import patch

import pytest

import modules  # noqa: F401  (registers subpackage paths)
import sap_btp
from sap_onprem_to_btp import mint_btp_token_via_local_cert


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _tmp_cert_key(tmp_path):
    cert = tmp_path / "btp-client.crt"
    key = tmp_path / "btp-client.key"
    cert.write_text("-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n")
    key.write_text("-----BEGIN PRIVATE KEY-----\nBBB\n-----END PRIVATE KEY-----\n")
    return str(cert), str(key)


class _Resp:
    """Minimal requests.Response stand-in."""
    def __init__(self, status=200, json_data=None, text=""):
        self.status_code = status
        self._json = json_data
        self.text = text if text else (str(json_data) if json_data else "")

    def json(self):
        if self._json is None:
            raise ValueError("not JSON")
        return self._json


def _cvf_sslerror():
    import requests
    return requests.exceptions.SSLError(
        "HTTPSConnectionPool(host='x'): Max retries exceeded "
        "(Caused by SSLError(SSLCertVerificationError(1, "
        "'[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "unable to get local issuer certificate (_ssl.c:1000)')))")


def _non_cvf_sslerror():
    import requests
    return requests.exceptions.SSLError(
        "HTTPSConnectionPool(host='x'): "
        "SSLError(SSLError('WRONG_VERSION_NUMBER'))")


_UAA = ("https://sub.authentication.cert.eu10.hana.ondemand.com/oauth/token")


@pytest.fixture
def no_cert_env(monkeypatch):
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)


# ---------------------------------------------------------------------------
# btp_requests_verify
# ---------------------------------------------------------------------------

def test_requests_verify_insecure_is_false():
    assert sap_btp.btp_requests_verify(insecure=True) is False


def test_requests_verify_default_is_not_false(no_cert_env):
    """Default must enable verification — never False (that was the bug)."""
    v = sap_btp.btp_requests_verify()
    assert v is not False
    # certifi path (str) or requests' bundled default (True)
    assert v is True or isinstance(v, str)


def test_requests_verify_honours_ssl_cert_file(monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", "/some/engagement-ca.pem")
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    assert sap_btp.btp_requests_verify() == "/some/engagement-ca.pem"


def test_requests_verify_honours_ssl_cert_dir(monkeypatch):
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.setenv("SSL_CERT_DIR", "/some/certs.d")
    assert sap_btp.btp_requests_verify() == "/some/certs.d"


def test_requests_verify_falls_back_to_true_without_certifi(monkeypatch,
                                                            no_cert_env):
    monkeypatch.setitem(sys.modules, "certifi", None)   # -> ImportError
    assert sap_btp.btp_requests_verify() is True


# ---------------------------------------------------------------------------
# btp_requests_is_cert_verify_error
# ---------------------------------------------------------------------------

def test_requests_cvf_predicate_true():
    assert sap_btp.btp_requests_is_cert_verify_error(_cvf_sslerror())


def test_requests_cvf_predicate_false_for_handshake_error():
    assert not sap_btp.btp_requests_is_cert_verify_error(_non_cvf_sslerror())


# ---------------------------------------------------------------------------
# mint_btp_token_via_local_cert — fail-closed / opt-in
# ---------------------------------------------------------------------------

def test_mint_verified_by_default(tmp_path, no_cert_env):
    """Happy path must POST with verification ON (verify not False)."""
    cert, key = _tmp_cert_key(tmp_path)
    seen = []

    def _post(url, data=None, cert=None, headers=None, timeout=None,
              verify=None):
        seen.append(verify)
        return _Resp(200, {"access_token": "tok-ok"})

    with patch("requests.post", side_effect=_post):
        token, err, _ = mint_btp_token_via_local_cert(
            _UAA, "cid", cert, key)
    assert err == "" and token == "tok-ok"
    assert seen and seen[0] is not False            # verified, not blanket-off


def test_mint_fail_closed_on_cert_verify_by_default(tmp_path, no_cert_env):
    """A cert-verify failure with no opt-in FAILS CLOSED — no retry, no
    downgrade — and surfaces actionable guidance."""
    cert, key = _tmp_cert_key(tmp_path)
    seen = []

    def _post(url, data=None, cert=None, headers=None, timeout=None,
              verify=None):
        seen.append(verify)
        raise _cvf_sslerror()

    with patch("requests.post", side_effect=_post):
        token, err, claims = mint_btp_token_via_local_cert(
            _UAA, "cid", cert, key)
    assert token == "" and claims == {}
    assert "fail-closed" in err and "SSL_CERT_FILE" in err
    assert len(seen) == 1 and seen[0] is not False   # single verified attempt


def test_mint_insecure_optin_retries_unverified(tmp_path, no_cert_env, capsys):
    """With insecure=True a cert-verify failure retries once with
    verify=False and succeeds."""
    cert, key = _tmp_cert_key(tmp_path)
    seen = []

    def _post(url, data=None, cert=None, headers=None, timeout=None,
              verify=None):
        seen.append(verify)
        if verify is not False:
            raise _cvf_sslerror()
        return _Resp(200, {"access_token": "tok-insecure"})

    with patch("requests.post", side_effect=_post):
        token, err, _ = mint_btp_token_via_local_cert(
            _UAA, "cid", cert, key, insecure=True)
    assert err == "" and token == "tok-insecure"
    assert len(seen) == 2 and seen[0] is not False and seen[1] is False
    assert "UNVERIFIED" in capsys.readouterr().out


def test_mint_no_downgrade_on_non_cvf_sslerror_even_with_optin(tmp_path,
                                                               no_cert_env):
    """A handshake/protocol SSLError (possible MITM) must NOT be downgraded,
    even with the insecure opt-in set."""
    cert, key = _tmp_cert_key(tmp_path)
    seen = []

    def _post(url, data=None, cert=None, headers=None, timeout=None,
              verify=None):
        seen.append(verify)
        raise _non_cvf_sslerror()

    with patch("requests.post", side_effect=_post):
        token, err, _ = mint_btp_token_via_local_cert(
            _UAA, "cid", cert, key, insecure=True)
    assert token == ""
    assert "TLS handshake failed" in err
    assert len(seen) == 1 and seen[0] is not False   # no CERT_NONE retry


def test_mint_no_downgrade_on_generic_error_with_optin(tmp_path, no_cert_env):
    cert, key = _tmp_cert_key(tmp_path)
    seen = []

    def _post(url, data=None, cert=None, headers=None, timeout=None,
              verify=None):
        seen.append(verify)
        raise ConnectionResetError("reset")

    with patch("requests.post", side_effect=_post):
        token, err, _ = mint_btp_token_via_local_cert(
            _UAA, "cid", cert, key, insecure=True)
    assert token == "" and "unreachable" in err
    assert len(seen) == 1 and seen[0] is not False


def test_mint_insecure_optin_retry_then_httperror(tmp_path, no_cert_env):
    """Opt-in retry reaches XSUAA which answers 401 — surfaced verbatim,
    no infinite retry."""
    cert, key = _tmp_cert_key(tmp_path)
    seen = []

    def _post(url, data=None, cert=None, headers=None, timeout=None,
              verify=None):
        seen.append(verify)
        if verify is not False:
            raise _cvf_sslerror()
        return _Resp(401, {"error": "invalid_client",
                           "error_description": "bad cert"})

    with patch("requests.post", side_effect=_post):
        token, err, _ = mint_btp_token_via_local_cert(
            _UAA, "cid", cert, key, insecure=True)
    assert token == "" and "invalid_client" in err and "401" in err
    assert seen == [seen[0], False] and seen[0] is not False


# ---------------------------------------------------------------------------
# GUI route threads the insecure flag through (default False)
# ---------------------------------------------------------------------------

def _wsgi(app, method, path, body=None):
    raw = json.dumps(body).encode() if body is not None else b""
    environ = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "8080",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "CONTENT_TYPE": "application/json",
        "CONTENT_LENGTH": str(len(raw)),
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(raw),
        "wsgi.errors": io.StringIO(),
        "wsgi.multithread": False,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
    }
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured["status"] = status

    chunks = app(environ, start_response)
    out = b"".join(
        c if isinstance(c, bytes) else str(c).encode() for c in chunks)
    code = int(captured.get("status", "200 OK").split()[0])
    return code, out.decode("utf-8", "replace")


def _route_capture(monkeypatch, tmp_path):
    """Patch the mint helper the route imports; capture the insecure kwarg.
    Return ('', err, {}) so the route short-circuits before region logic."""
    import sap_onprem_to_btp
    captured = {}

    def _stub(uaa_url, client_id, cert_path, key_path, *,
              scope="", timeout=12.0, insecure=False):
        captured["insecure"] = insecure
        return "", "stub short-circuit", {}

    monkeypatch.setattr(sap_onprem_to_btp,
                        "mint_btp_token_via_local_cert", _stub)
    cert, key = _tmp_cert_key(tmp_path)
    return captured, cert, key


def _app():
    from sapmap_gui import SAPMAPApi, create_app
    return create_app(SAPMAPApi())


def test_route_defaults_to_secure(monkeypatch, tmp_path):
    captured, cert, key = _route_capture(monkeypatch, tmp_path)
    app = _app()
    code, _ = _wsgi(app, "POST", "/api/btp/mint_token_via_local_cert",
                    {"uaa_url": _UAA, "client_id": "cid",
                     "cert_path": cert, "key_path": key})
    assert code == 200
    assert captured.get("insecure") is False


def test_route_threads_insecure_true(monkeypatch, tmp_path):
    captured, cert, key = _route_capture(monkeypatch, tmp_path)
    app = _app()
    code, _ = _wsgi(app, "POST", "/api/btp/mint_token_via_local_cert",
                    {"uaa_url": _UAA, "client_id": "cid",
                     "cert_path": cert, "key_path": key,
                     "insecure": True})
    assert code == 200
    assert captured.get("insecure") is True
