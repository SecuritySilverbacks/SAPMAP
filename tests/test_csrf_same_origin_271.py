#!/usr/bin/env python3
"""Issue #271 — same-origin CSRF guard on state-changing requests.

A cross-site page the operator visits must not be able to drive SAPMAP's
write API using the operator's ambient session.  A before_request hook refuses
POST/PUT/DELETE/PATCH whose Origin (or, failing that, Referer) is present but
does NOT match the server's own origin.  Absent Origin/Referer is allowed —
non-browser clients (the scripting engine, the MCP server, curl, the embedded
pywebview) send neither and are not reachable by a remote web page.  GET/HEAD/
OPTIONS are never gated.  SAPMAP_TRUSTED_ORIGINS whitelists extra origins for a
Host-rewriting reverse proxy.
"""
from __future__ import annotations

import io
import json

import pytest

import modules  # noqa: F401  (registers subpackage paths)
from sapmap_gui import SAPMAPApi, create_app

_HOST = "127.0.0.1:8080"
# a bodyless, non-<sid> POST route — not touched by the readonly / lock gates
_WRITE_PATH = "/api/findings/clear"


def _wsgi(app, method, path, origin=None, referer=None, host=_HOST, body=None):
    raw = json.dumps(body).encode() if body is not None else b""
    environ = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "HTTP_HOST": host,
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
    if origin is not None:
        environ["HTTP_ORIGIN"] = origin
    if referer is not None:
        environ["HTTP_REFERER"] = referer
    cap = {}

    def start_response(status, headers, exc_info=None):
        cap["status"] = status

    chunks = app(environ, start_response)
    out = b"".join(c if isinstance(c, bytes) else str(c).encode()
                   for c in chunks)
    code = int(cap.get("status", "200 OK").split()[0])
    return code, out.decode("utf-8", "replace")


def _app():
    return create_app(SAPMAPApi())


def _is_csrf_block(code, body):
    return code == 403 and "cross_origin_blocked" in body


def _is_host_block(code, body):
    return code == 403 and "host_not_allowed" in body


# ---------------------------------------------------------------------------
# allowed cases
# ---------------------------------------------------------------------------

def test_post_without_origin_or_referer_is_allowed():
    # non-browser client (scripting / MCP / curl) → no Origin → must pass
    code, body = _wsgi(_app(), "POST", _WRITE_PATH)
    assert not _is_csrf_block(code, body), (code, body)


def test_post_with_matching_origin_is_allowed():
    code, body = _wsgi(_app(), "POST", _WRITE_PATH,
                       origin="http://127.0.0.1:8080")
    assert not _is_csrf_block(code, body), (code, body)


def test_post_with_matching_referer_is_allowed():
    code, body = _wsgi(_app(), "POST", _WRITE_PATH,
                       referer="http://127.0.0.1:8080/index.html")
    assert not _is_csrf_block(code, body), (code, body)


def test_get_with_cross_origin_is_not_gated():
    # GET is never state-changing; a cross-origin Origin must NOT be blocked
    code, body = _wsgi(_app(), "GET", "/api/state",
                       origin="http://evil.example")
    assert not _is_csrf_block(code, body), (code, body)


# ---------------------------------------------------------------------------
# refused cases
# ---------------------------------------------------------------------------

def test_post_with_cross_origin_origin_is_refused():
    code, body = _wsgi(_app(), "POST", _WRITE_PATH,
                       origin="http://evil.example:9000")
    assert _is_csrf_block(code, body), (code, body)


def test_post_with_cross_origin_referer_is_refused():
    code, body = _wsgi(_app(), "POST", _WRITE_PATH,
                       referer="https://attacker.test/pwn.html")
    assert _is_csrf_block(code, body), (code, body)


def test_origin_takes_precedence_over_referer():
    # a bad Origin is refused even if the Referer happens to look same-origin
    code, body = _wsgi(_app(), "POST", _WRITE_PATH,
                       origin="http://evil.example",
                       referer="http://127.0.0.1:8080/index.html")
    assert _is_csrf_block(code, body), (code, body)


# ---------------------------------------------------------------------------
# trusted-origins escape hatch (reverse-proxy deployments)
# ---------------------------------------------------------------------------

def test_trusted_origin_env_allows_cross_host(monkeypatch):
    # env must be set BEFORE create_app (parsed once at app build time)
    monkeypatch.setenv("SAPMAP_TRUSTED_ORIGINS",
                       "https://sapmap.internal, proxy.example:8443")
    app = _app()
    code, body = _wsgi(app, "POST", _WRITE_PATH,
                       origin="https://sapmap.internal")
    assert not _is_csrf_block(code, body), (code, body)
    # a bare host:port entry works too
    code, body = _wsgi(app, "POST", _WRITE_PATH,
                       origin="https://proxy.example:8443")
    assert not _is_csrf_block(code, body), (code, body)
    # still blocks an origin NOT in the trusted list
    code, body = _wsgi(app, "POST", _WRITE_PATH,
                       origin="http://evil.example")
    assert _is_csrf_block(code, body), (code, body)


# ---------------------------------------------------------------------------
# DNS-rebinding guard (Host must be an IP literal, localhost, or trusted)
# ---------------------------------------------------------------------------

def test_rebinding_domain_host_refused_even_with_matching_origin():
    # The core rebinding scenario: a rebound attacker domain makes
    # Origin == Host, which would fool a pure same-origin check. The Host
    # guard refuses it because the Host is a non-trusted domain name.
    code, body = _wsgi(_app(), "POST", _WRITE_PATH,
                       host="evil.example:8080",
                       origin="http://evil.example:8080")
    assert _is_host_block(code, body), (code, body)


def test_domain_host_refused_even_without_origin():
    # rebinding needs no Origin; a non-trusted domain Host alone is refused
    code, body = _wsgi(_app(), "POST", _WRITE_PATH, host="evil.example:8080")
    assert _is_host_block(code, body), (code, body)


def test_loopback_name_host_allowed():
    code, body = _wsgi(_app(), "POST", _WRITE_PATH, host="localhost:8080",
                       origin="http://localhost:8080")
    assert not _is_host_block(code, body) and not _is_csrf_block(code, body)


def test_lan_ip_host_allowed():
    # an IP-literal Host cannot be DNS-rebound, so a LAN bind is fine
    code, body = _wsgi(_app(), "POST", _WRITE_PATH, host="192.168.1.5:8080",
                       origin="http://192.168.1.5:8080")
    assert not _is_host_block(code, body) and not _is_csrf_block(code, body)


def test_ipv6_loopback_host_allowed():
    code, body = _wsgi(_app(), "POST", _WRITE_PATH, host="[::1]:8080",
                       origin="http://[::1]:8080")
    assert not _is_host_block(code, body) and not _is_csrf_block(code, body)


def test_trusted_domain_host_allowed(monkeypatch):
    monkeypatch.setenv("SAPMAP_TRUSTED_ORIGINS", "https://sapmap.internal")
    app = _app()
    code, body = _wsgi(app, "POST", _WRITE_PATH, host="sapmap.internal",
                       origin="https://sapmap.internal")
    assert not _is_host_block(code, body) and not _is_csrf_block(code, body)
