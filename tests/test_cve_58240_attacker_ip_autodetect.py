"""CVE-2026-58240 (#393/#394 follow-up) — the "rogue ASCS gateway" prompt
auto-detects the operator's local IP instead of hard-defaulting 127.0.0.1.

Backend contract: GET /api/node/<sid>/suggested_attacker_ip returns a
layered best guess —
  1. an explicit per-node 10KBLAZE override wins (source="override");
  2. else the ROUTE-AWARE local IP toward the target (source="route");
  3. else "" (source=""), so the GUI falls back to localIp then 127.0.0.1.

Frontend contract (source-pinned): the register prompt fetches that route
and pre-fills `suggestedIp || localIp || '127.0.0.1'`.
"""
from __future__ import annotations

import io
import json
import os
import sys

import pytest

import sapmap_gui
import sapmap_html
import sap_betrusted_chain
from sapmap_models import SAPNode


# ---------------------------------------------------------------------------
# WSGI helper (mirrors tests/test_readonly_gate_a1_310.py)
# ---------------------------------------------------------------------------

def _call_app(app, path, method="GET"):
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured["status"] = status
        captured["headers"] = headers

    env = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "SERVER_NAME": "127.0.0.1",
        "SERVER_PORT": "8080",
        "HTTP_HOST": "127.0.0.1:8080",
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(b""),
        "wsgi.errors": sys.stderr,
        "wsgi.multithread": False,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
        "CONTENT_LENGTH": "0",
    }
    chunks = app(env, start_response)
    body = b"".join(c if isinstance(c, (bytes, bytearray)) else c.encode()
                    for c in chunks)
    status_code = int(captured["status"].split(" ", 1)[0])
    return status_code, body.decode("utf-8", errors="replace")


def _app_with_node(node):
    api = sapmap_gui.SAPMAPApi()
    if node is not None:
        api.state.nodes[node.sid] = node
    return sapmap_gui.create_app(api)


# ---------------------------------------------------------------------------
# Route registration / source pins
# ---------------------------------------------------------------------------

def _gui_src():
    path = os.path.join(os.path.dirname(__file__), "..", "modules", "core",
                        "sapmap_gui.py")
    return open(path, encoding="utf-8").read()


def test_route_registered():
    app = _app_with_node(None)
    assert "/api/node/<sid>/suggested_attacker_ip" in {r.rule for r in app.routes}
    src = _gui_src()
    assert "def node_suggested_attacker_ip(sid):" in src
    # route-aware detection must go through the shared betrusted helper
    assert "from sap_betrusted_chain import _get_local_ip_towards" in src


def test_route_is_get_not_gated_write():
    """Purely informational GET — must not be a gated POST/DELETE write."""
    assert "/api/node/<sid>/suggested_attacker_ip" not in sapmap_gui.WRITE_ROUTES


# ---------------------------------------------------------------------------
# Layering behaviour (live WSGI)
# ---------------------------------------------------------------------------

def test_override_wins(monkeypatch):
    """An explicit per-node 10KBLAZE override is returned verbatim and the
    route-aware helper is never consulted."""
    def _boom(host):  # pragma: no cover - must not be called
        raise AssertionError("route helper called despite an override")
    monkeypatch.setattr(sap_betrusted_chain, "_get_local_ip_towards", _boom)

    node = SAPNode(sid="TST", ip="192.168.2.209")
    node.attacker_ip_override = "10.9.9.9"
    app = _app_with_node(node)
    status, body = _call_app(app, "/api/node/TST/suggested_attacker_ip")
    assert status == 200
    payload = json.loads(body)
    assert payload["ok"] is True
    assert payload["attacker_ip"] == "10.9.9.9"
    assert payload["source"] == "override"


def test_route_aware_detection(monkeypatch):
    """With no override, the local IP toward THIS target is returned."""
    monkeypatch.setattr(sap_betrusted_chain, "_get_local_ip_towards",
                        lambda host: "192.168.2.50")
    node = SAPNode(sid="TST", ip="192.168.2.209")
    app = _app_with_node(node)
    status, body = _call_app(app, "/api/node/TST/suggested_attacker_ip")
    assert status == 200
    payload = json.loads(body)
    assert payload["attacker_ip"] == "192.168.2.50"
    assert payload["source"] == "route"


def test_empty_when_detection_fails(monkeypatch):
    """Helper returning nothing yields a clean empty answer (the GUI then
    falls back to localIp / 127.0.0.1) — never a 500."""
    monkeypatch.setattr(sap_betrusted_chain, "_get_local_ip_towards",
                        lambda host: "")
    node = SAPNode(sid="TST", ip="192.168.2.209")
    app = _app_with_node(node)
    status, body = _call_app(app, "/api/node/TST/suggested_attacker_ip")
    assert status == 200
    payload = json.loads(body)
    assert payload["attacker_ip"] == ""
    assert payload["source"] == ""


def test_no_ip_skips_route_helper(monkeypatch):
    """A node with no IP and no override must not even call the helper
    (which would connect to an empty host) — returns empty cleanly."""
    def _boom(host):  # pragma: no cover - must not be called
        raise AssertionError("route helper called for an IP-less node")
    monkeypatch.setattr(sap_betrusted_chain, "_get_local_ip_towards", _boom)
    node = SAPNode(sid="TST", ip="")
    app = _app_with_node(node)
    status, body = _call_app(app, "/api/node/TST/suggested_attacker_ip")
    assert status == 200
    payload = json.loads(body)
    assert payload["attacker_ip"] == ""
    assert payload["source"] == ""


def test_missing_node_404():
    app = _app_with_node(None)
    status, body = _call_app(app, "/api/node/NOPE/suggested_attacker_ip")
    assert status == 404
    assert json.loads(body)["error"] == "node_not_found"


# ---------------------------------------------------------------------------
# Frontend wiring (built page)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def html():
    return sapmap_html.get_html()


def test_prompt_fetches_suggested_ip(html):
    assert "node/${sid}/suggested_attacker_ip" in html


def test_prompt_prefill_fallback_chain(html):
    # suggested → page-load localIp → dead-end 127.0.0.1
    assert "suggestedIp || localIp || '127.0.0.1'" in html


def test_prompt_no_longer_hard_defaults_127(html):
    """The register prompt must not pass a bare '127.0.0.1' literal as its
    default value any more — that was the pre-fix hard default."""
    # the exact old call shape (second arg literal '127.0.0.1' right after
    # the dead-end-host hint) must be gone
    assert "+ '(leave 127.0.0.1 for a dead-end host):',\n        '127.0.0.1');" \
        not in html
    # the new hint wording is present
    assert "auto-detected local IP" in html
