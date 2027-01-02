"""Issue #20 — persist the 10KBLAZE betrusted registration + stop affordance.

The per-node ``/api/node/<sid>/betrusted`` route used to tear the rogue
app-server registration down the instant Gateway trust was confirmed
(``finally: stop_event.set()``), so the Message Server reaped our fake AS
~10 s later (NIECONN_BROKEN) and the SMMS entry — plus the connection-bound
GW trust — vanished within seconds.  This fix HOLDS the registration open
after success (``stop_event.wait()``) until the operator explicitly stops
it via the new ``/api/node/<sid>/betrusted_stop`` route.

Covers every surface the stop affordance touches:
  * GUI route: success branch holds; new stop route sets the node's
    betrusted stop_event(s); stop route classified READ_ONLY_SAFE.
  * HTML ctx-menu: new item + dispatcher case + rules/hints/hidden +
    the ``betrusted`` tooltip now documents the held-open behaviour.
  * Scripting: ``betrusted_stop`` verb maps to the route, has a label,
    and is NOT in DESTRUCTIVE_ACTIONS (restorative teardown).
  * MCP: a dedicated ``betrusted_stop`` tool exists and — like
    ``cleanup`` — carries no read-only guard (restorative).
"""
from __future__ import annotations

import ast
import pathlib

import pytest

import modules  # noqa: F401 — path registration

import sapmap_gui


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
_GUI_SRC = REPO_ROOT / "modules" / "core" / "sapmap_gui.py"
_HTML_SRC = REPO_ROOT / "modules" / "core" / "sapmap_html.py"
_MCP_SRC = REPO_ROOT / "modules" / "mcp" / "sapmap_mcp_server.py"


@pytest.fixture(scope="module")
def gui_src() -> str:
    return _GUI_SRC.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def html_src() -> str:
    return _HTML_SRC.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def mcp_src() -> str:
    return _MCP_SRC.read_text(encoding="utf-8")


def _route_body(src: str, decorator: str) -> str:
    """Return the source between a route decorator and the next
    ``@app.route(`` (same slicing the sibling route tests use)."""
    idx = src.find(decorator)
    assert idx != -1, f"route {decorator!r} not found"
    end = src.find("@app.route(", idx + 1)
    return src[idx:end if end != -1 else len(src)]


# ---------------------------------------------------------------------------
# Core behaviour — the betrusted route now HOLDS on success
# ---------------------------------------------------------------------------

def test_betrusted_route_holds_registration_on_success(gui_src: str):
    """The success branch must block on stop_event.wait() instead of
    immediately tearing the hold-alive thread down."""
    body = _route_body(
        gui_src, '@app.route("/api/node/<sid>/betrusted", method="POST")')
    assert "stop_event.wait()" in body, (
        "betrusted route must hold the registration open on success "
        "(issue #20) — the hold-alive thread is kept until the operator "
        "stops it, not torn down the instant GW trust is confirmed")
    # The hold must sit in the success branch (after try_betrusted_chain,
    # before the final teardown), not be the whole function.
    assert "HELD OPEN" in body


def test_betrusted_route_still_honours_force_attacker_ip(gui_src: str):
    """Regression guard — the NAT force_attacker_ip wiring (#255/#79) must
    survive the hold refactor."""
    body = _route_body(
        gui_src, '@app.route("/api/node/<sid>/betrusted", method="POST")')
    assert 'data.get("force_attacker_ip"' in body
    assert "force_attacker_ip=force_attacker_ip" in body


# ---------------------------------------------------------------------------
# The stop route
# ---------------------------------------------------------------------------

def test_betrusted_stop_route_present(gui_src: str):
    assert ('@app.route("/api/node/<sid>/betrusted_stop", method="POST")'
            in gui_src)
    body = _route_body(
        gui_src,
        '@app.route("/api/node/<sid>/betrusted_stop", method="POST")')
    # Must target this node's standalone + full-chain holds.
    assert 'f"{sid}:betrusted"' in body
    assert 'f"{sid}:betrusted_chain"' in body
    # Reports how many holds it signalled.
    assert '"stopped"' in body


def test_betrusted_stop_classified_read_only_safe():
    """Deregistering a rogue AS is restorative — it must be in
    READ_ONLY_SAFE (available under --read-only), never WRITE_ROUTES,
    mirroring ms_logon_capture_stop."""
    route = "/api/node/<sid>/betrusted_stop"
    assert route in sapmap_gui.READ_ONLY_SAFE
    assert route not in sapmap_gui.WRITE_ROUTES


def test_betrusted_and_chain_remain_write_routes():
    """The offensive injects stay WRITE_ROUTES — only the teardown is
    read-only-safe."""
    assert "/api/node/<sid>/betrusted" in sapmap_gui.WRITE_ROUTES
    assert "/api/node/<sid>/betrusted_chain" in sapmap_gui.WRITE_ROUTES


# ---------------------------------------------------------------------------
# GUI ctx-menu surfacing
# ---------------------------------------------------------------------------

def test_html_ctx_item_and_dispatcher(html_src: str):
    assert 'data-action="betrusted_stop"' in html_src
    assert "Stop Betrusted Registration" in html_src
    assert "case 'betrusted_stop':" in html_src
    assert "`node/${sid}/betrusted_stop`" in html_src


def test_html_rules_hints_hidden_entries(html_src: str):
    assert "'betrusted_stop':        hasMsPort," in html_src
    assert "'betrusted_stop':        msSecureComms," in html_src  # hidden twin
    # A hint string exists so a disabled item never shows reasonless.
    assert "'betrusted_stop':        'No MS port" in html_src
    # Hidden on non-NetWeaver appliances alongside betrusted.
    assert "'betrusted', 'betrusted_stop'," in html_src


def test_html_betrusted_tooltip_documents_hold(html_src: str):
    """The betrusted item itself must now tell the operator the
    registration is held open (so the SMMS entry no longer vanishes)."""
    assert "HELD OPEN after trust is confirmed" in html_src


# ---------------------------------------------------------------------------
# Scripting engine
# ---------------------------------------------------------------------------

def test_script_verb_maps_to_stop_route():
    from sapmap_script import _map_step
    m, path, body, wait = _map_step(
        {"action": "betrusted_stop", "target": "S4H"})
    assert m == "POST"
    assert path == "/api/node/S4H/betrusted_stop"
    assert body == {}


def test_script_verb_has_label_and_is_not_destructive():
    from sapmap_script import _ACTION_LABELS, DESTRUCTIVE_ACTIONS
    assert "betrusted_stop" in _ACTION_LABELS
    # Restorative teardown — must NOT require --confirm.
    assert "betrusted_stop" not in DESTRUCTIVE_ACTIONS


# ---------------------------------------------------------------------------
# MCP tool (AST — the SDK is optional and not installed in CI)
# ---------------------------------------------------------------------------

def _func_names(src: str) -> set:
    tree = ast.parse(src)
    return {n.name for n in ast.walk(tree)
            if isinstance(n, ast.FunctionDef)}


def _func_body(src: str, name: str) -> str:
    tree = ast.parse(src)
    for n in ast.walk(tree):
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(src, n) or ""
    raise AssertionError(f"{name} not found")


def test_mcp_betrusted_stop_tool_present(mcp_src: str):
    assert "betrusted_stop" in _func_names(mcp_src)
    body = _func_body(mcp_src, "betrusted_stop")
    assert "/api/node/{sid}/betrusted_stop" in body


def test_mcp_betrusted_stop_is_not_read_only_guarded(mcp_src: str):
    """Restorative — like cleanup it must stay usable in --read-only, so
    it must NOT call _read_only_guard()."""
    body = _func_body(mcp_src, "betrusted_stop")
    assert "_read_only_guard" not in body
