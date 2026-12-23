#!/usr/bin/env python3
"""Regression pins for issue #310 PR A1 — fail-closed read-only gate.

PR A0 (shipped) added the module-level classification registry and a
CI test that asserts every registered POST/DELETE route is in exactly
one of ``WRITE_ROUTES`` / ``READ_ONLY_SAFE``.  The gate itself still
denied by WRITE_ROUTES membership — fail-OPEN for routes that escaped
the classification.

PR A1 (this test file) flips the gate: a POST/DELETE whose path is
NOT in ``READ_ONLY_SAFE`` is denied in read-only mode.  On the current
codebase the behaviour is identical (every live route is classified),
but a future unlabelled destructive route now fails-CLOSED by default
— the win is entirely about drift.

These tests exercise the real Bottle gate end-to-end through the WSGI
layer, not just the classification sets, so they catch regressions
like someone accidentally deleting the method check or the safe-rule
lookup.
"""

from __future__ import annotations

import json

import pytest

# The real Bottle app from the project.
import sapmap_gui
import sapmap_mode
from bottle import Bottle, HTTPResponse, request


@pytest.fixture(autouse=True)
def _reset_mode():
    """Every test starts with read-only off, and leaves it off."""
    sapmap_mode.set_read_only(False)
    yield
    sapmap_mode.set_read_only(False)


def _call_app(app, path, method="POST"):
    """Invoke the Bottle app at the WSGI layer and return (status, body).
    We only need the status code and JSON body for these tests."""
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
        "wsgi.input": __import__("io").BytesIO(b""),
        "wsgi.errors": __import__("sys").stderr,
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


def test_gate_pass_through_when_read_only_off():
    """Sanity: with read-only off the gate must not interfere — a POST
    to a WRITE_ROUTES-listed path should reach the router (and fail
    with a legitimate 404 because the test app has no such handler
    registered, not with the 403 the gate would emit)."""
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)
    assert sapmap_mode.is_read_only() is False
    # Pick a known WRITE_ROUTES rule.  We're not asserting status
    # specifically — just that the body is NOT the read-only payload.
    # The handler might 200, 404, 500, whatever — the gate does not
    # intercept.
    status, body = _call_app(app, "/api/actions/autopwn", method="POST")
    assert '"read_only_mode"' not in body, (
        f"Gate fired with read-only OFF — status={status} body={body[:200]!r}")


def test_gate_denies_known_write_route_in_read_only():
    """A POST to a WRITE_ROUTES-listed path must get 403 + the
    read_only_mode payload under --read-only.  Unchanged from A0."""
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)
    sapmap_mode.set_read_only(True)
    status, body = _call_app(app, "/api/actions/autopwn", method="POST")
    assert status == 403
    payload = json.loads(body)
    assert payload["error"] == "read_only_mode"
    # Operator UX: the matched write-rule is cited so they know which
    # action was refused.
    assert payload["route"] == "/api/actions/autopwn"


def test_gate_allows_known_read_only_safe_route():
    """A POST to a READ_ONLY_SAFE-listed path must NOT get the 403
    read_only_mode payload even in --read-only mode.  Picks the
    first entry from READ_ONLY_SAFE that actually corresponds to a
    live registered Bottle route."""
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)
    registered = {r.rule for r in app.routes}
    safe = [r for r in sapmap_gui.READ_ONLY_SAFE if r in registered
            and "<" not in r]  # avoid path-param routes for the simple WSGI test
    assert safe, "READ_ONLY_SAFE should have at least one static route"
    pick = safe[0]
    sapmap_mode.set_read_only(True)
    status, body = _call_app(app, pick, method="POST")
    assert '"read_only_mode"' not in body, (
        f"Gate incorrectly fired on READ_ONLY_SAFE route {pick} — "
        f"status={status} body={body[:200]!r}")


def test_gate_fails_closed_on_unknown_post_route():
    """THE PR A1 FIX.  A POST to a path that is NOT in READ_ONLY_SAFE
    (and not in WRITE_ROUTES either — a hypothetical new route added
    in a future PR without a label) must be refused in --read-only.

    Before A1 this request would have fallen through to the router
    and returned 404 or (if the route existed but WRITE_ROUTES had
    drifted) actually executed.  After A1 the gate denies by default.
    """
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)
    sapmap_mode.set_read_only(True)
    # A deliberately bogus path that is neither in WRITE_ROUTES nor in
    # READ_ONLY_SAFE.  Simulates the "future unlabelled route" drift.
    bogus = "/api/node/FOO/hypothetical_new_destructive_action_310"
    assert bogus not in sapmap_gui.WRITE_ROUTES
    assert bogus not in sapmap_gui.READ_ONLY_SAFE
    status, body = _call_app(app, bogus, method="POST")
    assert status == 403, (
        f"PR A1 regression — unknown POST route should be denied under "
        f"--read-only, got status={status} body={body[:200]!r}")
    payload = json.loads(body)
    assert payload["error"] == "read_only_mode"
    # Falls back to the raw path because no WRITE_ROUTES pattern matches.
    assert payload["route"] == bogus


def test_gate_does_not_block_get_requests():
    """The gate is restricted to POST/DELETE.  A GET on a path that
    happens to collide with a WRITE_ROUTES rule (e.g. a future
    controller that serves both GET and POST at the same path) must
    not be interfered with.  This also covers the GET-only passive
    endpoints (which is most of /api)."""
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)
    sapmap_mode.set_read_only(True)
    status, body = _call_app(app, "/api/state", method="GET")
    assert '"read_only_mode"' not in body


def test_gate_denies_delete_method_too():
    """DELETE is also gated (same as POST).  Pin this invariant so a
    future refactor of _GATED_METHODS can't silently drop DELETE."""
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)
    # Find a DELETE route that is in WRITE_ROUTES to confirm the gate
    # covers DELETE verbs too.
    delete_write = None
    for route in app.routes:
        if (route.method or "").upper() == "DELETE" and route.rule in sapmap_gui.WRITE_ROUTES and "<" not in route.rule:
            delete_write = route.rule
            break
    if delete_write is None:
        # Fall back to a hypothetical DELETE on a safe-looking path.
        delete_write = "/api/node/FOO/delete_action_hypothetical"
    sapmap_mode.set_read_only(True)
    status, body = _call_app(app, delete_write, method="DELETE")
    assert status == 403, (
        f"Gate did not deny a DELETE in --read-only on {delete_write!r} — "
        f"status={status} body={body[:200]!r}")
    payload = json.loads(body)
    assert payload["error"] == "read_only_mode"


def test_gate_matches_sid_parametric_paths():
    """Bottle path parameters like <sid> must still match the
    regex-compiled READ_ONLY_SAFE / WRITE_ROUTES patterns.  Pick a
    known <sid> route from each set and exercise with a real SID."""
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)
    sapmap_mode.set_read_only(True)

    # 1) A known destructive <sid> route must deny.
    destructive = "/api/node/<sid>/exec_command"
    assert destructive in sapmap_gui.WRITE_ROUTES
    status, body = _call_app(app, "/api/node/S4H/exec_command", method="POST")
    assert status == 403
    payload = json.loads(body)
    assert payload["error"] == "read_only_mode"
    assert payload["route"] == destructive

    # 2) A known safe <sid> route must pass.  save_pw is the smallest
    # candidate — it only writes to in-memory state.
    safe_sid_routes = [r for r in sapmap_gui.READ_ONLY_SAFE
                       if "<sid>" in r and r in {route.rule for route in app.routes}]
    assert safe_sid_routes, "Expected at least one <sid> route in READ_ONLY_SAFE"
    # Pick any one — the test only needs to prove the gate does not fire.
    pick = safe_sid_routes[0]
    live_path = pick.replace("<sid>", "S4H").replace("<host>", "127.0.0.1")
    status, body = _call_app(app, live_path, method="POST")
    assert '"read_only_mode"' not in body, (
        f"Gate incorrectly fired on READ_ONLY_SAFE parametric route {pick} "
        f"(as {live_path}) — status={status} body={body[:200]!r}")


def test_gate_error_payload_shape_unchanged():
    """The 403 payload shape is a frontend contract (GUI shows it to
    the operator when a write hits the gate).  Keep the three fields
    stable: error, message, route."""
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)
    sapmap_mode.set_read_only(True)
    status, body = _call_app(app, "/api/actions/autopwn", method="POST")
    payload = json.loads(body)
    assert set(payload.keys()) == {"error", "message", "route"}
    assert payload["error"] == "read_only_mode"
    assert "read-only" in payload["message"]
    assert "--read-only" in payload["message"]


def test_gate_still_denies_after_classification_drift():
    """Simulate a classification regression: suppose a new route
    ``/api/actions/accidentally_leaked_destructive`` gets added to the
    live Bottle app in a future PR but someone forgets to add it to
    either set.  PR A0's CI test would fail (that's the safety net),
    but if that test is somehow bypassed, the PR A1 gate must still
    refuse the request.  This is the fail-closed guarantee the PR adds.
    """
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)

    # Dynamically register a brand-new POST route that is in NEITHER
    # WRITE_ROUTES nor READ_ONLY_SAFE.
    drift_path = "/api/actions/accidentally_leaked_destructive"
    assert drift_path not in sapmap_gui.WRITE_ROUTES
    assert drift_path not in sapmap_gui.READ_ONLY_SAFE

    @app.route(drift_path, method="POST")
    def _leaked_handler():
        return {"did_something_destructive": True}

    sapmap_mode.set_read_only(True)
    status, body = _call_app(app, drift_path, method="POST")
    assert status == 403, (
        "PR A1 fail-closed guarantee violated — an unclassified "
        f"destructive route was reachable in --read-only mode: "
        f"status={status} body={body[:200]!r}")
    assert '"did_something_destructive"' not in body, (
        "Fail-closed guarantee violated — the handler ran despite "
        f"the gate: body={body[:200]!r}")
