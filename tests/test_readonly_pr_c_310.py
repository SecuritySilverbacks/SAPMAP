#!/usr/bin/env python3
"""Regression pins for issue #310 PR C.

PR C is the third stage of the issue #310 response.  Where PR A0/A1
built the classification registry and flipped the GUI gate to
fail-closed, PR C handles two orthogonal problems the gate flip alone
doesn't cover:

  1. **MCP /api/mode probe is fail-OPEN.**  The MCP server runs in a
     separate process and learns the backend's read-only state over
     HTTP.  The original code silently defaulted to ``read_only=False``
     on any probe failure AND cached that failure permanently (set
     ``checked=True`` even on error), so a transient backend hiccup
     during the first write-tool call would lock the MCP into an
     "open" state for the rest of the process.  That is exactly
     backwards: a probe we could not verify must assume the backend
     is in read-only.  PR C flips the default to ``True`` and only
     caches a DEFINITIVE answer.
  2. **Cleanup is blocked in --read-only.**  Operators running in
     read-only after an engagement still need to be able to remove
     users that SAPMAP itself created on prior runs — that is a
     restorative action, not new attack surface.  PR C moves the two
     cleanup routes into ``READ_ONLY_SAFE``, drops the ``write-op``
     class from the three cleanup UI elements so the GUI exposes
     them, and removes ``_read_only_guard`` from the MCP cleanup tool.

The pins below are grouped by the subsystem they regress against:
  - FAIL-CLOSED  — MCP ``_is_read_only`` fail-closed semantics
  - BACKOFF      — exponential-backoff retry schedule
  - THREADING    — probe lock covers the read-then-write path
  - CLEANUP ROUTES  — cleanup now in READ_ONLY_SAFE, out of WRITE_ROUTES
  - CLEANUP UI    — the three cleanup widgets have no ``write-op`` class
  - CLEANUP MCP   — the MCP cleanup tool no longer calls ``_read_only_guard``
  - REPLY WORDING — the user-facing read-only reply no longer says "cleanup"
  - GATE          — the server gate does NOT 403 cleanup under --read-only
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

import sapmap_gui
import sapmap_mcp_server as mcp_server


_REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Shared fixture: reset the cache between tests so leftover state from one
# does not leak into the next.  The lock is left alone — it is created once
# per process; individual tests may re-grab the dict without touching it.
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_read_only_cache():
    with mcp_server._READ_ONLY_LOCK:
        mcp_server._READ_ONLY_CACHE.update({
            "checked": False,
            "read_only": True,          # fail-closed default (PR C)
            "last_probe": 0.0,
            "attempt_count": 0,
        })
    yield
    with mcp_server._READ_ONLY_LOCK:
        mcp_server._READ_ONLY_CACHE.update({
            "checked": False,
            "read_only": True,
            "last_probe": 0.0,
            "attempt_count": 0,
        })


# =========================================================================
# FAIL-CLOSED — the single biggest change in PR C
# =========================================================================

def test_default_before_any_probe_is_read_only_true():
    """Before the first probe runs, ``_is_read_only`` must return True.

    Issue #310 PR C: the MCP server is a SEPARATE process from the
    SAPMAP backend.  Until we have a definitive answer from /api/mode
    we must assume the backend is in read-only, so destructive tools
    don't get a free pass during startup races, misconfiguration, or
    firewall blocks.

    Adversarial-review finding (test-coverage CONFIRMED): the earlier
    version of this test only read the fixture-written cache state,
    so reverting the module-level default to ``read_only=False`` (the
    pre-PR-C bug) would still green-light this test.  This revision
    source-grep inspects the module-level cache literal AND exercises
    _is_read_only() on a cold cache to pin both the declared default
    and the actual call-path.
    """
    # 1. Source-grep the module-level default.  A refactor that
    #    reverts this literal to ``"read_only": False`` is the exact
    #    pre-PR-C bug; it would silently fail-open on startup and we
    #    want CI to fail loudly.
    src = (_REPO_ROOT / "modules/mcp/sapmap_mcp_server.py").read_text()
    # Look for the _READ_ONLY_CACHE literal.  Accept either single
    # or double quotes around the "read_only" key for flexibility.
    import re
    m = re.search(
        r"_READ_ONLY_CACHE\s*:\s*dict\s*=\s*\{(.*?)\}",
        src, re.DOTALL)
    assert m, "Could not locate _READ_ONLY_CACHE module-level literal"
    cache_literal = m.group(1)
    assert '"read_only": True' in cache_literal, (
        "The module-level _READ_ONLY_CACHE default MUST have "
        "read_only=True (fail-closed).  Reverting to False is the "
        "exact pre-PR-C bug.  Current literal:\n"
        f"  {cache_literal.strip()}")
    # 2. Behavioural pin: call the function on a cold cache (patched
    #    so no HTTP fires inside the backoff window would not matter
    #    anyway — attempt_count=0 means no backoff gate).  The
    #    autouse fixture already reset the cache; stub _api to raise
    #    (shouldn't be called before we assert anyway — the backoff
    #    gate at attempts=0 lets the probe run; we patch _api to
    #    return an error so the function returns the fail-closed
    #    default without caching).
    with patch.object(mcp_server, "_api",
                      return_value={"error": "backend not reachable"}):
        result = mcp_server._is_read_only()
    assert result is True, (
        "_is_read_only() on a cold cache with an unreachable "
        "backend MUST return True (fail-closed).  Got: "
        f"{result!r}")
    assert mcp_server._READ_ONLY_CACHE["checked"] is False, (
        "A failed probe must not cache 'checked=True' — otherwise a "
        "transient startup race locks the MCP fail-open for the "
        "whole process lifetime.")


def test_probe_failure_returns_true_and_does_not_cache():
    """A failed probe must:
      - return True (fail-closed),
      - NOT set checked=True (so a retry can succeed later).
    """
    # _api returns {"error": "..."} on any HTTP/network failure
    # (urllib.error.URLError is caught inside _api).
    with patch.object(mcp_server, "_api",
                      return_value={"error": "Cannot reach SAPMAP server"}):
        assert mcp_server._is_read_only() is True
    assert mcp_server._READ_ONLY_CACHE["checked"] is False, (
        "A failed probe MUST NOT cache 'checked=True' — the original "
        "bug was that a transient failure locked the MCP server open "
        "for its entire process lifetime.")
    assert mcp_server._READ_ONLY_CACHE["read_only"] is True, (
        "A failed probe must leave the fail-closed default in place.")


def test_probe_success_read_only_false_caches_and_opens():
    """A definitive answer of {"read_only": False} must be cached and
    further calls must not re-probe."""
    with patch.object(mcp_server, "_api",
                      return_value={"read_only": False}) as api:
        assert mcp_server._is_read_only() is False  # first call probes
        assert mcp_server._is_read_only() is False  # second: cached
        assert mcp_server._is_read_only() is False  # third: cached
    assert api.call_count == 1, (
        "A successful probe must be cached — the backend's mode is "
        "boot-time constant, so we probe once per process lifetime.")
    assert mcp_server._READ_ONLY_CACHE["checked"] is True


def test_probe_success_read_only_true_caches_and_closes():
    """A definitive answer of {"read_only": True} must also stick."""
    with patch.object(mcp_server, "_api",
                      return_value={"read_only": True}) as api:
        assert mcp_server._is_read_only() is True
        assert mcp_server._is_read_only() is True
    assert api.call_count == 1
    assert mcp_server._READ_ONLY_CACHE["checked"] is True


def test_probe_missing_read_only_key_fails_closed():
    """A backend that returns valid JSON but no ``read_only`` key is a
    protocol mismatch — treat it as a failure, not a green light."""
    with patch.object(mcp_server, "_api",
                      return_value={"some_other_field": True}):
        assert mcp_server._is_read_only() is True
    assert mcp_server._READ_ONLY_CACHE["checked"] is False


def test_probe_non_dict_response_fails_closed():
    """A string / list / None response (should not happen, but belt +
    braces) also fails closed without caching."""
    for bad in (None, "banana", ["read_only", True], 42):
        with mcp_server._READ_ONLY_LOCK:
            mcp_server._READ_ONLY_CACHE.update({
                "checked": False, "read_only": True,
                "last_probe": 0.0, "attempt_count": 0,
            })
        with patch.object(mcp_server, "_api", return_value=bad):
            assert mcp_server._is_read_only() is True, (
                f"Non-dict probe response {bad!r} must fail closed")
        assert mcp_server._READ_ONLY_CACHE["checked"] is False


def test_probe_recovery_after_initial_failure():
    """A failed probe followed by a successful one must land on the
    successful answer.  This is the primary motivation for NOT caching
    the failure — a backend that's slow to boot still gets a chance
    to be learned."""
    # First probe fails.  Pretend enough time has passed that the
    # backoff window has closed.
    with patch.object(mcp_server, "_api",
                      return_value={"error": "timeout"}):
        assert mcp_server._is_read_only() is True
    # Fast-forward past the first backoff slot (1.0s) without actually
    # sleeping — reach in and lower last_probe.
    with mcp_server._READ_ONLY_LOCK:
        mcp_server._READ_ONLY_CACHE["last_probe"] -= 60.0
    with patch.object(mcp_server, "_api",
                      return_value={"read_only": False}):
        assert mcp_server._is_read_only() is False
    assert mcp_server._READ_ONLY_CACHE["checked"] is True


# =========================================================================
# BACKOFF — repeated failures must not hammer the backend
# =========================================================================

def test_backoff_schedule_shape_is_stable():
    """Pin the exact schedule so a drift (e.g. someone dropping the
    30-s cap and making it 1-s forever) fails loudly."""
    assert mcp_server._READ_ONLY_BACKOFF_SCHEDULE == (1.0, 2.0, 5.0, 10.0, 30.0)


def test_backoff_blocks_rapid_retries(monkeypatch):
    """Two failed probes in quick succession should run _api() ONCE —
    the second call is inside the backoff window and must return the
    fail-closed default without re-probing.

    Adversarial-review finding (test-coverage PLAUSIBLE): the earlier
    test relied on wall-clock timing — a GC pause between the two
    ``_is_read_only`` calls could stretch past the 1.0 s first slot
    and flake the test.  This revision pins ``time.monotonic`` to a
    deterministic sequence so backoff behaviour is measured, not
    timing jitter.
    """
    # Return successively increasing monotonic values, each 0.1 s
    # apart — guaranteed inside the 1.0 s first backoff slot.
    ticks = iter([1000.0, 1000.1, 1000.2, 1000.3])
    monkeypatch.setattr(mcp_server.time, "monotonic",
                        lambda: next(ticks))
    with patch.object(mcp_server, "_api",
                      return_value={"error": "down"}) as api:
        assert mcp_server._is_read_only() is True
        assert mcp_server._is_read_only() is True
    assert api.call_count == 1, (
        "Backoff must suppress the second probe when the window has "
        "not yet elapsed.  Backoff schedule: "
        f"{mcp_server._READ_ONLY_BACKOFF_SCHEDULE}")


def test_backoff_allows_retry_after_window():
    """After the backoff window elapses, the next call probes again."""
    with patch.object(mcp_server, "_api",
                      return_value={"error": "down"}) as api:
        assert mcp_server._is_read_only() is True
        # Slide last_probe back far enough to escape any slot.
        with mcp_server._READ_ONLY_LOCK:
            mcp_server._READ_ONLY_CACHE["last_probe"] -= 999.0
        assert mcp_server._is_read_only() is True
    assert api.call_count == 2, (
        "After the backoff window elapses, a new probe must fire.")


def test_backoff_caps_at_final_slot():
    """After many failures, the retry delay must plateau at the last
    slot (30 s) rather than growing without bound or indexing out of
    range.

    Adversarial-review finding (test-coverage CONFIRMED): the earlier
    test ended with ``assert final_slot == 30.0`` where final_slot
    just re-read the schedule constant — a tautology on the schedule
    which test_backoff_schedule_shape_is_stable already pins.  An
    off-by-one that computed ``schedule[-2]`` would still pass.  This
    revision instead measures the actual effective backoff window at
    attempts >> len(schedule) by setting last_probe to a known value
    and reading back the gate's effective-delay behaviour.
    """
    with patch.object(mcp_server, "_api",
                      return_value={"error": "down"}) as api:
        # Simulate ten probes — each slides last_probe back to permit
        # the next attempt.
        for _ in range(10):
            mcp_server._is_read_only()
            with mcp_server._READ_ONLY_LOCK:
                mcp_server._READ_ONLY_CACHE["last_probe"] -= 999.0
    assert api.call_count == 10
    assert mcp_server._READ_ONLY_CACHE["attempt_count"] == 10
    # Pin the ACTUAL effective backoff delay at attempts=10: set
    # last_probe to a point 29s in the past and verify that a call
    # within the 30-s window is suppressed, while one 31s in the past
    # is allowed.  This exercises the code path 'min(attempts-1,
    # len-1)' rather than re-asserting the schedule constant.
    with mcp_server._READ_ONLY_LOCK:
        now_frozen = time.monotonic()
        # 29s elapsed — still inside the 30s cap.  Expected: no new
        # probe fires.
        mcp_server._READ_ONLY_CACHE["last_probe"] = now_frozen - 29.0
    with patch.object(mcp_server, "_api",
                      return_value={"error": "down"}) as api:
        mcp_server._is_read_only()
    assert api.call_count == 0, (
        "At attempts=10 the backoff cap should suppress a probe "
        "29 s after the last probe (inside the 30 s cap).  "
        f"Observed {api.call_count} probe(s) — the cap is wrong or "
        "the schedule has drifted.")
    # 31s elapsed — past the 30s cap.  Expected: one new probe.
    with mcp_server._READ_ONLY_LOCK:
        mcp_server._READ_ONLY_CACHE["last_probe"] = (
            time.monotonic() - 31.0)
    with patch.object(mcp_server, "_api",
                      return_value={"error": "down"}) as api:
        mcp_server._is_read_only()
    assert api.call_count == 1, (
        "At attempts=10 the backoff cap should ALLOW a probe 31 s "
        "after the last probe (past the 30 s cap).  "
        f"Observed {api.call_count} probe(s) — the cap is wrong or "
        "the gate rejected an in-window retry.")


# =========================================================================
# THREADING — the probe path must be concurrency-safe
# =========================================================================

def test_only_one_probe_fires_under_concurrent_first_calls():
    """When N threads race on the first call, at most ONE should issue
    an HTTP probe — the rest see the cached answer.

    This matters because FastMCP runs tool handlers on worker threads;
    if many destructive tools fire at once we must not stampede
    /api/mode with N identical requests.

    Adversarial-review finding (test-coverage PLAUSIBLE): the earlier
    fake_api slept only 0.05 s, shorter than the first backoff slot
    (1.0 s), so the backoff alone could cap probes at 1 and the test
    could not distinguish 'lock serialises' from 'backoff suppresses'.
    This revision sleeps 1.5 s — longer than the 1.0 s first slot —
    so a thread arriving while the first probe is in flight could
    only be suppressed by the LOCK (not by backoff, since the probe
    hasn't bumped last_probe past the slot yet).  A regression that
    drops the lock but keeps the backoff bump would then show N
    probes rather than 1.
    """
    probe_hits = []
    probe_started = threading.Event()

    def fake_api(method, path, **kwargs):
        probe_hits.append(path)
        probe_started.set()
        # Hold the first probe longer than the first backoff slot
        # (1.0s) so the test cannot be satisfied by backoff alone.
        time.sleep(1.5)
        return {"read_only": False}

    with patch.object(mcp_server, "_api", side_effect=fake_api):
        threads = [threading.Thread(target=mcp_server._is_read_only)
                   for _ in range(8)]
        for t in threads:
            t.start()
        # Wait for the first probe to start, then verify the others
        # can't stampede while it's in flight.
        assert probe_started.wait(timeout=2.0), (
            "The first probe never started — deadlock somewhere")
        for t in threads:
            t.join(timeout=5.0)
    assert probe_hits == ["/api/mode"], (
        "Only one probe should fire — but we saw "
        f"{len(probe_hits)} hits: {probe_hits}.  Regression likely: "
        "lock dropped around the probe path, letting N threads race "
        "past the attempts==0 gate.")
    assert mcp_server._READ_ONLY_CACHE["checked"] is True


# =========================================================================
# CLEANUP ROUTES — now in READ_ONLY_SAFE, out of WRITE_ROUTES
# =========================================================================

@pytest.mark.parametrize("route", [
    "/api/node/<sid>/cleanup",
    "/api/actions/cleanup_all",
])
def test_cleanup_route_in_read_only_safe(route):
    """PR C moves the cleanup routes from WRITE_ROUTES to
    READ_ONLY_SAFE.  Removing only SAPMAP-created users is a
    restorative action (undoes earlier runs' side effects), not new
    attack surface, so --read-only MUST allow it.
    """
    assert route in sapmap_gui.READ_ONLY_SAFE, (
        f"{route} must be in READ_ONLY_SAFE after PR C — operators "
        f"running --read-only after an engagement still need to clean "
        f"up SAPMAP-created users.")


@pytest.mark.parametrize("route", [
    "/api/node/<sid>/cleanup",
    "/api/actions/cleanup_all",
])
def test_cleanup_route_not_in_write_routes(route):
    """Moving must be a MOVE, not a copy — the disjoint invariant from
    test_route_classification_310.py would otherwise fail."""
    assert route not in sapmap_gui.WRITE_ROUTES, (
        f"{route} must be removed from WRITE_ROUTES by PR C — a route "
        f"in both sets is ambiguous and the classification CI test "
        f"would (correctly) fail.")


def test_cleanup_routes_still_classified():
    """Sanity: moving must preserve the "every POST/DELETE is in
    exactly one set" invariant."""
    classified = sapmap_gui.WRITE_ROUTES | sapmap_gui.READ_ONLY_SAFE
    for route in ("/api/node/<sid>/cleanup", "/api/actions/cleanup_all"):
        assert route in classified


# =========================================================================
# CLEANUP UI — three widgets that had write-op must now not have it
# =========================================================================

def test_html_cleanup_all_toolbar_item_has_no_write_op():
    """The toolbar dropdown's 'Cleanup All Users' item used to be
    tagged write-op (hidden in --read-only by CSS).  PR C drops the
    tag so operators see the cleanup action in read-only.
    """
    src = (_REPO_ROOT / "modules/core/sapmap_html.py").read_text()
    # Pin the exact element shape — a drift (e.g. someone re-adding
    # write-op) must fail loudly.
    assert ('<div class="dd-item" onclick="cleanupAll()">&#129529; '
            'Cleanup All Users</div>') in src
    assert 'dd-item write-op" onclick="cleanupAll()"' not in src, (
        "The toolbar 'Cleanup All Users' must NOT carry the write-op "
        "class after PR C — it must stay visible in --read-only mode.")


def test_html_cleanup_submenu_group_has_no_write_op():
    """The per-node right-click Cleanup submenu group used to be
    tagged write-op; PR C drops the tag."""
    src = (_REPO_ROOT / "modules/core/sapmap_html.py").read_text()
    assert '<div class="ctx-group write-op">\n    <div class="ctx-item">&#128465; Cleanup</div>' not in src, (
        "The Cleanup submenu <div class=\"ctx-group\"> must NOT carry "
        "write-op after PR C.")


def test_html_map_cleanup_all_item_has_no_write_op():
    """The map-background 'Cleanup All Users' item used to be tagged
    write-op; PR C drops the tag."""
    src = (_REPO_ROOT / "modules/core/sapmap_html.py").read_text()
    assert 'ctx-item write-op" data-action="map_cleanup_all"' not in src, (
        "map_cleanup_all must NOT carry write-op after PR C.")
    # Positive pin — the item still exists.
    assert 'data-action="map_cleanup_all"' in src


# =========================================================================
# CLEANUP MCP — the MCP cleanup tool must not refuse in read-only
# =========================================================================

def test_mcp_cleanup_tool_source_has_no_read_only_guard():
    """Source-level pin: the ``cleanup`` MCP tool must not call
    ``_read_only_guard``.  PR C drops it so an operator can invoke
    cleanup from the MCP interface in read-only mode.

    Adversarial-review finding (test-coverage CONFIRMED): the earlier
    test used a hard-coded regex that matched the exact signature
    ``cleanup(sid: str = "", confirm: bool = False)``.  Any benign
    signature change (new parameter, type-annotation style shift)
    made the regex miss and the assertion then errored on the fallback
    "Could not locate..." message instead of pinning the invariant —
    a regression re-introducing _read_only_guard() would pass.  This
    revision uses ``inspect.getsource`` on the FastMCP-registered
    tool object, which is robust to signature changes.
    """
    import inspect
    tool_attr = getattr(mcp_server, "cleanup", None)
    assert tool_attr is not None, (
        "cleanup tool missing from sapmap_mcp_server module")
    fn = getattr(tool_attr, "fn", tool_attr)
    body = inspect.getsource(fn)
    assert "_read_only_guard()" not in body, (
        "The MCP cleanup tool must NOT call _read_only_guard() "
        "after PR C — the whole point of the PR is that cleanup is "
        "allowed in --read-only mode.  Source:\n"
        f"{body}")
    # Positive pin: confirm=true is still required.
    assert 'if not confirm' in body


def test_mcp_cleanup_tool_still_requires_confirm(monkeypatch):
    """Behavioural pin: calling the MCP cleanup tool without
    confirm=true still returns the 'blocked' sentinel — PR C relaxes
    ONLY the read-only guard, not the explicit-confirmation guard.
    """
    # Grab the undecorated function from the MCP tool registry.
    # FastMCP decorates tools with @mcp.tool(); the original function
    # is stored on the tool manager.  Simpler: import the module and
    # pull the registered tool's fn.
    # Fallback: just call the module attribute (FastMCP doesn't
    # shadow sync bodies with async ones for simple string returns,
    # but the attribute may be a FunctionTool rather than a plain fn,
    # so handle both.)
    import json as _json
    import sapmap_mcp_server as m
    # FastMCP keeps tool fns reachable via module attribute by name.
    tool_attr = getattr(m, "cleanup", None)
    assert tool_attr is not None, "cleanup tool missing from module"
    # If FastMCP wrapped the fn, unwrap to get the real body.
    fn = getattr(tool_attr, "fn", tool_attr)
    # Should not even attempt HTTP — blocked by confirm=False.
    api_calls = []
    monkeypatch.setattr(
        m, "_api", lambda *a, **kw: api_calls.append((a, kw)) or {})
    monkeypatch.setattr(
        m, "_wait_for_tasks", lambda *a, **kw: True)
    out = fn(sid="", confirm=False)
    parsed = _json.loads(out)
    assert parsed.get("status") == "blocked"
    assert "confirm" in parsed.get("message", "").lower()
    assert api_calls == [], (
        "The MCP cleanup tool must NOT hit the backend when "
        "confirm=False.")


def test_mcp_cleanup_tool_with_read_only_and_confirm_proceeds(monkeypatch):
    """Behavioural pin: with the backend in read-only mode AND
    confirm=true, the MCP cleanup tool must make the POST — PR C
    allows exactly this flow.

    Adversarial-review finding (test-coverage CONFIRMED): the earlier
    test patched ``_wait_for_tasks`` to a no-op lambda but never
    asserted it was called.  The cleanup tool's contract is
    POST-then-wait-for-drain with timeout=300; a regression that
    drops the ``_wait_for_tasks`` call would silently return before
    the backend finished cleanup.  This revision uses a MagicMock
    and asserts it was invoked with timeout=300.
    """
    import json as _json
    from unittest.mock import MagicMock
    import sapmap_mcp_server as m
    tool_attr = getattr(m, "cleanup")
    fn = getattr(tool_attr, "fn", tool_attr)

    # Pin the cache to read_only=True so the guard, if still there,
    # would fire.
    with m._READ_ONLY_LOCK:
        m._READ_ONLY_CACHE.update({
            "checked": True, "read_only": True,
            "last_probe": 0.0, "attempt_count": 0,
        })
    api_calls = []
    def fake_api(method, path, payload=None, **kw):
        api_calls.append((method, path))
        return {"status": "started"}
    mock_wait = MagicMock(return_value=True)
    monkeypatch.setattr(m, "_api", fake_api)
    monkeypatch.setattr(m, "_wait_for_tasks", mock_wait)
    out = fn(sid="", confirm=True)
    # Must have hit the backend.
    assert api_calls == [("POST", "/api/actions/cleanup_all")], (
        "In --read-only mode with confirm=true, the MCP cleanup tool "
        "must still make the POST to /api/actions/cleanup_all.  "
        f"Got api_calls={api_calls!r}")
    parsed = _json.loads(out)
    assert parsed.get("status") == "started"
    # Contract pin: cleanup must POST-THEN-WAIT for the background
    # task to drain; otherwise the tool returns 'started' before the
    # backend finishes, misleading the operator.
    assert mock_wait.call_count == 1, (
        "The MCP cleanup tool must call _wait_for_tasks after POST — "
        "a regression that drops the drain-wait leaves the tool "
        "silently returning early.  Call count was: "
        f"{mock_wait.call_count}")
    # Pin the timeout so a drift to e.g. 10s (too short for real
    # cleanup) fails here.
    call_args = mock_wait.call_args
    assert call_args.kwargs.get("timeout") == 300 or \
           300 in call_args.args, (
        "_wait_for_tasks must be invoked with timeout=300.  "
        f"Observed args={call_args}")


# =========================================================================
# REPLY WORDING — _READ_ONLY_REPLY no longer says "cleanup"
# =========================================================================

def test_read_only_reply_does_not_mention_cleanup_in_disabled_list():
    """The user-facing reply used to list "cleanup" among disabled
    actions.  PR C allows cleanup in --read-only, so the reply must
    not claim otherwise — a stale reply would confuse operators into
    thinking their cleanup call was refused when it actually
    succeeded.

    Adversarial-review finding (test-coverage CONFIRMED): the earlier
    test used ``split(')')[0]`` to extract the "disabled list"
    heuristic.  If the clarification sentence moved BEFORE the
    disabled list (e.g. "Cleanup (of sapmap users) is allowed;
    destructive actions (create-user, ...) disabled."), the split
    boundary would move too and the test would fail on a strictly
    more correct wording.  This revision pins the actual invariant
    with two independent assertions: (a) a POSITIVE pin that the
    clarification sentence is present, (b) a NEGATIVE pin that the
    phrase "cleanup... disabled" or "no cleanup" never appears.
    """
    reply = mcp_server._READ_ONLY_REPLY
    reply_lower = reply.lower()
    # Positive pin: the reply clarifies that cleanup IS allowed.
    allowed_phrases = (
        "cleanup of sapmap-created users is still allowed",
        "cleanup is allowed in read-only",
        "cleanup is still allowed",
        "cleanup remains available",
    )
    assert any(p in reply_lower for p in allowed_phrases), (
        "The _READ_ONLY_REPLY must clarify that cleanup is allowed "
        "in read-only mode.  None of the expected phrases were "
        f"found.  Current reply:\n  {reply}")
    # Negative pin: the reply must NOT contain any phrase that
    # claims cleanup is disabled or no-op.
    forbidden_phrases = (
        "no cleanup",
        "cleanup disabled",
        "cleanup is disabled",
        "cleanup... disabled",
        "cleanup is blocked",
    )
    for p in forbidden_phrases:
        assert p not in reply_lower, (
            f"The _READ_ONLY_REPLY must not contain {p!r} after "
            f"PR C — cleanup is allowed.  Current reply:\n  {reply}")
    # The reply should still mention the mode and the restart hint.
    assert "read-only" in reply_lower
    assert "restart" in reply_lower


# =========================================================================
# GATE — a live POST to cleanup under --read-only must succeed
# =========================================================================

def _call_app(app, path, method="POST"):
    """Invoke a Bottle WSGI app and return (status_code, body).  Same
    shape as test_readonly_gate_a1_310.py — pure stdlib so we don't
    pick up a webtest dependency just for this test file."""
    import io
    import sys as _sys
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured["status"] = status

    env = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "SERVER_NAME": "127.0.0.1",
        "SERVER_PORT": "8080",
        "HTTP_HOST": "127.0.0.1:8080",
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(b""),
        "wsgi.errors": _sys.stderr,
        "wsgi.multithread": False,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
        "CONTENT_LENGTH": "0",
    }
    chunks = app(env, start_response)
    body = b"".join(c if isinstance(c, (bytes, bytearray)) else c.encode()
                    for c in chunks)
    return int(captured["status"].split(" ", 1)[0]), body.decode(
        "utf-8", errors="replace")


def test_readonly_gate_does_not_block_cleanup_all():
    """End-to-end pin: route /api/actions/cleanup_all through the
    Bottle gate with is_read_only() True and assert NOT 403.

    Mirrors the style of test_readonly_gate_a1_310.py — uses the real
    Bottle app so a drift in either the gate OR the READ_ONLY_SAFE
    seed list fails here.
    """
    import sapmap_mode
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)

    sapmap_mode.set_read_only(True)
    try:
        status, body = _call_app(app, "/api/actions/cleanup_all",
                                 method="POST")
        assert status != 403, (
            f"The read-only gate must NOT refuse "
            f"/api/actions/cleanup_all after PR C — got "
            f"HTTP {status}: {body[:200]!r}")
        assert '"read_only_mode"' not in body, (
            f"Gate fired the read_only_mode payload for cleanup_all "
            f"— body={body[:200]!r}")
    finally:
        sapmap_mode.set_read_only(False)


def test_readonly_gate_does_not_block_per_node_cleanup():
    """Same as above but for the per-node variant."""
    import sapmap_mode
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)

    sapmap_mode.set_read_only(True)
    try:
        status, body = _call_app(app, "/api/node/NONEXISTENT/cleanup",
                                 method="POST")
        assert status != 403, (
            f"The read-only gate must NOT refuse "
            f"/api/node/<sid>/cleanup after PR C — got "
            f"HTTP {status}: {body[:200]!r}")
        assert '"read_only_mode"' not in body
    finally:
        sapmap_mode.set_read_only(False)


# =========================================================================
# Comment-sync pin — the old TODO in WRITE_ROUTES must be replaced
# =========================================================================

def test_source_note_reflects_cleanup_move():
    """The old comment in WRITE_ROUTES said 'PR C will move cleanup to
    READ_ONLY_SAFE'.  Now that PR C has done the move, that comment
    would be stale.  Pin that the source reflects the completed move
    so readers of WRITE_ROUTES aren't confused about current state.
    """
    src = (_REPO_ROOT / "modules/core/sapmap_gui.py").read_text()
    # The stale TODO must be gone.
    assert "PR C (per issue #310 suggestion) will move\n" not in src and \
           "PR C will move" not in src, (
        "The old 'PR C will move cleanup' TODO must be replaced now "
        "that PR C has done the move.")
    # A positive note must explain the move inside WRITE_ROUTES.
    assert "moved both cleanup routes to READ_ONLY_SAFE" in src, (
        "WRITE_ROUTES must retain a note explaining WHY cleanup is "
        "no longer there — issue #310 PR C's rationale (restorative "
        "action, not new attack surface).")


# =========================================================================
# GATE CONTROL — non-cleanup WRITE route still 403s under --read-only
# =========================================================================
# Adversarial-review finding (test-coverage CONFIRMED): the cleanup
# pass-through tests above are directional (they verify cleanup is NOT
# refused).  Without a sibling 'control' pin that an ORDINARY write
# route IS still refused, this test file would still pass if someone
# accidentally moved every WRITE_ROUTES entry into READ_ONLY_SAFE.
# Pin one representative destructive route to anchor the gate itself.

@pytest.mark.parametrize("write_route", [
    "/api/actions/autopwn",
    "/api/node/SID/create_user",
])
def test_readonly_gate_still_blocks_non_cleanup_write_routes(write_route):
    """A canonical WRITE_ROUTES-listed destructive endpoint MUST still
    return 403 + the ``read_only_mode`` payload under --read-only.
    Guards against an overshoot that moves additional write routes
    into READ_ONLY_SAFE by accident."""
    import sapmap_mode
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)

    sapmap_mode.set_read_only(True)
    try:
        status, body = _call_app(app, write_route, method="POST")
        assert status == 403, (
            f"The read-only gate must refuse {write_route} but got "
            f"HTTP {status}: {body[:200]!r}.  If this route now "
            f"legitimately belongs in READ_ONLY_SAFE, update the "
            f"test parametrize list.")
        assert '"read_only_mode"' in body, (
            f"Expected read_only_mode payload for {write_route}; "
            f"got body={body[:200]!r}")
    finally:
        sapmap_mode.set_read_only(False)


# =========================================================================
# STRICT VALUE CHECK — bool(data['read_only']) is no longer acceptable
# =========================================================================
# Adversarial-review finding (correctness-fail-closed CONFIRMED, nit).
# The original code coerced data['read_only'] via bool(), which maps
# JSON null, 0, '', [], and {} to False and caches read_only=False.
# PR C's revised code uses strict ``is True``/``is False``; anything
# else fails closed without caching.

@pytest.mark.parametrize("bad_value", [None, 0, "", [], {},
                                        "true", "false", 1, "yes"])
def test_non_bool_read_only_value_fails_closed(bad_value):
    """A /api/mode response that carries a ``read_only`` key of a
    non-strict-bool type must FAIL CLOSED (return True) without
    caching.  Pins the defense-in-depth switch from ``bool(...)`` to
    ``is True``/``is False``.
    """
    with patch.object(mcp_server, "_api",
                      return_value={"read_only": bad_value}):
        result = mcp_server._is_read_only()
    assert result is True, (
        f"Non-bool read_only value {bad_value!r} must fail closed, "
        f"got result={result!r}")
    assert mcp_server._READ_ONLY_CACHE["checked"] is False, (
        f"Non-bool read_only value {bad_value!r} must NOT cache a "
        "definitive answer — the next probe should retry.")


def test_fail_closed_returns_literal_true_not_cache_read():
    """PR C fix (adversarial-review nit #2): the backoff-gated and
    error-path returns use ``return True`` literally so the
    fail-closed property is STRUCTURAL rather than invariant-
    dependent.  A future change that resets ``checked`` without
    resetting ``read_only`` cannot silently flip these returns into
    fail-open.

    This test writes read_only=False into the cache while leaving
    checked=False (the exact invariant-violating state the finding
    describes) and asserts that _is_read_only() still returns True.
    """
    with mcp_server._READ_ONLY_LOCK:
        mcp_server._READ_ONLY_CACHE.update({
            "checked": False,
            "read_only": False,      # <-- inverted invariant
            "last_probe": time.monotonic() - 0.1,  # inside backoff
            "attempt_count": 1,
        })
    # Backoff window is still active (delta < first slot = 1.0s).
    # The function must return True (literal) even though the cache
    # has read_only=False.
    result = mcp_server._is_read_only()
    assert result is True, (
        "Backoff-gated return must be a LITERAL True, not a cache "
        "read.  If a future PR resets 'checked' without resetting "
        "'read_only', the cache can hold inconsistent state and a "
        "cache-read would silently fail-open.  Got: "
        f"{result!r} (cache: {dict(mcp_server._READ_ONLY_CACHE)})")


# =========================================================================
# BACKEND SAFETY GUARDS — SAPMAP-prefix enforcement + cross-SID refuse
# =========================================================================
# Adversarial-review findings (cleanup-safety-semantics IMPORTANT).
# PR C allows cleanup in --read-only on the thesis that cleanup only
# removes users SAPMAP itself created ("restorative, not new attack
# surface").  For that thesis to actually hold:
#   - cleanup_node_users MUST refuse usernames that don't match
#     SAPMAP_USER_PREFIX (defense against tampered state files).
#   - _delete_user_via_dbcon MUST refuse schemas that don't match the
#     target SID (defense against shared-HANA schema-fallback
#     cross-SID delete).
# These tests pin both guards.

def test_cleanup_refuses_non_sapmap_username(monkeypatch):
    """cleanup_node_users must refuse to BAPI_USER_DELETE a username
    that doesn't match SAPMAP's own prefix — a tampered state file
    with username='DDIC' (or any non-SAPMAP user) must be left
    untouched and recorded as a failure."""
    from sapmap_models import SAPNode, CreatedUser, SAPMAPState, Credentials
    from sapmap_config import SAPMAP_USER_PREFIX
    import sapmap_cleanup
    import sapmap_gui

    node = SAPNode(sid="TST", ip="192.0.2.1")
    node.created_users = [
        CreatedUser(username="DDIC", sid="TST", client="000",
                    hostname="h", ip="192.0.2.1", instance_nr="00",
                    method="rfc"),
    ]
    node.credentials = [Credentials(
        username="admin", password="x", client="000", verified=True)]
    state = SAPMAPState()

    # Patch delete_user at cleanup's own call-site resolution path
    # (``sapmap_cleanup.sapmap_rfc.delete_user``).  ``monkeypatch``
    # with the live module attribute is robust against earlier tests
    # that may have swapped ``sys.modules['sapmap_rfc']`` out from
    # under us without proper restore.
    delete_calls = []

    def fake_delete_user(n, uname, creds):
        delete_calls.append(uname)
        return True

    monkeypatch.setattr(
        sapmap_cleanup.sapmap_rfc, "delete_user", fake_delete_user)
    # Stub out the SOAP resolver to force the RFC path.
    monkeypatch.setattr(
        sapmap_gui, "resolve_soap_session_for_node",
        lambda state, node: (None, None))

    result = sapmap_cleanup.cleanup_node_users(node, state)

    # The DDIC entry must be in 'failed', NOT 'deleted'.
    assert "DDIC" in result["failed"], (
        f"cleanup_node_users must refuse 'DDIC' (not a "
        f"{SAPMAP_USER_PREFIX!r}-prefixed username).  Result: {result}")
    assert "DDIC" not in result["deleted"]
    # BAPI_USER_DELETE must never have been called.
    assert delete_calls == [], (
        "sapmap_rfc.delete_user MUST NOT be called for a non-SAPMAP "
        f"username.  Was called with: {delete_calls}")
    # The tampered record must remain in node.created_users for
    # operator review, not be silently removed.
    assert any(u.username == "DDIC" for u in node.created_users), (
        "Non-SAPMAP CreatedUser records should remain in state for "
        "operator review, not be silently removed.")


def test_cleanup_accepts_sapmap_prefixed_username(monkeypatch):
    """Control: cleanup MUST still delete a username that matches the
    SAPMAP prefix.  This pins the guard isn't over-tight."""
    from sapmap_models import SAPNode, CreatedUser, SAPMAPState, Credentials
    import sapmap_cleanup
    import sapmap_gui

    node = SAPNode(sid="TST", ip="192.0.2.1")
    node.created_users = [
        CreatedUser(username="SAPMAP00", sid="TST", client="000",
                    hostname="h", ip="192.0.2.1", instance_nr="00",
                    method="rfc"),
    ]
    node.credentials = [Credentials(
        username="admin", password="x", client="000", verified=True)]
    state = SAPMAPState()

    delete_calls = []

    def fake_delete_user(n, uname, creds):
        delete_calls.append(uname)
        return True

    monkeypatch.setattr(
        sapmap_cleanup.sapmap_rfc, "delete_user", fake_delete_user)
    monkeypatch.setattr(
        sapmap_gui, "resolve_soap_session_for_node",
        lambda state, node: (None, None))

    result = sapmap_cleanup.cleanup_node_users(node, state)

    assert result["deleted"] == ["SAPMAP00"], (
        f"cleanup_node_users MUST delete the SAPMAP00 entry.  "
        f"Result: {result}")
    assert delete_calls == ["SAPMAP00"]


def test_is_sapmap_managed_username_helper_shape():
    """Direct unit test for the guard helper."""
    import sapmap_cleanup as _c
    assert _c._is_sapmap_managed_username("SAPMAP00") is True
    assert _c._is_sapmap_managed_username("sapmap01") is True  # case-insensitive
    assert _c._is_sapmap_managed_username("  SAPMAP99  ") is True  # strip ws
    assert _c._is_sapmap_managed_username("DDIC") is False
    assert _c._is_sapmap_managed_username("SAP*") is False
    assert _c._is_sapmap_managed_username("SOLMAN_ADMIN") is False
    assert _c._is_sapmap_managed_username("") is False
    assert _c._is_sapmap_managed_username(None) is False


def test_dbcon_cleanup_refuses_cross_sid_schema_resolution():
    """_delete_user_via_dbcon must refuse to DELETE when the resolver
    returned a schema name that does not match SAP<SID> / SAP<SID>DB
    — the shared-HANA cross-SID safety guard."""
    from sapmap_models import SAPNode, CreatedUser, DBCONConnection
    import sapmap_cleanup

    # The dbcon edge points at SID=DEV, but the resolver will return
    # the UNRELATED 'SAPQASDB' schema name (the exact shared-HANA
    # cross-SID scenario the adversarial review flagged).
    source = SAPNode(sid="SRC", ip="192.0.2.10")
    edge = DBCONConnection(
        con_name="HDB_DEV", dbms="HDB",
        host="shared-hana.example", port=30015,
        user="SYSTEM", password="x", dbname="",
        target_sid="DEV",
    )
    source.dbcon_edges = [edge]
    user = CreatedUser(username="SAPMAP00", sid="DEV", client="100",
                      hostname="shared-hana.example", ip="192.0.2.20",
                      instance_nr="00",
                      method="dbcon_direct")

    delete_sql = []

    class FakeCursor:
        def execute(self, *a, **kw):
            delete_sql.append(a[0] if a else "")
        def fetchone(self):
            return (0,)
        def close(self):
            pass

    class FakeConn:
        def cursor(self):
            return FakeCursor()
        def close(self):
            pass

    class FakeHDBCLI:
        @staticmethod
        def connect(**kwargs):
            return FakeConn()

    import unittest.mock as _mock
    with _mock.patch(
            "sap_dbcon_probe._import_hdbcli",
            return_value=(FakeHDBCLI, None)):
        with _mock.patch(
                "sap_dbcon_probe._resolve_sap_schema",
                return_value="SAPQASDB"):  # UNRELATED SID's schema
            success = sapmap_cleanup._delete_user_via_dbcon(source, user)

    assert success is False, (
        "_delete_user_via_dbcon must refuse when the resolver "
        "returned a schema name outside the SID-scoped candidates "
        "(cross-SID safety guard).")
    assert delete_sql == [], (
        "No DELETE SQL must be issued when the schema doesn't match "
        f"the target SID.  Got SQL: {delete_sql}")


def test_dbcon_cleanup_accepts_sid_scoped_schema():
    """Control: cleanup must still proceed when the resolver returned
    a correctly-SID-scoped schema name."""
    from sapmap_models import SAPNode, CreatedUser, DBCONConnection
    import sapmap_cleanup

    source = SAPNode(sid="SRC", ip="192.0.2.10")
    edge = DBCONConnection(
        con_name="HDB_DEV", dbms="HDB",
        host="shared-hana.example", port=30015,
        user="SYSTEM", password="x", dbname="",
        target_sid="DEV",
    )
    source.dbcon_edges = [edge]
    user = CreatedUser(username="SAPMAP00", sid="DEV", client="100",
                      hostname="shared-hana.example", ip="192.0.2.20",
                      instance_nr="00",
                      method="dbcon_direct")

    delete_sql = []

    class FakeCursor:
        def execute(self, sql, *a, **kw):
            delete_sql.append(sql)
        def fetchone(self):
            # Verification query — row gone.
            return (0,)
        def close(self):
            pass

    class FakeConn:
        def cursor(self):
            return FakeCursor()
        def close(self):
            pass

    class FakeHDBCLI:
        @staticmethod
        def connect(**kwargs):
            return FakeConn()

    import unittest.mock as _mock
    with _mock.patch(
            "sap_dbcon_probe._import_hdbcli",
            return_value=(FakeHDBCLI, None)):
        with _mock.patch(
                "sap_dbcon_probe._resolve_sap_schema",
                return_value="SAPDEVDB"):  # SID-scoped
            success = sapmap_cleanup._delete_user_via_dbcon(source, user)

    assert success is True
    # 4 deletes + 1 select = 5 SQL statements expected.
    assert len(delete_sql) == 5, (
        f"Expected 5 SQL statements (4 DELETE + 1 verify SELECT), "
        f"got {len(delete_sql)}: {delete_sql}")


# =========================================================================
# UI / DOCS DRIFT — banner + argparse help + mode-badge must not say
# cleanup is blocked.
# =========================================================================
# Adversarial-review findings (integration-gui-mcp-drift IMPORTANT,
# all three CONFIRMED by the verifier).  These are the first things an
# operator sees when they launch --read-only or hover the badge; they
# must match the new behaviour.

def test_sapmap_argparse_help_does_not_claim_no_cleanup():
    """`python3 sapmap.py --help` ships the argparse help text.  PR C
    allows cleanup in --read-only, so the help must not claim 'no
    cleanup'."""
    src = (_REPO_ROOT / "sapmap.py").read_text()
    # Extract the --read-only argparse block.
    import re
    m = re.search(
        r'parser\.add_argument\("--read-only"[^)]*?help=([^)]+)\)',
        src, re.DOTALL)
    assert m, "Could not locate --read-only argparse definition"
    help_text = m.group(1)
    assert '"no cleanup"' not in help_text.lower() and \
           '"no cleanup,"' not in help_text.lower() and \
           'no cleanup,' not in help_text.lower() and \
           'no cleanup ' not in help_text.lower(), (
        "sapmap.py --help --read-only help text must not list 'no "
        "cleanup' after PR C.  Current help:\n"
        f"{help_text[:600]}")


def test_sapmap_startup_banner_does_not_claim_cleanup_blocked():
    """The --read-only startup banner printed at process start must
    match PR C's behaviour — cleanup is allowed."""
    src = (_REPO_ROOT / "sapmap.py").read_text()
    # Pin the specific stale phrasing is gone.
    assert "(create-user, exploit, autopwn, cleanup,\")" not in src
    assert '"  action (create-user, exploit, autopwn, cleanup,"' \
        not in src, (
        "The old banner line listing 'cleanup' among blocked "
        "actions must be updated.")
    # Positive pin: the banner clarifies cleanup is allowed.
    assert "cleanup of sapmap-created users" in src.lower(), (
        "The --read-only startup banner must clarify that cleanup "
        "of SAPMAP-created users is allowed in read-only mode.")


def test_mode_badge_tooltip_does_not_claim_cleanup_disabled():
    """The green READ-ONLY badge's title tooltip is the most visible
    legend for read-only semantics.  It must not list cleanup among
    disabled actions."""
    src = (_REPO_ROOT / "modules/core/sapmap_html.py").read_text()
    # Find the mode-badge span.
    import re
    m = re.search(
        r'id="mode-badge"[^>]*?title="([^"]+)"', src)
    assert m, "Could not locate id=\"mode-badge\" title attribute"
    tooltip = m.group(1)
    # The old wording listed "exploits, cleanup, credential dumps" —
    # cleanup must be gone from that list.
    assert "cleanup," not in tooltip.lower() or \
           "cleanup of sapmap" in tooltip.lower(), (
        "The mode-badge tooltip must not list 'cleanup' among "
        "disabled actions; it should clarify cleanup is allowed.  "
        f"Current tooltip:\n  {tooltip}")
    # Positive pin: the clarification is present.
    assert "cleanup of sapmap-created users" in tooltip.lower(), (
        "The mode-badge tooltip must clarify that cleanup of "
        "SAPMAP-created users is still allowed in read-only mode.")
