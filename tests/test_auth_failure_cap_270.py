#!/usr/bin/env python3
"""Issue #270 — the Basic-auth failed-login table must be bounded.

BasicAuthMiddleware._failures maps a lowercased username -> [count, first_ts].
A client submitting a stream of UNIQUE usernames would otherwise grow it
without limit (each entry only expires after lockout_seconds) — an
unauthenticated pre-auth memory-DoS on the --auth path.

Pinned behaviour: _note_failure caps the table at _MAX_FAILURE_ENTRIES, first
sweeping expired entries; when the table is full of LIVE entries it refuses to
add a NEW key rather than evict a live one (evicting a live entry would reset a
genuine near-lockout counter — abusable to keep a targeted account unlocked).
An existing key is ALWAYS incremented, so a real attack on a known username
still trips the lockout even under memory pressure.
"""
from __future__ import annotations

import pytest

import modules  # noqa: F401  (registers subpackage paths)
import sapmap_auth
from sapmap_auth import BasicAuthMiddleware


def _mw(max_failures=5, lockout_seconds=300):
    return BasicAuthMiddleware(
        app=None, verifier=None,
        max_failures=max_failures, lockout_seconds=lockout_seconds)


@pytest.fixture
def small_cap(monkeypatch):
    monkeypatch.setattr(sapmap_auth, "_MAX_FAILURE_ENTRIES", 4)
    return 4


def test_unique_username_flood_is_bounded(small_cap):
    mw = _mw()
    for i in range(1000):
        mw._note_failure(f"user{i}", now=1000.0)
    assert len(mw._failures) <= small_cap


def test_existing_key_still_increments_when_full(small_cap):
    """A real attack on a KNOWN username must keep counting toward lockout
    even when the table is saturated with other (throwaway) usernames."""
    mw = _mw()
    for i in range(small_cap):           # fill with live entries
        mw._note_failure(f"user{i}", now=1000.0)
    assert len(mw._failures) == small_cap
    for _ in range(4):                   # hammer an already-present key
        mw._note_failure("user0", now=1000.0)
    assert mw._failures["user0"][0] == 5   # 1 + 4
    assert len(mw._failures) == small_cap  # no growth


def test_new_key_refused_when_full_of_live_entries(small_cap):
    """A brand-new username is NOT recorded when the table is full of live
    entries, and no live entry is evicted to make room."""
    mw = _mw()
    for i in range(small_cap):
        mw._note_failure(f"user{i}", now=1000.0)
    live = set(mw._failures)
    mw._note_failure("brandnew", now=1000.0)
    assert "brandnew" not in mw._failures
    assert set(mw._failures) == live        # nothing evicted
    assert len(mw._failures) == small_cap


def test_expired_entries_swept_to_make_room(small_cap):
    """Once the window passes, stale entries are reclaimed so new failures
    are tracked again."""
    mw = _mw(lockout_seconds=300)
    for i in range(small_cap):
        mw._note_failure(f"user{i}", now=1000.0)
    # Well past the lockout window — every existing entry is now expired.
    mw._note_failure("fresh", now=1000.0 + 301)
    assert "fresh" in mw._failures
    assert len(mw._failures) == 1           # the 4 stale ones were swept


def test_normal_operation_unaffected_under_default_cap():
    """With the real (large) default cap, a handful of real failures are all
    tracked — the bound never interferes with legitimate use."""
    mw = _mw()
    for u in ("alice", "bob", "carol"):
        mw._note_failure(u, now=1000.0)
        mw._note_failure(u, now=1000.0)
    assert len(mw._failures) == 3
    assert all(mw._failures[u][0] == 2 for u in ("alice", "bob", "carol"))


def test_lockout_still_trips_for_a_hammered_known_user_when_full(small_cap):
    """Security intent end-to-end: a username already being tracked keeps
    counting toward lockout via the always-incremented existing-key path,
    even after a unique-username flood saturates the table."""
    mw = _mw(max_failures=5, lockout_seconds=300)
    mw._note_failure("victim", now=1000.0)        # tracked before saturation
    for i in range(small_cap):                     # flood saturates the table
        mw._note_failure(f"noise{i}", now=1000.0)
    for _ in range(4):                             # existing key -> always counts
        mw._note_failure("victim", now=1000.0)
    assert mw._failures["victim"][0] == 5
    assert mw._locked_out("victim", now=1000.0) is True
