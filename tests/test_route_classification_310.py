#!/usr/bin/env python3
"""Regression pins for issue #310 PR A0 — route classification.

PR A0 is the FIRST half of the response to issue #310 ("Read-only mode:
most routes that touch the target are not covered by WRITE_ROUTES").
The issue reporter found that only 70 of ~220 POST/DELETE routes are
covered by the ``WRITE_ROUTES`` set used by the ``--read-only`` gate,
so 150-ish routes that modify target state silently bypass the mode.

PR A0 itself is **no behaviour change** — it adds classification
infrastructure only.  The actual gate flip lands in PR A1.

What A0 ships:
  1. The existing ``WRITE_ROUTES`` set (gate blocks these).
  2. A new ``READ_ONLY_SAFE`` set (routes explicitly marked safe for
     read-only mode after per-handler inspection).
  3. This test: walks every registered POST/DELETE route on the real
     Bottle app and asserts the path is in EXACTLY ONE of the two sets.
     A new route added without a classification fails this test in CI,
     so the WRITE_ROUTES-drift gap the issue reports cannot re-open.

Adversarial-review finding #2 ("CI gate must actually fail on unlabelled
new POSTs") is pinned by ``test_every_post_delete_route_is_classified``
— the imperative "fail-CI-on-drift" the review called out as missing.
"""

from __future__ import annotations

import re
import sys

import pytest

# The real Bottle app from the project.  We need the registered route
# list — not a parse of the source — so handlers added dynamically or
# via chained decorators are caught.
import sapmap_gui


_GATED_METHODS = frozenset({"POST", "DELETE"})


def _build_app():
    """Build a Bottle app the same way sapmap_gui normally does.
    The SAPMAPApi constructor takes no args; create_app wires every
    route onto the Bottle app and returns it."""
    api = sapmap_gui.SAPMAPApi()
    return sapmap_gui.create_app(api)


def _registered_post_delete_rules(app) -> list:
    """Return the sorted (rule, method) tuples for every registered
    POST or DELETE route on the given Bottle app."""
    rules = []
    for route in app.routes:
        method = (route.method or "").upper()
        if method in _GATED_METHODS:
            rules.append((route.rule, method))
    return sorted(set(rules))


def test_write_routes_set_exists_and_is_module_level():
    """Issue #310 PR A0 promotes WRITE_ROUTES + READ_ONLY_SAFE to
    module-level so tests + MCP + future tooling can read them without
    constructing the Bottle app."""
    assert hasattr(sapmap_gui, "WRITE_ROUTES"), (
        "sapmap_gui.WRITE_ROUTES must be importable at module level "
        "(PR A0 promotes the inner frozenset to module scope)")
    assert hasattr(sapmap_gui, "READ_ONLY_SAFE"), (
        "sapmap_gui.READ_ONLY_SAFE must exist at module level — "
        "PR A0 ships the seed list so PR A1's gate flip can't break "
        "the GUI on day one")
    assert isinstance(sapmap_gui.WRITE_ROUTES, frozenset)
    assert isinstance(sapmap_gui.READ_ONLY_SAFE, frozenset)


def test_read_only_safe_and_write_routes_disjoint():
    """A route must land in EXACTLY ONE classification — a route in
    both sets is ambiguous and the test must fail loudly."""
    overlap = sapmap_gui.WRITE_ROUTES & sapmap_gui.READ_ONLY_SAFE
    assert not overlap, (
        f"Routes classified as BOTH write and read-safe (pick one): "
        f"{sorted(overlap)}")


def test_every_post_delete_route_is_classified():
    """The classification gate.  Issue #310 reporter found 150+ POST
    routes fall through the current WRITE_ROUTES allowlist.  PR A0
    ships a complete READ_ONLY_SAFE seed list so every live POST/DELETE
    route is explicitly classified.  Any new route added by a future
    PR without a label fails this test — matching the issue's
    adversarial-review finding #2 ("the classification CI test must
    fail on unlabelled new POSTs").
    """
    app = _build_app()
    rules = _registered_post_delete_rules(app)
    classified = sapmap_gui.WRITE_ROUTES | sapmap_gui.READ_ONLY_SAFE
    unclassified = []
    for rule, method in rules:
        if rule not in classified:
            unclassified.append((rule, method))
    assert not unclassified, (
        "The following POST/DELETE routes are not classified — add "
        "them to either sapmap_gui.WRITE_ROUTES (destructive: "
        "modifies target, drops files, runs OS commands, mints "
        "tokens, hits auth counters) or sapmap_gui.READ_ONLY_SAFE "
        "(mutates local GUI/state only, or reads target without "
        "modification):\n"
        + "\n".join(f"  {m:6s} {r}" for r, m in unclassified))


def test_write_routes_has_no_stale_entries():
    """Issue #310 reporter flagged ``/api/node/<sid>/dpmon_sapstar``
    as a WRITE_ROUTES entry with no matching live route.  A stale
    entry is harmless but misleading: operators reading WRITE_ROUTES
    to understand the gate see a protection that isn't actually
    protecting anything.

    This test allows explicitly-gated GET routes to live in
    WRITE_ROUTES (the gate doesn't filter by method, so a GET to a
    known-dangerous path can still be refused — e.g. harvesting SSH
    keys via GET /api/node/<sid>/ssh_loot_keys).  It only fails on
    entries that match NO registered route at any method.
    """
    app = _build_app()
    all_registered_rules = {r.rule for r in app.routes}
    stale = sapmap_gui.WRITE_ROUTES - all_registered_rules
    assert not stale, (
        f"WRITE_ROUTES entries with no matching registered route "
        f"(remove or re-anchor): {sorted(stale)}")


def test_read_only_safe_has_no_stale_entries():
    """Same invariant for READ_ONLY_SAFE — every entry must correspond
    to a registered route."""
    app = _build_app()
    all_registered_rules = {r.rule for r in app.routes}
    stale = sapmap_gui.READ_ONLY_SAFE - all_registered_rules
    assert not stale, (
        f"READ_ONLY_SAFE entries with no matching registered route "
        f"(remove or re-anchor): {sorted(stale)}")


def test_classification_covers_issue_310_examples():
    """Sanity pin: the specific routes the issue reporter called out as
    "touching the target and not in WRITE_ROUTES" must now be
    classified (either in READ_ONLY_SAFE after review, or added to
    WRITE_ROUTES).
    """
    classified = sapmap_gui.WRITE_ROUTES | sapmap_gui.READ_ONLY_SAFE
    # From issue #310 body — reporter's explicit example list
    issue_examples = [
        "/api/node/<sid>/exec_command",
        "/api/shell/start",
        "/api/node/<sid>/fs/upload",
        "/api/node/<sid>/import_transport",
        "/api/node/<sid>/tms_propagate",
        "/api/node/<sid>/propagate",
        "/api/node/<sid>/betrusted",
        "/api/actions/check_all_betrusted",
        "/api/node/<sid>/download_secstore",
        "/api/node/<sid>/java_secstore",
    ]
    missing = [r for r in issue_examples if r not in classified]
    assert not missing, (
        f"Issue #310 called out these routes as a gap — they MUST be "
        f"classified by PR A0: {missing}")
