"""Regression tests for issue #345 — ctx-menu items `discover_strustsso2`
and `forge_and_fanout` must be enabled when the node has ANY verified
RFC credential, not only when a SAPMAP-created user exists.

Before the fix the enabled[] gate was ``isAbapStack && hasCreatedUsers``
(for discover_strustsso2) and `... || hasCreatedUsers` (for
forge_and_fanout).  `hasCreatedUsers` is strictly `n.created_users`
length>0 — the list SAPMAP populates when it creates a user via GW
exploit / 10KBLAZE / RECON.  Credentials the operator supplies via
Provide Credentials land in `n.credentials` instead, so even a verified
SAP_ALL cred left these items greyed.  The reason-text tooltip already
says "needs a real RFC credential on this node" — which a verified
provided cred satisfies — so the fix aligns the gate with the already-
correct explanation.

Source-level regex tests (ctx-menu logic is JS; we pin the gating
expression in the Python-served HTML, same pattern as
test_ctx_menu_per_node_gating.py)."""
from __future__ import annotations

import re

import modules  # noqa: F401  (registers package paths)


def _html():
    import sapmap_html
    return sapmap_html.get_html()


# ---------------------------------------------------------------------------
# discover_strustsso2 — gate must accept hasVerifiedCred
# ---------------------------------------------------------------------------

def test_discover_strustsso2_gate_accepts_verified_cred():
    """The enabled[] gate for discover_strustsso2 must include
    `hasVerifiedCred` (either alone or OR'd with hasCreatedUsers).
    Pre-fix regression: operator with a verified SAP_ALL cred saw the
    item greyed out even though the reason text promised it would
    work with "a real RFC credential on this node"."""
    html = _html()
    m = re.search(
        r"'discover_strustsso2':\s*([^,]+?),", html, re.DOTALL)
    assert m, "discover_strustsso2 missing from enabled[]"
    gate = m.group(1)
    assert "hasVerifiedCred" in gate, (
        f"discover_strustsso2 gate does not accept hasVerifiedCred — "
        f"Provide Credentials with SAP_ALL will leave it greyed.  "
        f"Current gate: {gate!r}")
    assert "hasCreatedUsers" in gate, (
        f"discover_strustsso2 gate dropped hasCreatedUsers — "
        f"created-user path must still work.  Current gate: "
        f"{gate!r}")


# ---------------------------------------------------------------------------
# forge_and_fanout — gate must accept hasVerifiedCred
# ---------------------------------------------------------------------------

def test_forge_and_fanout_gate_accepts_verified_cred():
    """The enabled[] gate for forge_and_fanout must include
    `hasVerifiedCred`.  Pre-fix regression: without a GW vuln and
    without a created user, the item was greyed out even though a
    verified SAP_ALL cred is sufficient to fire the forge primitive."""
    html = _html()
    # The gate spans multiple lines; capture the balanced group that
    # follows the key.  Use a non-greedy match up to the next unquoted
    # top-level comma or line starting with a quoted key.
    m = re.search(
        r"'forge_and_fanout':\s*(.+?),\n\s*(?://|')",
        html, re.DOTALL)
    assert m, "forge_and_fanout missing from enabled[]"
    gate = m.group(1)
    assert "hasVerifiedCred" in gate, (
        f"forge_and_fanout gate does not accept hasVerifiedCred.  "
        f"Current gate: {gate!r}")
    # The existing paths must remain
    assert "hasGwVuln" in gate
    assert "hasCve31324" in gate
    assert "hasCreatedUsers" in gate


# ---------------------------------------------------------------------------
# Negative pin: cleanup must NOT be widened (it is semantically tied
# to created_users — cleanup literally removes the SAPMAP-created
# users; a verified operator cred does not grant cleanup authority).
# ---------------------------------------------------------------------------

def test_cleanup_gate_still_only_accepts_created_users():
    """`cleanup` deletes SAPMAP-created users.  It must NOT be
    widened to accept verified operator creds — a stray widening
    could let an operator trigger cleanup on a system where no
    SAPMAP-created user exists, which would be a confusing no-op
    at best or disrupt legitimate accounts at worst."""
    html = _html()
    m = re.search(r"'cleanup':\s*([^,\n]+?),", html)
    assert m, "cleanup missing from enabled[]"
    gate = m.group(1).strip()
    # Accept exactly `hasCreatedUsers` (or a close variant); reject
    # if hasVerifiedCred has crept in.
    assert "hasVerifiedCred" not in gate, (
        f"cleanup gate must not be widened to accept hasVerifiedCred "
        f"— cleanup is tied to created_users by design.  Current "
        f"gate: {gate!r}")


# ---------------------------------------------------------------------------
# Pin that the reason-text still describes the real requirement — the
# fix widened the gate to match the explanation, so the explanation
# must NOT have been weakened.
# ---------------------------------------------------------------------------

def test_discover_strustsso2_reason_still_mentions_rfc_credential():
    """Operator-facing reason text must still say what the gate
    actually requires (a real RFC credential)."""
    html = _html()
    m = re.search(
        r"'discover_strustsso2':\s*'([^']+?)'",
        html)
    assert m, "discover_strustsso2 missing from reasonTexts[]"
    reason = m.group(1)
    assert "real RFC credential" in reason or "RFC credential" in reason, (
        f"discover_strustsso2 reason text no longer mentions the RFC "
        f"credential requirement.  Current reason: {reason!r}")
