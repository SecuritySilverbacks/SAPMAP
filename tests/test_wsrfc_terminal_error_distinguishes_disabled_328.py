#!/usr/bin/env python3
"""Issue #328 — OS Command Terminal wsRFC error message disambiguation.

Before this change the wsRFC branch of /api/node/<sid>/exec_command
returned the generic "No WebSocket-RFC route to this node — needs
confirmed /sap/bc/rfc endpoint …" for THREE different operator states
that look identical from outside but have very different remedies:

  * `node.wsrfc_disabled = True` — operator used 'Disable wsRFC for
    this host' (PR 5f hard-off).  Remedy: re-enable in the ctx menu.
  * `wsrfc_available=True, wsrfc_opt_in=False, no override` — PR 5g
    default routing (classic CPIC handles every authed call).
    Remedy: 'Enable wsRFC for this host' or pin a wsrfc_override URL.
  * endpoint genuinely absent — no wsrfc_available, no override.
    Remedy: scan again, or configure wsrfc_override.

The lab A4H reproducer: `wsrfc_available=True`, `wsrfc_disabled=True`
(operator pinned off), terminal reports "needs confirmed endpoint".
Operator stares at the available=True badge and concludes SAPMAP is
broken — the real action is "re-enable wsRFC from the detail panel".

Source-level textual assertions — matches the style of
test_wsrfc_plain_http_asymmetry.py's PR 5d check so we pin the branch
structure without spinning up the whole Bottle app.
"""
import os


def _guicode() -> str:
    """Read the GUI source once per test — cheap, avoids import-side
    effects (Bottle scaffold, state locking) that an in-process call
    would require."""
    return open(os.path.join(
        os.path.dirname(__file__), "..",
        "modules", "core", "sapmap_gui.py")).read()


# ---------------------------------------------------------------- anchor


def test_wsrfc_branch_still_present():
    """Guard rail: all later asserts walk from this anchor forward.
    If the method dispatch moves, update the anchor and every slice."""
    src = _guicode()
    anchor = src.find('method == "wsrfc"')
    assert anchor > 0, "wsrfc method branch not found in exec_command handler"


def _wsrfc_window() -> str:
    """Return a wide window after the wsRFC branch so every new elif
    in that method is included in the search — PR 5d's window was
    2500 bytes; we widen to 4000 to cover PR 5f/5g branches too."""
    src = _guicode()
    anchor = src.find('method == "wsrfc"')
    return src[anchor:anchor + 4000]


# ----------------------------------------------------- plain-HTTP branch


def test_pr5d_plain_http_branch_still_intact():
    """Issue #328's new branches sit BETWEEN the PR 5d plain-HTTP guard
    and the generic fallback.  The PR 5d check must still fire —
    regression would reintroduce the exact misleading message PR 5d
    fixed."""
    w = _wsrfc_window()
    assert "plain HTTP" in w
    assert "saprfclib.connect_ws is TLS-only" in w
    assert "wss://" in w
    assert "issue #305 PR 5d" in w


# ------------------------------------------- wsrfc_disabled branch (PR 5f)


def test_wsrfc_disabled_branch_present():
    """The new elif must read node.wsrfc_disabled and surface a message
    that names the Disable action and the re-enable action."""
    w = _wsrfc_window()
    assert 'getattr(node, "wsrfc_disabled"' in w
    # The message must name the operator action that set the state AND
    # the ctx-menu action that reverses it — otherwise the operator can't
    # map the error to a UI step. Each phrase must land on a single
    # source line (Python string-literal concatenation would otherwise
    # hide the substring from a raw-source scan).
    assert "pinned OFF" in w
    assert "'Disable wsRFC for " in w
    assert "'Enable wsRFC for this host'" in w
    # And it must explicitly say the endpoint is confirmed — this is
    # the whole point of the disambiguation; without it the operator
    # still thinks the endpoint is the problem.
    assert "confirmed on this node" in w
    # Must still offer the alternate methods so the operator isn't
    # stuck waiting on the toggle.
    assert "SXPG / SOAP-RFC" in w


# ------------------------------------------- wsrfc_opt_in branch (PR 5g)


def test_wsrfc_opt_in_default_branch_present():
    """The new elif must detect the PR 5g default-opt-out posture
    (available=True + opt_in=False + no override) and name the fix
    explicitly: toggle 'Enable wsRFC for this host', or pin an
    override URL."""
    w = _wsrfc_window()
    # The predicate reads all three flags — none implicit.
    assert 'getattr(node, "wsrfc_available"' in w
    assert 'getattr(node, "wsrfc_opt_in"' in w
    # Message calls out the PR 5g default + both remedies.
    assert "PR 5g" in w
    assert "classic CPIC" in w
    assert "wsrfc_override" in w


# --------------------------------------------------- generic fallback still


def test_generic_fallback_still_present_as_last_resort():
    """The 'truly no route at all' case keeps the original message so
    the matrix of {plain-HTTP, disabled, opt-out, absent} always has
    one branch that fires."""
    w = _wsrfc_window()
    # The original wording survives as the generic fallback.
    assert "No WebSocket-RFC route to this node" in w
    assert "wsrfc_available OR operator set wsrfc_override" in w


# ---------------------------------------------- branch ordering (sanity)


def test_disabled_branch_before_opt_in_branch_before_generic():
    """PR 5f precedence: wsrfc_disabled wins over opt_in.  The branch
    ORDER matters — a disabled node must hit the disabled message even
    when wsrfc_opt_in would otherwise also be True.  Pin this with a
    byte-offset check."""
    w = _wsrfc_window()
    i_plain = w.find("plain HTTP")
    i_disabled = w.find('getattr(node, "wsrfc_disabled"')
    i_opt_in = w.find('getattr(node, "wsrfc_opt_in"')
    i_generic = w.find("No WebSocket-RFC route to this node")
    assert i_plain > 0 and i_disabled > 0 and i_opt_in > 0 and i_generic > 0
    assert i_plain < i_disabled < i_opt_in < i_generic
