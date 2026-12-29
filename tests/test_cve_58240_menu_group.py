"""CVE-2026-58240 (#393/#394 follow-up) — the five rogue-ASCS-gateway
context-menu actions live together as one labeled SECTION *inside* the
Exploitation flyout, not as a top-level sibling of Scanning /
Exploitation.

History: PR #395 first pulled the five loose items out of the crowded
Exploitation flyout into their own dedicated TOP-LEVEL ``.ctx-group``.
Operator feedback was that a lone CVE row sitting beside "Scanning" /
"Exploitation" / "Cloud Connector" broke the menu hierarchy.  The menu
engine can't host a true nested flyout (a long flyout gets wrapped in an
``overflow:auto`` scroller that would clip a flyout-in-a-flyout — see the
"ctx-sub never contains nested .ctx-group structures" collapse pass), so
the five items are now grouped as a ``.ctx-subhdr`` labeled section with
``.ctx-sep`` separators *within* the Exploitation ``.ctx-sub``.

Pins:
- the section header is a ``.ctx-subhdr`` (non-interactive label), CVE-first;
- the header + both separators carry the ``.ctx-58240-sec`` class so
  showCtxMenu can hide the chrome when all five actions are gated out;
- all five actions live INSIDE the Exploitation flyout, in workflow order
  (register -> capture arm/status/stop -> unregister);
- there is NO top-level ``.ctx-group`` headed by the CVE — the section is
  nested under Exploitation, not a sibling;
- each action appears exactly once in the page (no copy left behind);
- the move did not disturb the rules / hidden gating dicts nor the
  ctxAction dispatch cases;
- showCtxMenu carries the ``.ctx-58240-sec`` orphan-hide pass.
"""
from __future__ import annotations

import re

import pytest

import sapmap_html


ACTIONS_IN_ORDER = [
    "exploit_cve_58240_register",
    "exploit_cve_58240_capture_start",
    "exploit_cve_58240_capture_status",
    "exploit_cve_58240_capture_stop",
    "exploit_cve_58240_unregister",
]

SECTION_HEADER = "CVE-2026-58240 — Rogue ASCS Gateway"


@pytest.fixture(scope="module")
def html():
    return sapmap_html.get_html()


def _exploitation_block(html):
    """Slice the Exploitation flyout: from its header to the next
    ctx-group (the Cloud Connector submenu comment that follows it)."""
    start = html.index("&#9876; Exploitation")
    end = html.index("Cloud Connector submenu", start)
    return html[start:end]


def test_section_header_is_a_subhdr(html):
    """The grouping label is a non-interactive .ctx-subhdr section header,
    NOT a .ctx-group flyout header."""
    assert re.search(
        r'<div class="ctx-subhdr ctx-58240-sec">\s*(?:&#\d+;\s*)+'
        r'CVE-2026-58240\s*—\s*Rogue ASCS Gateway</div>',
        html,
    ), "CVE-2026-58240 section header not found in canonical .ctx-subhdr shape"


def test_header_leads_with_cve(html):
    """House style: the section header leads with the CVE token (after the
    icon glyph), em-dash separated."""
    m = re.search(
        r'<div class="ctx-subhdr ctx-58240-sec">\s*(?:&#\d+;\s*)+'
        r'(CVE-2026-58240\s*—[^<]*)</div>',
        html,
    )
    assert m, "section header not in CVE-first shape"


def test_section_is_inside_exploitation_flyout(html):
    """All five actions AND the header live inside the Exploitation
    .ctx-sub — i.e. nested under Exploitation, not a top-level sibling."""
    block = _exploitation_block(html)
    assert SECTION_HEADER in block, "section header is not inside Exploitation"
    for action in ACTIONS_IN_ORDER:
        assert f'data-action="{action}"' in block, (
            f"{action} is not inside the Exploitation flyout")


def test_no_top_level_cve_group(html):
    """The old PR#395 top-level dedicated flyout is gone: the CVE must not
    appear as a .ctx-group flyout header anywhere."""
    assert '<div class="ctx-item">&#128272; CVE-2026-58240' not in html, (
        "a top-level .ctx-group header for CVE-2026-58240 still exists — "
        "it should be a nested .ctx-subhdr section instead")


def test_five_actions_in_workflow_order(html):
    """Register -> capture arm/status/stop -> unregister, contiguous and in
    order within the Exploitation flyout."""
    block = _exploitation_block(html)
    found = [a for a in re.findall(r'data-action="([^"]+)"', block)
             if a.startswith("exploit_cve_58240")]
    assert found == ACTIONS_IN_ORDER, f"58240 action order drifted: {found}"


def test_section_chrome_is_hideable(html):
    """The header and BOTH separators carry .ctx-58240-sec so the
    orphan-hide pass can collapse the whole section when gated out."""
    block = _exploitation_block(html)
    # One labeled header + a leading and a trailing separator = 3 tagged
    # DOM nodes (match the class attribute, not prose in comments).
    assert block.count('class="ctx-subhdr ctx-58240-sec"') == 1, (
        "expected exactly one .ctx-58240-sec section header")
    assert block.count('<div class="ctx-sep ctx-58240-sec"></div>') == 2, (
        "expected a leading and a trailing .ctx-58240-sec separator")


def test_orphan_hide_pass_present(html):
    """showCtxMenu must toggle the .ctx-58240-sec chrome so the label
    never orphans when all five actions are hidden/disabled."""
    assert "ctx-58240-sec" in html
    assert re.search(
        r"querySelectorAll\(\s*['\"]\.ctx-58240-sec['\"]\s*\)", html), (
        "the .ctx-58240-sec orphan-hide pass is missing from showCtxMenu")


def test_actions_appear_exactly_once_in_page(html):
    """No stale copy left behind from the old top-level group."""
    for action in ACTIONS_IN_ORDER:
        n = html.count(f'data-action="{action}"')
        assert n == 1, f'{action} appears {n}x (expected exactly 1)'


def test_gating_and_dispatch_intact(html):
    """Moving the DOM must not drop any rules/hidden gate or ctxAction
    case — those key off data-action, independent of menu location."""
    for action in ACTIONS_IN_ORDER:
        assert f"'{action}':" in html, f"{action} lost its rules/hidden gate"
        assert f"case '{action}':" in html, f"{action} lost its ctxAction case"
