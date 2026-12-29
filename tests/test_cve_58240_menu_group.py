"""CVE-2026-58240 (#393/#394 follow-up) — the five rogue-ASCS-gateway
context-menu actions are grouped into one dedicated submenu instead of
sitting loose in the crowded Exploitation flyout.

Pins:
- a dedicated top-level ctx-group headed "CVE-2026-58240 — Rogue ASCS
  Gateway" exists;
- all five actions live inside THAT group's .ctx-sub, in workflow order
  (register -> capture arm/status/stop -> unregister), and nothing else;
- each action appears exactly once in the page (no copy left behind in
  Exploitation);
- the move did not disturb the rules / hidden gating dicts (every action
  still has its gate) nor the ctxAction dispatch cases.

The menu engine (showCtxMenu collapse pass at
"ctx-sub never contains nested .ctx-group structures") does not support a
flyout-inside-a-flyout, so the group is a top-level sibling of Scanning /
Exploitation — not nested under Exploitation.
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

GROUP_HEADER = "CVE-2026-58240 — Rogue ASCS Gateway"


@pytest.fixture(scope="module")
def html():
    return sapmap_html.get_html()


def _group_block(html):
    """Slice the dedicated group's markup: from its header to the next
    ctx-group (the Cloud Connector comment immediately follows it)."""
    start = html.index(GROUP_HEADER)
    end = html.index("Cloud Connector submenu", start)
    return html[start:end]


def test_group_header_present(html):
    assert GROUP_HEADER in html


def test_all_five_actions_in_the_group_block(html):
    block = _group_block(html)
    for action in ACTIONS_IN_ORDER:
        assert f'data-action="{action}"' in block, (
            f"{action} is not inside the new CVE-2026-58240 group")


def test_group_contains_exactly_these_actions(html):
    """The group's flyout holds those five data-action items and no
    others — so no unrelated exploitation action leaked in."""
    block = _group_block(html)
    found = re.findall(r'data-action="([^"]+)"', block)
    assert found == ACTIONS_IN_ORDER, (
        f"group actions/order drifted: {found}")


def test_actions_appear_exactly_once_in_page(html):
    """No stale copy left behind in the Exploitation submenu."""
    for action in ACTIONS_IN_ORDER:
        n = html.count(f'data-action="{action}"')
        assert n == 1, f'{action} appears {n}x (expected exactly 1)'


def test_header_leads_with_cve(html):
    """House style: the group header leads with the CVE token (after the
    icon glyph), em-dash separated — same convention the label-format
    test pins for the items."""
    m = re.search(r'<div class="ctx-item">\s*(?:&#\d+;\s*)+(CVE-2026-58240\s*—[^<]*)</div>',
                  html)
    assert m, "group header not found in canonical CVE-first shape"


def test_gating_and_dispatch_intact(html):
    """Moving the DOM must not drop any rules/hidden gate or ctxAction
    case — those key off data-action, independent of menu location."""
    for action in ACTIONS_IN_ORDER:
        assert f"'{action}':" in html, f"{action} lost its rules/hidden gate"
        assert f"case '{action}':" in html, f"{action} lost its ctxAction case"
