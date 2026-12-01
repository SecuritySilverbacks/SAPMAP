#!/usr/bin/env python3
"""GUI housekeeping: Actions-menu whitelist parity + restore tooltip + the
#278 host-agent reflow (previously untested).

- Operator rule: every action in the empty-canvas right-click menu must also
  be reachable from the top Actions menu. The Auto-Lock Whitelist
  (showLockWhitelistModal) existed only on the blank-canvas menu.
- The 'restore' quick-action for a suppressed instance (#229) had no hover
  tooltip while its sibling 'forget' (#253) did.
- #278 (HANA DB context-menu focus + Host-Agent map-layout reflow) shipped
  with no test; the host-agent reflow pass is pinned here (the HANA hide-list
  is covered by tests/test_non_netweaver_menu_hygiene.py).

Logic is browser-side JS in sapmap_html.py; JS validity via
tests/test_rendered_js.py.
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
import sapmap_html


@pytest.fixture(scope="module")
def html():
    return sapmap_html.get_html()


class TestWhitelistParity:
    def test_reachable_from_top_actions_menu(self, html):
        # a dd-item in the top menu bar must call showLockWhitelistModal()
        assert 'onclick="showLockWhitelistModal()"' in html

    def test_still_reachable_from_blank_canvas(self, html):
        assert 'data-action="map_lock_whitelist"' in html


class TestRestoreTooltip:
    def test_restore_has_a_tooltip(self, html):
        # the restore quick-action must now carry a title= (like forget)
        i = html.find('onclick="restoreInstance(')
        assert i != -1
        span = html[html.rfind("<span", 0, i):i]
        assert "title=" in span, "restore quick-action is missing a tooltip"
        assert "Re-add this manually-removed instance" in html


class TestHostAgentReflow278:
    def test_reflow_pass_present(self, html):
        # the #278 host-agent re-flow pass groups a Host Agent under its host
        assert "const _hostKeyOf = " in html
        assert "if (hcKeys.length) {" in html
        # a drag pins the box (preserved across polls)
        assert "_userPlaced" in html

    def test_hana_menu_gating_present(self, html):
        # the #278 HANA focus predicate (survives the PR#286 generalisation)
        assert "const isHanaDb = sysType === 'HANA';" in html


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
