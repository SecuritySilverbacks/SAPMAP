#!/usr/bin/env python3
"""Non-NetWeaver appliance context-menu hygiene (menu-surfacing audit).

The #278 HANA hide-list focused a pure DB node's menu, but its sibling
non-NetWeaver appliance types — BusinessObjects / Content Server / MDM —
had no equivalent, so they inherited a residue of permanently-greyed
ABAP/GW/MS items AND three NetWeaver probes (set_gw_source_ip /
check_ms_info_leak / check_snc) that showed up wrongly ENABLED (they have
no rule gate / no general hidden entry). Separately, the CVE-2026-58240
Register (destructive write) item was enabled on nodes the read-only check
had marked PATCHED or non-responsive, contradicting its own gate comment.

These pin the rendered-template contract (the logic is browser-side JS;
behaviour is verified live, JS validity by tests/test_rendered_js.py).
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
import sapmap_html


@pytest.fixture(scope="module")
def html():
    return sapmap_html.get_html()


def _window(html, anchor, n=400):
    i = html.find(anchor)
    assert i != -1, "anchor not found: " + anchor
    return html[i:i + n]


class TestAppliancePredicate:
    def test_predicate_covers_sibling_types(self, html):
        blk = _window(html, "const isNonNetWeaverAppliance = isHanaDb")
        assert "'BUSINESSOBJECTS'" in blk
        assert "'CONTENT_SERVER'" in blk
        assert "'MDM'" in blk

    def test_hide_list_gated_on_the_predicate_not_just_hana(self, html):
        assert "if (isNonNetWeaverAppliance) {" in html
        # the old HANA-only gate on the hide-list must be gone
        assert "const NON_NW_IRRELEVANT_ACTIONS = [" in html

    def test_three_wrongly_enabled_items_are_in_the_hide_list(self, html):
        blk = _window(html, "const NON_NW_IRRELEVANT_ACTIONS = [", n=1400)
        for act in ("set_gw_source_ip", "check_ms_info_leak", "check_snc"):
            assert "'%s'" % act in blk, "%s not hidden on appliances" % act


class TestCve58240RegisterGate:
    def test_gate_requires_recognised_opcodes_only(self, html):
        blk = _window(html, "const hasCve58240Check = n && (", n=200)
        assert "opcode_recognised" in blk
        assert "confirmed_vulnerable" in blk
        # the gate must NOT count inconclusive / patched evidence
        assert "no_broadcast" not in blk
        assert "confirmed_patched" not in blk


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
