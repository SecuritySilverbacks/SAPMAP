#!/usr/bin/env python3
"""Marker tests for SAP(Host)Control GUI analysis surfacing (#91, GUI PR).

The HostControl entity was a first-class node family with a bare 3-item
context menu (Details / Lock / Unlock), no phase-progress bar, and no
suggest-next — so the operator could anchor no graph analysis on it and the
details panel showed no assessment lifecycle. This PR rides the trust-graph
engine change (HOSTCTL:<host> participation) and surfaces it in the GUI:

  * a per-node "Blast Radius (reachable from here)" + "Analyze Trust Chains"
    menu entry on the Host Agent, dispatched to the HOSTCTL:<host> sentinel,
  * a 5-pip phase-progress bar on the Host Agent details panel,
  * suggest-next guidance for a conferring Host Agent,
  * blast-overlay outlining of Host Agent boxes (they carry data-hostctl,
    not data-sid).

The logic is browser-side JS in sapmap_html.py, so (as with the rings /
kill-chain / blast-radius player GUIs) these pin the rendered-template
contract; JS validity is covered by tests/test_rendered_js.py.
"""

import sys
import os
import re
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
import sapmap_html


@pytest.fixture(scope="module")
def html():
    return sapmap_html.get_html()


def _fn_body(html, name):
    start = html.find("function " + name + "(")
    assert start != -1, "function %s not found" % name
    nxt = html.find("\nfunction ", start + 1)
    return html[start:(nxt if nxt != -1 else len(html))]


def _menu_block(html):
    start = html.find('id="hostcontrol-ctx-menu"')
    assert start != -1, "hostcontrol-ctx-menu not found"
    end = html.find("</div>\n", start)
    # grab a generous window covering the whole menu
    return html[start:start + 1200]


class TestMenuEntries:
    def test_blast_and_chains_items_present(self, html):
        block = _menu_block(html)
        assert 'data-action="hostcontrol_blast_forward"' in block
        assert 'data-action="hostcontrol_analyze_chains"' in block

    def test_new_items_have_tooltips(self, html):
        # Both analysis items must carry a title= (dimension-8 consistency).
        block = _menu_block(html)
        for act in ("hostcontrol_blast_forward", "hostcontrol_analyze_chains"):
            i = block.find('data-action="%s"' % act)
            # the title attribute sits on the same element tag
            tag = block[block.rfind("<div", 0, i):block.find(">", i)]
            assert "title=" in tag, "missing tooltip on " + act


class TestDispatch:
    def test_handler_selector_includes_suggest_items(self, html):
        # the hostcontrol click handler must also catch .ctx-suggest-item
        assert ("const item = e.target.closest('.ctx-item[data-action], "
                ".ctx-suggest-item[data-action]');") in html

    def test_blast_forward_uses_hostctl_sentinel(self, html):
        assert "action === 'hostcontrol_blast_forward'" in html
        assert "floodBlastRadius('HOSTCTL:' + host, 'forward')" in html

    def test_analyze_chains_dispatched(self, html):
        assert "action === 'hostcontrol_analyze_chains'" in html


class TestPhaseBar:
    def test_phase_fn_defined_with_aligned_labels(self, html):
        body = _fn_body(html, "getHostControlPhaseProgress")
        assert "['Scan', 'Vulns', 'Exploit', 'Extract', 'Move']" in body
        # Exploit pip keyed on the host-agent OS-exec capability
        assert "hn.os_exec_capable" in body and "hn.pwned" in body

    def test_phase_bar_rendered_in_detail_panel(self, html):
        body = _fn_body(html, "showHostControlDetail")
        assert "renderPhaseProgress(getHostControlPhaseProgress(hn))" in body

    def test_extract_phase_not_driven_by_findings(self, html):
        """Regression: every Host Agent carries auto-attached recon/ATT&CK
        findings from discovery (_attach_hostcontrol_attack_findings), so
        gating the Extract phase on ``hn.findings`` lit the EXTRACT pip green
        on a bare fresh scan with nothing extracted.  Extract must key on
        concrete captured credentials only (matches the SAP/SCC/BTP bars)."""
        body = _fn_body(html, "getHostControlPhaseProgress")
        m = re.search(r"const extracted\s*=(.*?);", body, re.S)
        assert m, "extracted flag not found in getHostControlPhaseProgress"
        expr = m.group(1)
        assert "findings" not in expr, (
            "Extract phase must not be driven by hn.findings — they are "
            "auto-attached at discovery and would light EXTRACT on a fresh "
            "scan before anything is extracted")
        assert "credentials" in expr, (
            "Extract phase should gate on concrete captured credentials")


class TestSuggestNext:
    def test_suggest_fn_defined(self, html):
        body = _fn_body(html, "getHostControlSuggestedActions")
        assert "hostcontrol_blast_forward" in body
        assert "hostcontrol_analyze_chains" in body
        # only a conferring agent gets suggestions
        assert "hn.os_exec_capable || hn.pwned" in body

    def test_menu_renders_suggested_block(self, html):
        body = _fn_body(html, "showHostControlCtxMenu")
        assert "getHostControlSuggestedActions(_hn, host)" in body
        assert "ctx-suggested" in body


class TestBlastOverlay:
    def test_reapply_blast_outlines_host_agent_boxes(self, html):
        body = _fn_body(html, "_reapplyBlast")
        assert "g.node-box[data-hostctl]" in body
        assert "'HOSTCTL:' + el.getAttribute('data-hostctl')" in body


class TestCtxMenuMutualExclusion:
    """Opening any other context menu must dismiss the Host Agent menu.

    Regression (cyberschubid00, #91): every show*CtxMenu handler calls
    e.stopPropagation(), so the document-level 'contextmenu' listener that
    hides all menus never fires when a node box is right-clicked.  Each
    handler must therefore dismiss hostcontrol-ctx-menu itself — otherwise
    right-clicking a sibling SAP system on the same host left the Host Agent
    menu standing.  (showHostControlCtxMenu / showMapCtxMenu already did.)
    """

    _PEER_HANDLERS = (
        "showCtxMenu",
        "showSCCCtxMenu",
        "showBTPCtxMenu",
        "showTMSCtxMenu",
        "showDBCONCtxMenu",
    )

    @pytest.mark.parametrize("fn", _PEER_HANDLERS)
    def test_peer_handler_dismisses_hostcontrol_menu(self, html, fn):
        body = _fn_body(html, fn)
        assert "hideHostControlCtxMenu()" in body, (
            "%s must call hideHostControlCtxMenu() so opening it dismisses a "
            "standing Host Agent context menu (#91)" % fn)

    def test_hostcontrol_handler_dismisses_peers(self, html):
        # The reverse direction already worked; pin it so a refactor can't
        # silently regress the mutual-exclusivity contract.
        body = _fn_body(html, "showHostControlCtxMenu")
        for peer in ("hideCtxMenu()", "hideSCCCtxMenu()", "hideBTPCtxMenu()",
                     "hideTMSCtxMenu()", "hideDBCONCtxMenu()"):
            assert peer in body, (
                "showHostControlCtxMenu must dismiss %s" % peer)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
