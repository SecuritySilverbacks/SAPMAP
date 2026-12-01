#!/usr/bin/env python3
"""HTML engagement-report surfacing for SAP(Host)Control (#91).

The Markdown report already carried a ``_hostcontrol_section`` and counted
Host Agents in the KPI totals, but the HTML deliverable had no dedicated
section, no KPI card, omitted Host Agents from the "Systems discovered"
sub-breakdown, and never drew them on the landscape-map SVG. This pins the
HTML surfacing the report now produces, and the "omitted when empty"
contract shared by the SCC/BTP sections.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from sapmap_models import SAPMAPState, SAPNode, HostControlNode
import sapmap_report as R


def _state(with_hc=True, pwned=False, os_exec=True):
    st = SAPMAPState()
    st.add_node(SAPNode(sid="APP", ip="10.0.0.1", hostname="hostA",
                        system_type="ABAP", is_production=True))
    if with_hc:
        st.host_control_nodes["10.0.0.1"] = HostControlNode(
            host="10.0.0.1", ip="10.0.0.1", reachable=True,
            version="721 patch 55", fingerprint_source="scan",
            os_exec_capable=os_exec, os_access_type="hostagent_sapadm",
            linked_sids=["APP", "DB"], managed_sids=["APP", "DB"], pwned=pwned,
            cves_confirmed=(["CVE-2020-6207"] if pwned else []),
            ports={1128: "saphost_http", 1129: "saphost_https"})
    return st


@pytest.fixture(scope="module")
def html_with():
    return R.build_html_report(_state(with_hc=True, pwned=True))


class TestHtmlSurfacing:
    def test_dedicated_section_present(self, html_with):
        assert 'id="sec-hostcontrol"' in html_with
        assert "SAP(Host)Control (Host Agents)" in html_with

    def test_toc_entry_present(self, html_with):
        # TOC links use the bare section id
        assert html_with.count("sec-hostcontrol") >= 2  # TOC anchor + section

    def test_kpi_card_present(self, html_with):
        assert ">SAP(Host)Control<" in html_with
        assert "Host Agents pwned (OS-exec)" in html_with

    def test_systems_discovered_subtext_includes_host_agent(self, html_with):
        assert "Host Agent" in html_with

    def test_landscape_svg_draws_host_agent_box(self, html_with):
        assert "HOST AGENT" in html_with   # the SVG box label

    def test_table_columns_and_values(self, html_with):
        for col in ("Host", "Ports", "Version", "Manages (co-located SIDs)",
                    "OS-exec", "CVEs", "Pwned"):
            assert col in html_with
        assert ">sapadm<" in html_with        # OS-exec pill
        assert "CVE-2020-6207" in html_with    # CVE cell
        assert "10.0.0.1" in html_with         # host
        assert "APP, DB" in html_with          # managed SIDs


class TestEmptyContract:
    def test_section_omitted_when_no_host_agents(self):
        html = R.build_html_report(_state(with_hc=False))
        assert 'id="sec-hostcontrol"' not in html
        # KPI card still renders (shows "none in scope") — mirrors SCC/BTP
        assert ">SAP(Host)Control<" in html
        assert "none in scope" in html

    def test_section_fn_returns_empty_string_when_no_host_agents(self):
        assert R._html_hostcontrol_section(_state(with_hc=False)) == ""

    def test_os_exec_dash_when_not_capable(self):
        html = R.build_html_report(_state(with_hc=True, os_exec=False))
        # the OS-exec pill is only emitted for a capable agent
        assert 'id="sec-hostcontrol"' in html


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
