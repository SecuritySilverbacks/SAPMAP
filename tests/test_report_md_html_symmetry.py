"""Report Markdown/HTML symmetry (feature-surfacing audit, group 5).

Two asymmetries the audit found between the two report outputs:
  * The SNC-enforced count had an HTML KPI card but NO row in the Markdown
    executive summary, so a reader of the .md deliverable got the per-system
    posture column but no landscape-level "N systems are SNC-enforced"
    headline.
  * Instance roles (#248) were aggregated into a KPI / rollup only; the
    per-system inventory "Type" column showed system_type, so a reader could
    not see WHICH host carries ASCS vs PAS.  Now folded into the Type cell in
    both outputs.
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from sapmap_models import SAPMAPState, SAPNode, InstanceInfo
import sapmap_report as R


def _node_with_roles(sid="S4H", posture="enforced_no_creds"):
    n = SAPNode(sid=sid, ip="10.0.0.1", hostname=sid.lower() + ".lab",
                system_type="ABAP")
    n.instances = [
        InstanceInfo(instance_nr="00", ports={3601: "sapms", 3901: "ms_internal"}),
        InstanceInfo(instance_nr="01", ports={3200: "sapdp", 3300: "gateway"}),
    ]
    n.recompute_instance_roles()   # derives ASCS / PAS
    if posture:
        n.snc_posture = posture
    return n


def _state(posture="enforced_no_creds"):
    st = SAPMAPState()
    st.add_node(_node_with_roles(posture=posture))
    return st


# ---------------------------------------------------------------------------
# Per-node role helper
# ---------------------------------------------------------------------------

class TestNodeRoles:
    def test_distinct_ordered_roles(self):
        n = _node_with_roles()
        assert R._node_instance_roles(n) == "ASCS · PAS"   # central-first order

    def test_saprouter_has_no_roles(self):
        n = SAPNode(sid="RTR", ip="10.0.0.9", system_type="SAPROUTER")
        assert R._node_instance_roles(n) == ""

    def test_no_instances_empty(self):
        n = SAPNode(sid="DB1", ip="10.0.0.2", system_type="HANA")
        assert R._node_instance_roles(n) == ""


# ---------------------------------------------------------------------------
# SNC-enforced MD/HTML parity
# ---------------------------------------------------------------------------

class TestSncEnforcedParity:
    def test_md_exec_summary_has_snc_enforced_row(self):
        md = R.build_markdown_report(_state(posture="enforced_no_creds"))
        assert "SNC-enforced systems" in md

    def test_html_kpi_still_has_it(self):
        html = R.build_html_report(_state(posture="enforced_no_creds"))
        assert "SNC-enforced systems" in html

    def test_md_row_omitted_when_none_enforced(self):
        md = R.build_markdown_report(_state(posture="none"))
        assert "SNC-enforced systems" not in md


# ---------------------------------------------------------------------------
# Per-system roles in the inventory (both outputs)
# ---------------------------------------------------------------------------

class TestInventoryRoles:
    def test_md_type_cell_folds_in_roles(self):
        md = R.build_markdown_report(_state())
        row = next(l for l in md.splitlines() if l.startswith("| S4H |"))
        assert "ABAP (ASCS · PAS)" in row

    def test_html_type_cell_folds_in_roles(self):
        html = R.build_html_report(_state())
        assert "ASCS · PAS" in html


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
