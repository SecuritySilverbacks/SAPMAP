#!/usr/bin/env python3
"""SAP(Host)Control participation in the ATT&CK map (#91).

Host Agents (SAPHostControl) model host-level OS-exec as <sid>adm/sapadm but
were structurally invisible on the ATT&CK heatmap / Navigator layer / report
coverage: they live outside state.nodes (which every aggregate view walked),
they had no capability keys, and the global findings bus' _persist_to_node
could never reach them (it resolves via get_node against state.nodes).

This pins: the two new CAPABILITY_MAP rows, the findings attached to a Host
Agent at the upsert merge chokepoint, and the heatmap_grid / to_navigator_layer
iteration over host_control_nodes.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from sapmap_models import SAPMAPState, HostControlNode, Severity
import sapmap_attack as A


def _state(os_exec=True, pwned=True):
    st = SAPMAPState()
    st.upsert_host_control_node(HostControlNode(
        host="10.0.0.1", ip="10.0.0.1", reachable=True, version="721",
        fingerprint_source="scan", os_exec_capable=os_exec, pwned=pwned))
    return st


class TestCapabilityKeys:
    def test_recon_key_mapped(self):
        assert A.techniques_for("recon.hostagent_fingerprint") == \
            ["T1046", "T1592", "T1518"]

    def test_osexec_key_mapped(self):
        assert A.techniques_for("exploit.hostagent_osexec") == \
            ["T1190", "T1059"]

    def test_all_techniques_exist_in_catalog(self):
        for key in ("recon.hostagent_fingerprint", "exploit.hostagent_osexec"):
            for tid in A.techniques_for(key):
                assert A.lookup(tid), "technique %s missing from catalog" % tid


class TestFindingAttachment:
    def test_discovery_finding_always_attached(self):
        st = _state(os_exec=False, pwned=False)
        hc = st.host_control_nodes["10.0.0.1"]
        names = [f.name for f in hc.findings]
        assert any("discovered" in n for n in names)
        rec = next(f for f in hc.findings if "discovered" in f.name)
        assert list(rec.attack_techniques) == ["T1046", "T1592", "T1518"]
        assert int(rec.severity) == int(Severity.INFO)

    def test_no_osexec_finding_when_not_conferring(self):
        st = _state(os_exec=False, pwned=False)
        hc = st.host_control_nodes["10.0.0.1"]
        assert not any("OS-exec" in f.name for f in hc.findings)

    def test_osexec_finding_high_when_capable_not_pwned(self):
        st = _state(os_exec=True, pwned=False)
        hc = st.host_control_nodes["10.0.0.1"]
        osx = next(f for f in hc.findings if "OS-exec" in f.name)
        assert list(osx.attack_techniques) == ["T1190", "T1059"]
        assert int(osx.severity) == int(Severity.HIGH)

    def test_osexec_finding_critical_when_pwned(self):
        st = _state(os_exec=True, pwned=True)
        hc = st.host_control_nodes["10.0.0.1"]
        osx = next(f for f in hc.findings if "OS-exec" in f.name)
        assert int(osx.severity) == int(Severity.CRITICAL)

    def test_osexec_severity_upgrades_high_to_critical_after_pwn(self):
        # HIGH first (capable, not pwned); then the box is pwned and a
        # rescan re-upserts — the existing finding must UPGRADE to CRITICAL,
        # not stay frozen at HIGH (dedup-by-name must not freeze severity).
        st = _state(os_exec=True, pwned=False)
        hc = st.host_control_nodes["10.0.0.1"]
        assert int(next(f for f in hc.findings
                        if "OS-exec" in f.name).severity) == int(Severity.HIGH)
        hc.pwned = True
        st.upsert_host_control_node(HostControlNode(host="10.0.0.1",
                                                    reachable=True))
        osx = next(f for f in hc.findings if "OS-exec" in f.name)
        assert int(osx.severity) == int(Severity.CRITICAL)
        # still exactly one OS-exec finding (upgraded in place, not added)
        assert sum(1 for f in hc.findings if "OS-exec" in f.name) == 1

    def test_severity_never_downgrades(self):
        st = _state(os_exec=True, pwned=True)   # CRITICAL
        hc = st.host_control_nodes["10.0.0.1"]
        hc.pwned = False                         # pretend it regressed
        st.upsert_host_control_node(HostControlNode(host="10.0.0.1",
                                                    reachable=True))
        osx = next(f for f in hc.findings if "OS-exec" in f.name)
        assert int(osx.severity) == int(Severity.CRITICAL)   # not downgraded

    def test_idempotent_on_reupsert(self):
        st = _state(os_exec=True, pwned=True)
        n0 = len(st.host_control_nodes["10.0.0.1"].findings)
        st.upsert_host_control_node(HostControlNode(host="10.0.0.1",
                                                    reachable=True))
        assert len(st.host_control_nodes["10.0.0.1"].findings) == n0


class TestAggregateViews:
    def test_heatmap_lights_host_agent_techniques(self):
        st = _state(os_exec=True, pwned=True)
        grid = A.heatmap_grid(st)
        lit = {}
        for col in grid["columns"]:
            for cell in col["cells"]:
                if cell["score"] > 0:
                    lit[cell["id"]] = (cell["score"], cell["sids"])
        for tid in ("T1046", "T1592", "T1518", "T1190", "T1059"):
            assert tid in lit, "technique %s not lit" % tid
            assert "10.0.0.1" in lit[tid][1]
        # exploit techniques inherit the CRITICAL (5) severity of the pwn
        assert lit["T1190"][0] == int(Severity.CRITICAL)
        assert grid["totals"]["findings"] == 2

    def test_navigator_includes_host_agent_techniques(self):
        st = _state(os_exec=True, pwned=True)
        nav = A.to_navigator_layer(st)
        tids = {t["techniqueID"] for t in nav["techniques"]}
        assert {"T1046", "T1592", "T1518", "T1190", "T1059"} <= tids

    def test_no_host_agents_leaves_grid_empty(self):
        grid = A.heatmap_grid(SAPMAPState())
        assert grid["totals"]["findings"] == 0


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
