"""Tests for SAP(Host)Control participation in the trust graph (#91).

A SAP Host Agent (SAPHostControl, TCP 1128/1129) is a first-class node
family that lives OUTSIDE ``state.nodes`` (``state.host_control_nodes``,
keyed by host).  Before this change the trust-chain engine
(``sapmap_chain``) never walked it, so the map-global "Analyze Trust
Chains", the blast-radius flood, the exposure cone and the defense-in-depth
rings all silently ignored every Host Agent — even though a Host Agent that
confers an OS shell as ``<sid>adm``/``sapadm`` owns the whole host and hence
every co-located SAP instance on it.

This module pins the synthetic ``HOSTCTL:<host>`` pivot edges the adjacency
now builds, the entry-point inclusion, the hop caption/severity, and the
knock-on behaviour across ``blast_radius`` / ``exposure_cone`` /
``exploit_distances`` / ``find_all_chains``.  It also pins the two guards:
only a *conferring* Host Agent (os_exec_capable or pwned) produces edges,
and a landscape with no Host Agents is byte-for-byte unchanged.

All tests are offline: synthetic SIDs + RFC1918 placeholder IPs, plain-dict
assertions.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from sapmap_chain import (
    find_all_chains, analyze_chains,
    blast_radius, exposure_cone, exploit_distances,
    _build_adjacency, _entry_points, _make_hop, _edge_kind, _edge_propagates,
    _HOP_SEV_HIGH,
)
from sapmap_models import SAPMAPState, SAPNode, RFCConnection, HostControlNode


HOST = "10.0.0.1"
SENTINEL = f"HOSTCTL:{HOST}"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _landscape(os_exec=True, pwned=False, linked=None, managed=None):
    """A host running a Host Agent plus two co-located SAP instances, with a
    third system reachable onward from APP over a SAP_ALL RFC edge.

        HOSTCTL:10.0.0.1 --sapadm OS-exec--> APP  (production, co-located)
        HOSTCTL:10.0.0.1 --sapadm OS-exec--> DB   (co-located, via managed)
        APP --SAP_ALL (tested)-------------> FAR  (onward pivot proof)

    ``GHOST`` is listed as managed by the agent but has NO SAPNode, so it
    must be dropped (the edge builder only links SIDs present in
    ``state.nodes``).
    """
    state = SAPMAPState()
    state.add_node(SAPNode(sid="APP", ip=HOST, hostname="app",
                           is_production=True))
    state.add_node(SAPNode(sid="DB", ip=HOST, hostname="db"))
    state.add_node(SAPNode(sid="FAR", ip="10.0.0.9", hostname="far",
                           is_production=True))
    state.add_connection(RFCConnection(
        source_sid="APP", source_host="app", target_sid="FAR",
        target_host="far", destination_name="D_FAR", rfc_user="RFC",
        has_sap_all=True, tested=True, logon_successful=True))
    state.host_control_nodes[HOST] = HostControlNode(
        host=HOST, ip=HOST,
        os_exec_capable=os_exec, pwned=pwned,
        os_access_type="hostagent_sapadm" if os_exec else "",
        linked_sids=(["APP"] if linked is None else linked),
        managed_sids=(["APP", "DB", "GHOST"] if managed is None else managed),
    )
    return state


# ---------------------------------------------------------------------------
# Adjacency — synthetic HOSTCTL edges
# ---------------------------------------------------------------------------

class TestAdjacencyEdges:
    def test_conferring_agent_emits_edges_to_colocated_sids(self):
        adj = _build_adjacency(_landscape())
        assert SENTINEL in adj
        targets = {t for t, _ in adj[SENTINEL]}
        # APP (linked) + DB (managed) present; GHOST (no SAPNode) dropped.
        assert targets == {"APP", "DB"}

    def test_edge_is_deduped_across_linked_and_managed(self):
        # APP is in BOTH linked_sids and managed_sids -> exactly one edge.
        adj = _build_adjacency(_landscape())
        app_edges = [e for t, e in adj[SENTINEL] if t == "APP"]
        assert len(app_edges) == 1

    def test_edge_marked_hostagent_and_sap_all(self):
        adj = _build_adjacency(_landscape())
        _, edge = next(e for e in adj[SENTINEL])
        assert edge.trust_type == "hostagent_osexec"
        assert edge.has_sap_all is True
        assert edge.rfc_user == "sapadm"
        assert edge.source_sid == SENTINEL

    def test_edge_kind_classifies_hostagent(self):
        adj = _build_adjacency(_landscape())
        _, edge = adj[SENTINEL][0]
        is_trusted, is_sso2, is_dbcon, is_tms, is_hostagent, untested = \
            _edge_kind(edge)
        assert is_hostagent is True
        assert (is_trusted, is_sso2, is_dbcon, is_tms) == (
            False, False, False, False)
        # synthetic pivot edges are never treated as "untested candidates"
        assert untested is False

    def test_edge_propagates(self):
        adj = _build_adjacency(_landscape())
        _, edge = adj[SENTINEL][0]
        assert _edge_propagates(edge) is True

    def test_tested_flag_tracks_pwned(self):
        adj_live = _build_adjacency(_landscape(os_exec=True, pwned=False))
        _, e_live = adj_live[SENTINEL][0]
        assert e_live.tested is False          # os-exec capable, not pwned yet
        adj_pwned = _build_adjacency(_landscape(os_exec=True, pwned=True))
        _, e_pwned = adj_pwned[SENTINEL][0]
        assert e_pwned.tested is True


# ---------------------------------------------------------------------------
# Hop caption + severity
# ---------------------------------------------------------------------------

class TestHop:
    def test_caption_and_high_severity(self):
        adj = _build_adjacency(_landscape())
        _, edge = next((t, e) for t, e in adj[SENTINEL] if t == "APP")
        hop = _make_hop(SENTINEL, "APP", edge)
        assert "Host Agent OS-exec" in hop.method
        assert "sapadm" in hop.method
        assert hop.severity == _HOP_SEV_HIGH
        assert "[hostagent]" in hop.description
        assert hop.untested is False
        assert "UNTESTED" not in hop.method


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

class TestEntryPoints:
    def test_conferring_agent_is_entry_point(self):
        entries = dict(_entry_points(_landscape(os_exec=True)))
        assert entries.get(SENTINEL) == "hostagent_osexec"

    def test_pwned_agent_is_entry_point(self):
        entries = dict(_entry_points(_landscape(os_exec=False, pwned=True)))
        assert SENTINEL in entries


# ---------------------------------------------------------------------------
# Blast radius / exposure cone / exploit distances
# ---------------------------------------------------------------------------

class TestReachability:
    def test_blast_radius_from_host_agent_reaches_colocated_and_onward(self):
        res = blast_radius(_landscape(), SENTINEL)
        nodes = res["nodes"]
        assert "APP" in nodes and "DB" in nodes
        assert nodes["APP"]["hop"] == 1
        # APP is OWNED (SAP_ALL-equiv), so the walk continues to FAR at r2.
        assert "FAR" in nodes
        assert nodes["FAR"]["hop"] == 2
        assert nodes["FAR"]["via"] == "APP"

    def test_exposure_cone_of_colocated_includes_host_agent(self):
        res = exposure_cone(_landscape(), "APP")
        assert SENTINEL in res["nodes"]
        assert res["nodes"][SENTINEL]["hop"] == 1

    def test_forward_inverse_equivalence(self):
        state = _landscape()
        assert "FAR" in blast_radius(state, SENTINEL)["nodes"]
        assert SENTINEL in exposure_cone(state, "FAR")["nodes"]

    def test_exploit_distances_rings(self):
        res = exploit_distances(_landscape())
        assert res["entries"] == [SENTINEL]
        d = res["distances"]
        assert d[SENTINEL] == 0
        assert d["APP"] == 1 and d["DB"] == 1
        assert d["FAR"] == 2
        # co-located SAP systems are no longer "unreachable"
        assert res["unreachable"] == []

    def test_find_all_chains_origin_is_host_agent(self):
        chains = find_all_chains(_landscape())
        starts = {c.start_sid for c in chains}
        assert SENTINEL in starts
        # a production co-located system is a reachable endpoint
        ends = {c.end_sid for c in chains}
        assert {"APP", "FAR"} & ends

    def test_analyze_chains_headline_survives_sentinel_start(self):
        # Must not raise on a non-state.nodes start sid, and must headline.
        chains = analyze_chains(_landscape(), print_fn=lambda *a: None)
        hc = [c for c in chains if c.start_sid == SENTINEL]
        assert hc, "expected at least one chain originating at the Host Agent"
        assert all(c.headline for c in hc)


# ---------------------------------------------------------------------------
# Guards
# ---------------------------------------------------------------------------

class TestGuards:
    def test_non_conferring_agent_emits_no_edge_and_no_entry(self):
        state = _landscape(os_exec=False, pwned=False)
        adj = _build_adjacency(state)
        assert SENTINEL not in adj
        assert SENTINEL not in dict(_entry_points(state))
        # and it never materialises as a distance ring or chain origin
        assert SENTINEL not in exploit_distances(state)["distances"]
        assert SENTINEL not in {c.start_sid for c in find_all_chains(state)}

    def test_landscape_without_host_agents_is_unchanged(self):
        state = SAPMAPState()
        state.add_node(SAPNode(sid="A", ip="10.0.0.1", hostname="a",
                               pwned=True))
        state.add_node(SAPNode(sid="B", ip="10.0.0.2", hostname="b"))
        state.add_connection(RFCConnection(
            source_sid="A", source_host="a", target_sid="B", target_host="b",
            destination_name="D_B", rfc_user="RFC",
            has_sap_all=True, tested=True, logon_successful=True))
        adj = _build_adjacency(state)
        assert not any(k.startswith("HOSTCTL:") for k in adj)
        assert not any(sid.startswith("HOSTCTL:")
                       for sid, _ in _entry_points(state))

    def test_linked_sid_absent_from_state_nodes_is_skipped(self):
        state = _landscape(linked=["NOPE"], managed=[])
        adj = _build_adjacency(state)
        # NOPE has no SAPNode -> no edge -> sentinel absent entirely
        assert SENTINEL not in adj


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
