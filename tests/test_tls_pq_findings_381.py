"""Issue #381 PR2 — TLS/PQC posture findings + SAP-version gating + ATT&CK.

Pins flag_tls_pq_posture (the finding + gating logic) and
integrate_tls_pq_posture (probe-per-port orchestration), plus the ATT&CK
capability + remediation wiring.

Key gating invariants:
  * a TLS-1.2-only SAP Host Agent (saphost_https) is EXPECTED → an INFO
    note, NOT a tls.no_pq_hybrid misconfig finding
  * a PQ-hybrid endpoint emits a positive tls.pq_ready, no weak-curve noise
    (the X25519 base of EC_X25519MLKEM768 must not be double-flagged)
  * a non-1.3 answer to our TLS-1.3-only ClientHello is proof (not a floor)
    that the endpoint cannot carry a PQ key exchange
"""
from __future__ import annotations

import pytest

from sapmap_models import SAPNode, InstanceInfo
from sapmap_findings import snapshot, clear as clear_findings
import sap_tls_pq_probe as tp


def _refs():
    return {f.get("ref") for f in snapshot()}


def _node_with_posture(port, posture):
    n = SAPNode(sid="S4H", ip="10.0.0.9")
    n.tls_posture = {port: posture}
    return n


# ---------------------------------------------------------------------------
# flag_tls_pq_posture — per-posture finding selection
# ---------------------------------------------------------------------------

def test_legacy_tls_is_high():
    clear_findings()
    n = _node_with_posture(44300, {
        "reachable": True, "service": "icm_https", "tls_version": "TLSv1.1",
        "classification": tp.CLASS_LEGACY})
    tp.flag_tls_pq_posture(n)
    legacy = [f for f in snapshot() if f.get("ref") == "tls.legacy_version"]
    assert len(legacy) == 1 and legacy[0]["severity"] == "HIGH"


def test_pq_hybrid_is_positive_info_and_no_weak_curve():
    clear_findings()
    n = _node_with_posture(44300, {
        "reachable": True, "service": "icm_https", "tls_version": "TLSv1.3",
        "tls13_capable": True, "pq_hybrid": True,
        "group_name": "X25519MLKEM768", "weak_kex_curve": False,
        "classification": tp.CLASS_PQ_HYBRID})
    tp.flag_tls_pq_posture(n)
    refs = _refs()
    assert "tls.pq_ready" in refs
    assert "tls.no_pq_hybrid" not in refs
    assert "tls.weak_curve_negotiated" not in refs


def test_tls13_classical_only_is_medium_no_pq():
    clear_findings()
    n = _node_with_posture(44300, {
        "reachable": True, "service": "icm_https", "tls_version": "TLSv1.3",
        "tls13_capable": True, "pq_hybrid": False, "group_name": "secp384r1",
        "weak_kex_curve": False, "classification": tp.CLASS_CLASSICAL})
    tp.flag_tls_pq_posture(n)
    f = [x for x in snapshot() if x.get("ref") == "tls.no_pq_hybrid"]
    assert len(f) == 1 and f[0]["severity"] == "MEDIUM"
    assert f[0]["meta"]["tls13"] is True


def test_tls12_only_is_medium_no_pq():
    # A CONCLUSIVELY-probed 1.2 endpoint: connection (a) answered our 1.3-only
    # hello without 1.3 (tls13_proven_absent), so "no TLS 1.3" is proof.
    clear_findings()
    n = _node_with_posture(44300, {
        "reachable": True, "service": "icm_https", "tls_version": "TLSv1.2",
        "tls13_capable": False, "tls13_proven_absent": True, "pq_hybrid": False,
        "classification": tp.CLASS_TLS12_ONLY})
    tp.flag_tls_pq_posture(n)
    f = [x for x in snapshot() if x.get("ref") == "tls.no_pq_hybrid"]
    assert len(f) == 1 and f[0]["severity"] == "MEDIUM"
    assert f[0]["meta"]["tls13"] is False


def test_tls13_unconfirmed_is_info_not_definite(monkeypatch):
    # (a) was dropped/filtered and (b) floored to 1.2: we cannot PROVE the
    # endpoint lacks 1.3 → an INFO "unconfirmed", NOT a MEDIUM "no PQ".
    clear_findings()
    n = _node_with_posture(44300, {
        "reachable": True, "service": "icm_https", "tls_version": "TLSv1.2",
        "tls13_capable": False, "tls13_proven_absent": False, "pq_hybrid": False,
        "classification": tp.CLASS_TLS12_ONLY})
    tp.flag_tls_pq_posture(n)
    refs = _refs()
    assert "tls.tls13_unconfirmed" in refs
    assert "tls.no_pq_hybrid" not in refs
    unc = [f for f in snapshot() if f.get("ref") == "tls.tls13_unconfirmed"]
    assert unc[0]["severity"] == "INFO" and unc[0]["meta"]["indeterminate"] is True


def test_host_agent_tls12_is_expected_not_misconfig():
    clear_findings()
    n = _node_with_posture(1129, {
        "reachable": True, "service": "saphost_https", "tls_version": "TLSv1.2",
        "tls13_capable": False, "pq_hybrid": False,
        "classification": tp.CLASS_TLS12_ONLY})
    tp.flag_tls_pq_posture(n)
    refs = _refs()
    assert "tls.hostagent_tls12_expected" in refs
    assert "tls.no_pq_hybrid" not in refs      # suppressed — expected for HA
    ha = [f for f in snapshot()
          if f.get("ref") == "tls.hostagent_tls12_expected"]
    assert ha[0]["severity"] == "INFO" and ha[0]["meta"]["expected"] is True


def test_weak_curve_negotiated_only_when_not_hybrid():
    clear_findings()
    n = _node_with_posture(44300, {
        "reachable": True, "service": "icm_https", "tls_version": "TLSv1.3",
        "tls13_capable": True, "pq_hybrid": False, "group_name": "secp256r1",
        "weak_kex_curve": True, "classification": tp.CLASS_CLASSICAL})
    tp.flag_tls_pq_posture(n)
    assert "tls.weak_curve_negotiated" in _refs()


def test_cert_weak_curve_emits_dated_note():
    clear_findings()
    n = _node_with_posture(44300, {
        "reachable": True, "service": "icm_https", "tls_version": "TLSv1.3",
        "tls13_capable": True, "pq_hybrid": True, "group_name": "X25519MLKEM768",
        "cert_weak_curve": True, "cert_curve": "secp256r1",
        "cert_sig_alg": "ecdsa-with-SHA256",
        "classification": tp.CLASS_PQ_HYBRID})
    tp.flag_tls_pq_posture(n)
    cw = [f for f in snapshot() if f.get("ref") == "tls.cert_weak_curve"]
    assert len(cw) == 1 and cw[0]["severity"] == "INFO"


def test_unreachable_port_emits_nothing():
    clear_findings()
    n = _node_with_posture(44300, {
        "reachable": False, "service": "icm_https",
        "classification": tp.CLASS_UNREACHABLE})
    tp.flag_tls_pq_posture(n)
    assert not snapshot()


# ---------------------------------------------------------------------------
# ATT&CK capability + remediation wiring
# ---------------------------------------------------------------------------

def test_capability_resolves_and_has_remediation():
    from sapmap_attack import CAPABILITY_MAP, TECHNIQUES
    assert "discovery.tls_pq_posture" in CAPABILITY_MAP
    for t in CAPABILITY_MAP["discovery.tls_pq_posture"]:
        assert t in TECHNIQUES, t
    from sapmap_remediation import to_dict
    rem = to_dict("discovery.tls_pq_posture")
    assert rem.get("fix_summary")
    assert rem.get("fix_steps")


def test_finding_carries_attack_and_remediation():
    clear_findings()
    n = _node_with_posture(44300, {
        "reachable": True, "service": "icm_https", "tls_version": "TLSv1.3",
        "tls13_capable": True, "pq_hybrid": False, "group_name": "secp384r1",
        "classification": tp.CLASS_CLASSICAL})
    tp.flag_tls_pq_posture(n)
    f = [x for x in snapshot() if x.get("ref") == "tls.no_pq_hybrid"][0]
    assert "T1557" in (f.get("attack_techniques") or [])
    assert (f.get("remediation") or {}).get("fix_summary")


# ---------------------------------------------------------------------------
# _node_tls_ports + integrate end-to-end (injected probe stub)
# ---------------------------------------------------------------------------

def test_node_tls_ports_selects_only_tls_labels():
    n = SAPNode(sid="S4H")
    n.instances = [InstanceInfo(instance_nr="00", hostname="h1",
                                ports={44300: "icm_https", 3200: "dispatcher",
                                       50014: "sapstartsrv_s", 8000: "icm_http"})]
    ports = tp._node_tls_ports(n)
    assert ports == [(44300, "icm_https"), (50014, "sapstartsrv_s")]


def test_node_tls_ports_tolerates_dict_labels():
    # The scanner stores some port labels as dicts (restored gateway, etc.);
    # `dict in frozenset` would raise TypeError and skip the node's real TLS
    # ports.  The helper must coerce to the service string and carry on.
    n = SAPNode(sid="S4H")
    n.instances = [InstanceInfo(instance_nr="00", hostname="h1", ports={
        3300: {"service": "gateway", "instance_nr": "00"},   # dict label
        44300: "icm_https",
        50014: {"service": "sapstartsrv_s"},                 # dict, TLS label
    })]
    ports = tp._node_tls_ports(n)      # must not raise
    assert ports == [(44300, "icm_https"), (50014, "sapstartsrv_s")]


def test_integrate_stamps_and_emits_and_respects_port_host():
    clear_findings()
    n = SAPNode(sid="S4H", ip="10.0.0.9")
    n.instances = [InstanceInfo(instance_nr="00", hostname="icm-host",
                                ports={44300: "icm_https"})]
    seen_hosts = []

    def _stub(host, port, *, saprouter="", timeout=4.0, tls_verify=False):
        seen_hosts.append(host)
        return {"reachable": True, "tls_version": "TLSv1.3",
                "tls13_capable": True, "pq_hybrid": False,
                "group_name": "secp384r1", "classification": tp.CLASS_CLASSICAL}

    out = tp.integrate_tls_pq_posture(n, probe=_stub)
    assert 44300 in out
    assert n.tls_posture[44300]["service"] == "icm_https"
    # host-travels-with-port: the instance host, not node.ip
    assert seen_hosts == ["icm-host"]
    assert "tls.no_pq_hybrid" in _refs()


def test_integrate_no_tls_ports_is_noop():
    clear_findings()
    n = SAPNode(sid="S4H", ip="10.0.0.9")
    n.instances = [InstanceInfo(instance_nr="00", ports={3200: "dispatcher"})]
    out = tp.integrate_tls_pq_posture(n, probe=lambda *a, **k: {})
    assert out == {}
    assert not snapshot()
