"""Issue #375 (re-scoped) — conservative candidate-orphan SOAP credential
signal.

Design: the recovered /SRT/CONFIG/<GUID> SecStore credentials do NOT
reliably key-join to the live SOA Manager bindings on every kernel (the
GUID is neither a BINDING_KEY nor a CONFIG_KEY; SRT_CFG_BNDG/DATA can be
empty).  So SAPMAP never claims a specific credential is dead.  Instead,
when the live consumer-binding table was read successfully, it emits a
hedged COUNT-based INFO signal: a surplus of recovered SOAP creds over
live consumer bindings is a candidate pool of stale secrets.

Hard pins:
  * fires only when binding_read_ok (a failed RFC read must NOT read as
    "no live bindings" and flag everything) — the key safety invariant
  * fires only on a genuine surplus (recovered > live)
  * empty-password entries are excluded from the recovered count
  * never a per-credential verdict (message hedging pin)
  * reuses the creds.soap_consumer ATT&CK capability (no new remediation)
  * resolve_consumer_bindings populates stats.cli_read_ok/srv_read_ok
"""
from __future__ import annotations

import pytest

from sapmap_models import SAPMAPState, SAPNode
from sapmap_findings import snapshot, clear as clear_findings
import sap_soap_consumer_probe as soap


def _node_with_soap_creds(n_with_pw, n_empty=0):
    node = SAPNode(sid="S4H", ip="10.0.0.9")
    entries = []
    for i in range(n_with_pw):
        entries.append({"category": "soap_consumer",
                        "soap_logical_port": f"GUID{i}",
                        "password": "secret"})
    for i in range(n_empty):
        entries.append({"category": "soap_consumer",
                        "soap_logical_port": f"EMPTY{i}", "password": ""})
    # a non-soap entry must be ignored by the recovered-count filter
    entries.append({"category": "rfc", "password": "x"})
    node.secstore_entries = entries
    return node


def _consumers(n):
    return [{"side": "consumer", "binding_key": f"BK{i}",
             "lp_name": f"LP{i}", "endpoint_url": f"http://h/{i}"}
            for i in range(n)]


# ======================================================================
# The safety invariant: never fire on a failed read
# ======================================================================

def test_no_fire_when_binding_read_failed():
    clear_findings()
    node = _node_with_soap_creds(12)
    # surplus is huge (12 vs 0) BUT the read failed → must stay silent
    rec = soap.flag_candidate_orphan_soap_creds(
        node, consumer_bindings=[], binding_read_ok=False)
    assert rec is None
    assert not [f for f in snapshot()
                if f.get("ref") == "soap_consumer.candidate_orphaned"]


def test_fires_on_surplus_when_read_ok():
    clear_findings()
    node = _node_with_soap_creds(12)
    rec = soap.flag_candidate_orphan_soap_creds(
        node, consumer_bindings=_consumers(4), binding_read_ok=True)
    assert rec is not None
    assert rec["severity"] == "INFO"
    assert rec["ref"] == "soap_consumer.candidate_orphaned"
    assert rec["meta"] == {"n_recovered": 12,
                           "n_live_consumer_bindings": 4,
                           "n_candidate_orphans": 8}
    # reuses the existing capability (no new remediation entry needed)
    assert rec.get("attack_capability") == "creds.soap_consumer" or \
        "creds.soap_consumer" in str(rec)


def test_no_fire_when_no_surplus():
    clear_findings()
    node = _node_with_soap_creds(3)
    rec = soap.flag_candidate_orphan_soap_creds(
        node, consumer_bindings=_consumers(3), binding_read_ok=True)
    assert rec is None
    rec2 = soap.flag_candidate_orphan_soap_creds(
        node, consumer_bindings=_consumers(5), binding_read_ok=True)
    assert rec2 is None


def test_no_fire_when_no_recovered_creds():
    clear_findings()
    node = SAPNode(sid="S4H")
    node.secstore_entries = [{"category": "rfc", "password": "x"}]
    rec = soap.flag_candidate_orphan_soap_creds(
        node, consumer_bindings=[], binding_read_ok=True)
    assert rec is None


def test_empty_password_creds_excluded_from_count():
    clear_findings()
    # 3 with pw + 4 empty → recovered count is 3, live 1 → surplus 2
    node = _node_with_soap_creds(3, n_empty=4)
    rec = soap.flag_candidate_orphan_soap_creds(
        node, consumer_bindings=_consumers(1), binding_read_ok=True)
    assert rec is not None
    assert rec["meta"]["n_recovered"] == 3
    assert rec["meta"]["n_candidate_orphans"] == 2


def test_message_is_hedged_not_a_verdict():
    clear_findings()
    node = _node_with_soap_creds(10)
    rec = soap.flag_candidate_orphan_soap_creds(
        node, consumer_bindings=_consumers(2), binding_read_ok=True)
    msg = rec["msg"].lower()
    assert "candidate" in msg
    assert "not a per-credential verdict" in msg
    assert "cannot attribute" in msg


# ======================================================================
# stats plumbing on resolve_consumer_bindings
# ======================================================================

def test_resolve_populates_stats_ok():
    node = SAPNode(sid="S4H")

    def _rt(node, table_name, **k):
        if table_name == "SRT_CFG_CLI_ASGN":
            return [{"BINDING_KEY": "BK1", "HOST": "h", "PORT": "1",
                     "PROTOCOL": "http", "URL": "/x", "LP_NAME": "LP"}]
        return []
    stats = {}
    soap.resolve_consumer_bindings(node, read_table=_rt, stats=stats)
    assert stats["cli_read_ok"] is True
    assert stats["srv_read_ok"] is True


def test_resolve_stats_marks_cli_read_failure():
    node = SAPNode(sid="S4H")

    def _rt(node, table_name, **k):
        if table_name == "SRT_CFG_CLI_ASGN":
            raise RuntimeError("RFC down")
        return []
    stats = {}
    soap.resolve_consumer_bindings(node, read_table=_rt, stats=stats)
    assert stats["cli_read_ok"] is False
    assert stats["srv_read_ok"] is True


# ======================================================================
# End-to-end through integrate_soap_bindings
# ======================================================================

def test_integrate_emits_candidate_orphaned_end_to_end():
    clear_findings()
    node = _node_with_soap_creds(12)
    state = SAPMAPState()
    state.nodes["S4H"] = node

    def _rt(node, table_name, **k):
        if table_name == "SRT_CFG_CLI_ASGN":
            return [{"BINDING_KEY": f"BK{i}", "HOST": "192.168.2.192",
                     "PORT": "50213", "PROTOCOL": "http",
                     "URL": "/SAPControl.cgi", "LP_NAME": f"LP{i}",
                     "PROXY_CLASS": "/ABEX/X"} for i in range(4)]
        return []
    soap.integrate_soap_bindings(node, state, read_table=_rt)
    orphan = [f for f in snapshot()
              if f.get("ref") == "soap_consumer.candidate_orphaned"]
    assert len(orphan) == 1
    assert orphan[0]["meta"]["n_candidate_orphans"] == 8


def test_integrate_no_orphan_finding_when_read_failed():
    """If the CLI read raises, integrate must NOT emit the orphan signal
    even though the node has recovered soap creds."""
    clear_findings()
    node = _node_with_soap_creds(12)
    state = SAPMAPState()
    state.nodes["S4H"] = node

    def _rt(node, table_name, **k):
        raise RuntimeError("RFC down")
    soap.integrate_soap_bindings(node, state, read_table=_rt)
    assert not [f for f in snapshot()
                if f.get("ref") == "soap_consumer.candidate_orphaned"]
