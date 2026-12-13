"""Unit tests for check_wsrfc_endpoint and its 3-sink scanner wiring (issue #305).

Verifies that:
  * the scanner-level helper enumerates ICM-labelled ports from
    ``node.instances[*].ports`` (HTTPS preferred);
  * ``node.wsrfc_override`` short-circuits the enumeration (bare path OR
    full ws[s]://host:port/path URL);
  * HostControl / SAProuter / HANA-only nodes with no ICM ports report
    classification=``no_icm_ports`` without calling the probe;
  * first ``confirmed_wsrfc`` wins (later candidates not probed);
  * the probe exceptions are swallowed and recorded as attempts, never
    propagated to the caller.
"""
from __future__ import annotations
import sys, os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modules  # noqa: F401

from sapmap_models import SAPNode, InstanceInfo
import sapmap_scanner as s


def _node_with_ports(**port_sets):
    """Construct a SAPNode where port_sets is {instance_nr: {port: label, ...}}."""
    instances = []
    for nr, ports in port_sets.items():
        instances.append(InstanceInfo(
            instance_nr=nr, ip="10.0.0.5",
            ports=dict(ports), services={}))
    return SAPNode(sid="TST", system_type="ABAP",
                   ip="10.0.0.5", hostname="s4.example",
                   instances=instances)


# ---------------------------------------------------------------------------
# No ICM ports
# ---------------------------------------------------------------------------

def test_no_icm_ports_short_circuits_without_probe(monkeypatch):
    called = []
    monkeypatch.setattr(
        "sap_wsrfc_probe.fingerprint_wsrfc",
        lambda *a, **k: (called.append(a) or {"classification": "confirmed_wsrfc"}))
    node = _node_with_ports(**{"00": {3200: "dispatcher", 3300: "gateway"}})
    ok = s.check_wsrfc_endpoint(node)
    assert ok is False
    assert called == []                        # no probe fired
    assert node.wsrfc_checked is True          # ran, found nothing
    assert node.wsrfc_available is False
    assert node.wsrfc_info["classification"] == "no_icm_ports"
    assert node.wsrfc_info["candidates_tried"] == 0


# ---------------------------------------------------------------------------
# Enumeration + HTTPS-first ordering
# ---------------------------------------------------------------------------

def test_enumerates_icm_ports_https_first(monkeypatch):
    seen = []
    def _probe(host, port, path=None, timeout=5.0, saprouter=""):
        seen.append((host, port))
        # Second candidate wins; first returns non_sap so the probe
        # must iterate to the next.
        return {
            "classification": ("confirmed_wsrfc" if port == 44300 else "non_sap"),
            "endpoint_url": f"wss://{host}:{port}/sap/bc/rfc",
            "scheme": "wss", "host": host, "port": port, "path": path,
            "tls": {"version": "TLSv1.2", "cipher": "X"},
            "headers": {},
        }
    monkeypatch.setattr("sap_wsrfc_probe.fingerprint_wsrfc", _probe)
    node = _node_with_ports(**{
        "00": {8080: "icm_http", 44300: "icm_https", 3300: "gateway"},
    })
    s.check_wsrfc_endpoint(node)
    # icm_https (44300) is tried BEFORE icm_http (8080) — ensure the
    # order is right.  First confirmed hit wins so we stop after 44300.
    assert seen[0] == ("10.0.0.5", 44300)
    assert node.wsrfc_available is True
    assert node.wsrfc_info["endpoint_url"] == "wss://10.0.0.5:44300/sap/bc/rfc"
    assert node.wsrfc_info["tls_version"] == "TLSv1.2"
    # candidates_tried records BOTH attempts (one for the probe we iterated to)
    assert node.wsrfc_info["candidates_tried"] >= 1


def test_first_confirmed_wins(monkeypatch):
    seen = []
    def _probe(host, port, **kw):
        seen.append((host, port))
        return {
            "classification": "confirmed_wsrfc" if port == 8080 else "non_sap",
            "endpoint_url": f"ws://{host}:{port}/sap/bc/rfc",
            "scheme": "ws", "host": host, "port": port,
            "path": kw.get("path"),
            "tls": {}, "headers": {},
        }
    monkeypatch.setattr("sap_wsrfc_probe.fingerprint_wsrfc", _probe)
    node = _node_with_ports(**{
        "00": {8080: "icm_http"},
        "80": {8880: "icm_http"},
    })
    s.check_wsrfc_endpoint(node)
    # First icm_http (8080) hit; 8880 never probed.
    assert seen == [("10.0.0.5", 8080)]
    assert node.wsrfc_available is True


# ---------------------------------------------------------------------------
# Operator override
# ---------------------------------------------------------------------------

def test_override_bare_path_keeps_candidate_set(monkeypatch):
    seen = []
    def _probe(host, port, path=None, **kw):
        seen.append((host, port, path))
        return {"classification": "endpoint_disabled", "scheme": "ws",
                "host": host, "port": port, "path": path,
                "endpoint_url": "", "tls": {}, "headers": {}}
    monkeypatch.setattr("sap_wsrfc_probe.fingerprint_wsrfc", _probe)
    node = _node_with_ports(**{"00": {8080: "icm_http"}})
    node.wsrfc_override = "/proxy/rfc"
    s.check_wsrfc_endpoint(node)
    assert seen and seen[0][2] == "/proxy/rfc"


def test_override_full_url_short_circuits_candidates(monkeypatch):
    seen = []
    def _probe(host, port, path=None, **kw):
        seen.append((host, port, path))
        return {"classification": "confirmed_wsrfc", "scheme": "wss",
                "host": host, "port": port, "path": path,
                "endpoint_url": f"wss://{host}:{port}{path}",
                "tls": {"version": "TLSv1.3", "cipher": "Y"},
                "headers": {}}
    monkeypatch.setattr("sap_wsrfc_probe.fingerprint_wsrfc", _probe)
    node = _node_with_ports(**{"00": {8080: "icm_http", 44300: "icm_https"}})
    node.wsrfc_override = "wss://proxy.example:12345/alt/rfc"
    s.check_wsrfc_endpoint(node)
    # ONLY the override endpoint probed — the labelled ICM ports ignored.
    assert seen == [("proxy.example", 12345, "/alt/rfc")]
    assert node.wsrfc_available is True
    assert node.wsrfc_info["override_used"] is True


# ---------------------------------------------------------------------------
# Resilience: a probe exception doesn't propagate
# ---------------------------------------------------------------------------

def test_probe_exception_recorded_not_raised(monkeypatch):
    def _boom(*a, **k): raise RuntimeError("probe blew up")
    monkeypatch.setattr("sap_wsrfc_probe.fingerprint_wsrfc", _boom)
    node = _node_with_ports(**{"00": {8080: "icm_http"}})
    # Must not raise.
    ok = s.check_wsrfc_endpoint(node)
    assert ok is False
    assert node.wsrfc_checked is True
    atts = node.wsrfc_info.get("attempts", [])
    assert atts and atts[0]["classification"] == "error"
    assert "RuntimeError" in atts[0]["error"]
