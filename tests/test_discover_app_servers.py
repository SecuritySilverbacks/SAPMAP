"""Tests for the "Discover Application Server nodes" context-menu action.

Covers the three pieces the feature adds:

  1. ``sapmap_gui._node_ms_endpoint`` — resolves which (host, port) the
     server-list query should target (external 36NN preferred, internal
     39NN next, ``node.ms_port`` fallback).
  2. ``_import_appserver_instances(..., skip_existing=True)`` — the
     dialog-on-MS dedup: the central instance that hosts the Message
     Server often runs a dialog WP itself and is already on the node, so
     it must not be appended a second time.
  3. The GUI wiring — the ctx-menu item, its ABAP+MS-port gate, and the
     ctxAction handler case all exist.
"""
import os

import sapmap_gui
import sap_ms_serverlist
from sapmap_models import SAPNode, InstanceInfo


# ---------------------------------------------------------------------------
# _node_ms_endpoint
# ---------------------------------------------------------------------------

def test_endpoint_prefers_external_sapms_port():
    node = SAPNode(sid="NPL", ip="10.0.0.1", system_type="ABAP",
                   instances=[InstanceInfo(instance_nr="00",
                                           ports={3200: "dispatcher",
                                                  3600: "sapms",
                                                  3900: "ms_internal"})])
    assert sapmap_gui._node_ms_endpoint(node) == ("10.0.0.1", 3600)


def test_endpoint_falls_back_to_internal_port():
    node = SAPNode(sid="I", ip="1.1.1.1", system_type="ABAP",
                   instances=[InstanceInfo(instance_nr="02",
                                           ports={3902: "ms_internal"})])
    assert sapmap_gui._node_ms_endpoint(node) == ("1.1.1.1", 3902)


def test_endpoint_falls_back_to_ms_port_flag():
    node = SAPNode(sid="F", ip="2.2.2.2", system_type="ABAP")
    node.ms_port = 3905
    assert sapmap_gui._node_ms_endpoint(node) == ("2.2.2.2", 3905)


def test_endpoint_returns_zero_port_when_no_ms():
    node = SAPNode(sid="N", ip="3.3.3.3", system_type="ABAP")
    assert sapmap_gui._node_ms_endpoint(node) == ("3.3.3.3", 0)


def test_endpoint_uses_per_instance_host_when_present():
    node = SAPNode(sid="D", ip="10.0.0.1", system_type="ABAP",
                   instances=[InstanceInfo(instance_nr="01",
                                           hostname="ascs.example.com",
                                           ports={3601: "sapms"})])
    assert sapmap_gui._node_ms_endpoint(node) == ("ascs.example.com", 3601)


# ---------------------------------------------------------------------------
# dialog-on-MS dedup
# ---------------------------------------------------------------------------

def test_import_skips_instance_already_on_node(monkeypatch):
    """The MS central instance (NN=00) is already materialised on the node;
    the server-list reports it as an app server too (it runs a dialog WP).
    With skip_existing=True it must NOT be appended a second time, while a
    genuinely new app server (NN=01) still is."""
    monkeypatch.setattr(sap_ms_serverlist, "query_app_servers",
                        lambda ms_host, port=0, saprouter="", **kw: {
                            "success": True,
                            "servers": [
                                {"name": "srv_NPL_00", "host": "ms",
                                 "ip": "10.0.0.1", "wp_types": ["DIA"]},
                                {"name": "srv_NPL_01", "host": "srv1",
                                 "ip": "10.0.0.5", "wp_types": ["DIA"]},
                            ],
                        })
    node = SAPNode(sid="NPL", ip="10.0.0.1", hostname="ms.example.com",
                   system_type="ABAP",
                   instances=[InstanceInfo(instance_nr="00", ip="10.0.0.1",
                                           ports={3200: "dispatcher",
                                                  3600: "sapms"})])
    added = sapmap_gui._import_appserver_instances(
        node, "ms.example.com", 3600, skip_existing=True)
    assert added == 1
    assert sorted(i.instance_nr for i in node.instances) == ["00", "01"]


def test_import_same_nr_different_host_is_not_deduped(monkeypatch):
    """Issue #246: a SAPNode can span multiple physical hosts.  An app
    server with the SAME instance number as an existing one but on a
    DIFFERENT host is a distinct server and must still be imported — the
    dedup keys on (instance_nr, host), not the number alone."""
    monkeypatch.setattr(sap_ms_serverlist, "query_app_servers",
                        lambda ms_host, port=0, saprouter="", **kw: {
                            "success": True,
                            "servers": [
                                # same NR 00 as the pre-existing MS instance,
                                # but on a different box -> keep it.
                                {"name": "srv_NPL_00", "host": "appsrv2",
                                 "ip": "10.0.0.9", "wp_types": ["DIA"]},
                            ],
                        })
    node = SAPNode(sid="NPL", ip="10.0.0.1", hostname="ms.example.com",
                   system_type="ABAP",
                   instances=[InstanceInfo(instance_nr="00", ip="10.0.0.1",
                                           hostname="ms.example.com",
                                           ports={3200: "dispatcher",
                                                  3600: "sapms"})])
    added = sapmap_gui._import_appserver_instances(
        node, "ms.example.com", 3600, skip_existing=True)
    assert added == 1
    hosts = sorted(i.hostname for i in node.instances)
    assert hosts == ["appsrv2.example.com", "ms.example.com"]


def test_import_same_nr_same_host_is_deduped(monkeypatch):
    """The dialog-on-MS case: same NR AND same host (the MS central
    instance reporting itself) -> skipped."""
    monkeypatch.setattr(sap_ms_serverlist, "query_app_servers",
                        lambda ms_host, port=0, saprouter="", **kw: {
                            "success": True,
                            "servers": [
                                # short host that FQDN-qualifies back to the
                                # MS host already on the node.
                                {"name": "srv_NPL_00", "host": "ms",
                                 "ip": "10.0.0.1", "wp_types": ["DIA"]},
                            ],
                        })
    node = SAPNode(sid="NPL", ip="10.0.0.1", hostname="ms.example.com",
                   system_type="ABAP",
                   instances=[InstanceInfo(instance_nr="00", ip="10.0.0.1",
                                           hostname="ms.example.com",
                                           ports={3200: "dispatcher",
                                                  3600: "sapms"})])
    added = sapmap_gui._import_appserver_instances(
        node, "ms.example.com", 3600, skip_existing=True)
    assert added == 0
    assert len(node.instances) == 1


def test_import_dedup_matches_on_ip_when_hostname_absent(monkeypatch):
    """The pre-existing MS placeholder may carry only an IP (no hostname).
    The dedup must still fire on the IP overlap."""
    monkeypatch.setattr(sap_ms_serverlist, "query_app_servers",
                        lambda ms_host, port=0, saprouter="", **kw: {
                            "success": True,
                            "servers": [
                                {"name": "srv_NPL_00", "host": "ms",
                                 "ip": "10.0.0.1", "wp_types": ["DIA"]},
                            ],
                        })
    node = SAPNode(sid="NPL", ip="10.0.0.1", hostname="ms.example.com",
                   system_type="ABAP",
                   instances=[InstanceInfo(instance_nr="00", ip="10.0.0.1",
                                           ports={3600: "sapms"})])
    added = sapmap_gui._import_appserver_instances(
        node, "ms.example.com", 3600, skip_existing=True)
    assert added == 0


def test_import_without_skip_existing_keeps_legacy_behaviour(monkeypatch):
    """The post-import XML fan-out still appends unconditionally (it builds
    a fresh node), so skip_existing defaults to False."""
    monkeypatch.setattr(sap_ms_serverlist, "query_app_servers",
                        lambda ms_host, port=0, saprouter="", **kw: {
                            "success": True,
                            "servers": [
                                {"name": "srv_NPL_00", "host": "ms",
                                 "ip": "10.0.0.1", "wp_types": ["DIA"]},
                            ],
                        })
    node = SAPNode(sid="NPL", ip="10.0.0.1", hostname="ms.example.com",
                   system_type="ABAP",
                   instances=[InstanceInfo(instance_nr="00", ip="10.0.0.1",
                                           ports={3600: "sapms"})])
    added = sapmap_gui._import_appserver_instances(node, "ms.example.com", 3600)
    assert added == 1
    # Legacy (no dedup): the 00 server is appended even though 00 exists.
    assert [i.instance_nr for i in node.instances] == ["00", "00"]


def test_import_forwards_node_saprouter(monkeypatch):
    """A routed landscape: the Message Server port is only reachable through
    the node's SAProuter, so the server-list query must be tunnelled.  The
    node.saprouter prefix has to reach query_app_servers."""
    seen = {}

    def _fake(ms_host, port=0, saprouter="", **kw):
        seen["saprouter"] = saprouter
        return {"success": True, "servers": []}

    monkeypatch.setattr(sap_ms_serverlist, "query_app_servers", _fake)
    node = SAPNode(sid="NPL", ip="10.0.0.1", hostname="ms.example.com",
                   system_type="ABAP")
    node.saprouter = "/H/10.9.9.9/S/3299"
    sapmap_gui._import_appserver_instances(node, "ms.example.com", 3600)
    assert seen["saprouter"] == "/H/10.9.9.9/S/3299"


def test_import_no_saprouter_passes_empty(monkeypatch):
    seen = {}

    def _fake(ms_host, port=0, saprouter="", **kw):
        seen["saprouter"] = saprouter
        return {"success": True, "servers": []}

    monkeypatch.setattr(sap_ms_serverlist, "query_app_servers", _fake)
    node = SAPNode(sid="NPL", ip="10.0.0.1", hostname="ms.example.com",
                   system_type="ABAP")
    sapmap_gui._import_appserver_instances(node, "ms.example.com", 3600)
    assert seen["saprouter"] == ""


# ---------------------------------------------------------------------------
# GUI wiring
# ---------------------------------------------------------------------------

def _html():
    import sapmap_html
    return sapmap_html.get_html() if hasattr(sapmap_html, "get_html") \
        else sapmap_html.HTML_TEMPLATE


def test_ctx_menu_item_present():
    html = _html()
    assert 'data-action="discover_app_servers"' in html
    assert "Discover Application Server nodes" in html


def test_ctx_menu_item_gated_on_abap_and_ms_port():
    html = _html()
    assert "'discover_app_servers': !(isAbapStack && hasMsPortDiscover)" in html
    # The MS-port predicate must NOT rely solely on n.ms_port>0 (chicken-
    # and-egg): it walks the instance ports for a 36NN/39NN port too.
    assert "const hasMsPortDiscover =" in html


def test_ctx_action_handler_case_present():
    html = _html()
    assert "case 'discover_app_servers':" in html
    assert "node/${sid}/discover_app_servers" in html
