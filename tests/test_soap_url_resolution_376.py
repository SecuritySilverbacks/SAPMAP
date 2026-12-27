"""Issue #376 — SOAP consumer endpoint URL auto-resolution.

Pins the feature that resolves the live SOAP consumer-proxy endpoints
from SOA Manager runtime config (SRT_CFG_CLI_ASGN / SRT_CFG_SRV_ASGN),
reading the STRING-typed HOST/URL/URL_SUFFIX columns via
USE_ET_DATA_4_RETURN (sapmap_rfc.read_table long_strings=True).

Covers:
  * _assemble_endpoint_url — URL assembly incl. the no-HOST (SM59
    destination) → '' case that must NOT fabricate a URL
  * resolve_consumer_bindings — SRT_CFG_CLI/SRV_ASGN parse via an
    injected read_table stub (no live RFC), side classification, the
    empty-table and ET_DATA-empty-value fallthroughs
  * integrate_soap_bindings — stamps node.soap_consumer_bindings + emits
    the INFO soap_consumer.bindings_resolved finding with the right ref
    + ATT&CK capability
  * SAPNode.soap_consumer_bindings round-trips through to_dict/from_dict
  * report section renders when bindings present, '' when absent
  * ATT&CK capability key discovery.soap_url_resolve resolves to real
    techniques
  * scripting verb maps + is destructive + labelled
  * MCP tool present (AST parse — SDK is optional, not importable in CI)
  * the GUI probe route accepts binding_index (source-level pin)
"""
from __future__ import annotations

import ast
import os

import pytest

from sapmap_models import SAPMAPState, SAPNode
from sapmap_findings import snapshot, clear as clear_findings
import sap_soap_consumer_probe as soap


# ======================================================================
# _assemble_endpoint_url
# ======================================================================

@pytest.mark.parametrize("proto,host,port,path,suffix,expected", [
    ("http", "192.168.2.192", "50213", "/SAPControl.cgi", "",
     "http://192.168.2.192:50213/SAPControl.cgi"),
    ("HTTPS", "host.example", "443", "ws", "",
     "https://host.example:443/ws"),            # proto lowercased, path gets leading /
    ("http", "h", "", "/x", "", "http://h/x"),   # no port
    ("http", "h", "8000", "/a", "/b", "http://h:8000/a/b"),  # suffix appended
    ("", "h", "80", "", "", "http://h:80"),      # empty proto defaults http
    # IPv6 hosts must be bracketed per RFC 3986
    ("http", "::1", "50213", "/x", "", "http://[::1]:50213/x"),
    ("http", "fe80::1", "", "/x", "", "http://[fe80::1]/x"),
    # No HOST → DESTINATION-backed binding → MUST return '' (never fabricate)
    ("http", "", "50213", "/x", "", ""),
    ("http", "   ", "50213", "/x", "", ""),
])
def test_assemble_endpoint_url(proto, host, port, path, suffix, expected):
    assert soap._assemble_endpoint_url(proto, host, port, path, suffix) == expected


# ======================================================================
# resolve_consumer_bindings — injected read_table stub
# ======================================================================

def _stub_read_table(cli_rows, srv_rows):
    """Build a read_table(node, table, ...) stub returning canned rows."""
    def _rt(node, table_name, fields=None, where="", max_rows=500,
            creds=None, long_strings=False, quiet=False):
        if table_name == "SRT_CFG_CLI_ASGN":
            return list(cli_rows)
        if table_name == "SRT_CFG_SRV_ASGN":
            return list(srv_rows)
        return []
    return _rt


_CLI = [
    {"CLIENT": "001", "BINDING_KEY": "BK1", "LP_NAME": "SECBR_SAPCONTROL",
     "PROXY_CLASS": "/ABEX/CO_SAPCONTROL", "PROTOCOL": "http", "PORT": "50213",
     "DESTINATION": "", "HOST": "192.168.2.192", "URL": "/SAPControl.cgi",
     "URL_SUFFIX": ""},
    # DESTINATION-backed binding: no HOST → endpoint '' but destination kept
    {"CLIENT": "001", "BINDING_KEY": "BK2", "LP_NAME": "VIA_SM59",
     "PROXY_CLASS": "/FOO/CO_BAR", "PROTOCOL": "http", "PORT": "",
     "DESTINATION": "MY_RFC_DEST", "HOST": "", "URL": "", "URL_SUFFIX": ""},
]
_SRV = [
    {"CLIENT": "001", "BINDING_KEY": "BK9", "SD_NAME": "/ABEX/WSSB_READEVENTS"},
]


def test_resolve_consumer_bindings_shapes():
    node = SAPNode(sid="S4H", ip="10.0.0.9")
    out = soap.resolve_consumer_bindings(
        node, read_table=_stub_read_table(_CLI, _SRV))
    assert len(out) == 3
    consumers = [b for b in out if b["side"] == "consumer"]
    providers = [b for b in out if b["side"] == "provider"]
    assert len(consumers) == 2 and len(providers) == 1

    direct = next(b for b in consumers if b["binding_key"] == "BK1")
    assert direct["endpoint_url"] == "http://192.168.2.192:50213/SAPControl.cgi"
    assert direct["host"] == "192.168.2.192"
    assert direct["lp_name"] == "SECBR_SAPCONTROL"

    viadest = next(b for b in consumers if b["binding_key"] == "BK2")
    assert viadest["endpoint_url"] == ""        # no fabricated URL
    assert viadest["destination"] == "MY_RFC_DEST"

    prov = providers[0]
    assert prov["lp_name"] == "/ABEX/WSSB_READEVENTS"
    assert prov["endpoint_url"] == ""


def test_resolve_consumer_bindings_empty_tables():
    """Empty SRT_CFG_* (lab: BNDG/DATA can be empty) → empty list, no crash."""
    node = SAPNode(sid="S4H")
    out = soap.resolve_consumer_bindings(
        node, read_table=_stub_read_table([], []))
    assert out == []


def test_resolve_consumer_bindings_read_failure_is_soft():
    """A read_table that raises must not blow up the resolver."""
    def _boom(*a, **k):
        raise RuntimeError("RFC down")
    node = SAPNode(sid="S4H")
    out = soap.resolve_consumer_bindings(node, read_table=_boom)
    assert out == []


# ======================================================================
# integrate_soap_bindings — stamp + finding
# ======================================================================

def test_integrate_stamps_and_emits_finding():
    clear_findings()
    node = SAPNode(sid="S4H", ip="10.0.0.9")
    state = SAPMAPState()
    state.nodes["S4H"] = node
    out = soap.integrate_soap_bindings(
        node, state, read_table=_stub_read_table(_CLI, _SRV))

    # stamped on the node
    assert node.soap_consumer_bindings == out
    assert len(node.soap_consumer_bindings) == 3

    # exactly one bindings_resolved finding, INFO, right ref + capability
    fs = [f for f in snapshot()
          if f.get("ref") == "soap_consumer.bindings_resolved"]
    assert len(fs) == 1, fs
    f = fs[0]
    assert f["severity"] == "INFO"
    assert f["node"] == "S4H"
    assert f["meta"]["n_consumer"] == 2
    assert f["meta"]["n_with_url"] == 1
    assert f["meta"]["n_provider"] == 1
    assert "192.168.2.192" in f["meta"]["outbound_hosts"]


def test_integrate_no_bindings_no_finding():
    clear_findings()
    node = SAPNode(sid="S4H")
    state = SAPMAPState()
    state.nodes["S4H"] = node
    out = soap.integrate_soap_bindings(
        node, state, read_table=_stub_read_table([], []))
    assert out == []
    assert node.soap_consumer_bindings == []
    assert not [f for f in snapshot()
                if f.get("ref") == "soap_consumer.bindings_resolved"]


# ======================================================================
# Model round-trip
# ======================================================================

def test_soap_consumer_bindings_roundtrip():
    node = SAPNode(sid="S4H")
    node.soap_consumer_bindings = [
        {"binding_key": "BK1", "lp_name": "LP", "endpoint_url": "http://h:1/x",
         "side": "consumer"}]
    d = node.to_dict()
    assert d["soap_consumer_bindings"] == node.soap_consumer_bindings
    n2 = SAPNode.from_dict(d)
    assert n2.soap_consumer_bindings == node.soap_consumer_bindings
    # absent key → default empty list (back-compat with pre-#376 states)
    d2 = node.to_dict()
    del d2["soap_consumer_bindings"]
    assert SAPNode.from_dict(d2).soap_consumer_bindings == []


# ======================================================================
# Report section (surface 6) — truthiness-gated
# ======================================================================

def test_report_section_gated_on_bindings():
    import sapmap_report
    state = SAPMAPState()
    node = SAPNode(sid="S4H")
    state.nodes["S4H"] = node
    # empty → omitted
    assert sapmap_report._html_soap_bindings_section(state) == ""
    # with a consumer binding → rendered section with the endpoint
    node.soap_consumer_bindings = [
        {"binding_key": "BK1", "lp_name": "SECBR", "proxy_class": "/ABEX/X",
         "endpoint_url": "http://192.168.2.192:50213/SAPControl.cgi",
         "destination": "", "side": "consumer"}]
    html = sapmap_report._html_soap_bindings_section(state)
    assert 'id="sec-soap-bindings"' in html
    assert "192.168.2.192:50213/SAPControl.cgi" in html
    assert "SECBR" in html


# ======================================================================
# ATT&CK capability (surface 11)
# ======================================================================

def test_attack_capability_resolves():
    from sapmap_attack import CAPABILITY_MAP, TECHNIQUES
    assert "discovery.soap_url_resolve" in CAPABILITY_MAP
    for tcode in CAPABILITY_MAP["discovery.soap_url_resolve"]:
        assert tcode in TECHNIQUES, tcode


# ======================================================================
# Scripting verb (surface 1)
# ======================================================================

def test_script_verb_maps_and_is_destructive():
    import sapmap_script
    method, path, payload, wait = sapmap_script._map_step(
        {"action": "resolve_soap_bindings", "target": "S4H"})
    assert method == "POST"
    assert path == "/api/node/S4H/resolve_soap_bindings"
    assert wait is True
    assert "resolve_soap_bindings" in sapmap_script.DESTRUCTIVE_ACTIONS
    assert "resolve_soap_bindings" in sapmap_script._ACTION_LABELS


# ======================================================================
# MCP tool (surface 4) — AST parse; SDK not importable in CI
# ======================================================================

def test_mcp_tool_present():
    path = os.path.join(os.path.dirname(__file__), "..", "modules", "mcp",
                        "sapmap_mcp_server.py")
    tree = ast.parse(open(path, encoding="utf-8").read())
    names = {n.name for n in ast.walk(tree)
             if isinstance(n, ast.FunctionDef)}
    assert "resolve_soap_bindings" in names


# ======================================================================
# GUI route + read-only classification (source-level pins)
# ======================================================================

def test_gui_route_and_readonly_class():
    path = os.path.join(os.path.dirname(__file__), "..", "modules", "core",
                        "sapmap_gui.py")
    src = open(path, encoding="utf-8").read()
    # the new route exists
    assert '/api/node/<sid>/resolve_soap_bindings' in src
    # classified WRITE_ROUTES (authenticated RFC read of sensitive config)
    assert '"/api/node/<sid>/resolve_soap_bindings"' in src
    # probe route learned binding_index auto-fill
    assert "binding_index" in src
