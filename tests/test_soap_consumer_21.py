"""Issue #21 PR 4 — /SOAP RUNTIME/ consumer-proxy credentials.

Pins:
  * categoriser branches for /SOAP RUNTIME/, /WSP_, /SRT/
  * MEDIUM `soap_consumer.credential_recovered` finding emission
  * ATT&CK `creds.soap_consumer` + `recon.soap_consumer_probe`
  * WRITE_ROUTES membership for /api/node/<sid>/soap_consumer_probe
  * localhost / self-IP pre-socket blocklist (critical safety pin)
  * probe NEVER POSTs a SOAP envelope (hard scope invariant)
  * probe_result classification for the 4 canonical socket outcomes
"""
from __future__ import annotations

import os
import ssl
import tokenize
import urllib.error
import urllib.parse
from unittest.mock import patch

import pytest

from sapmap_models import SAPMAPState, SAPNode
import sapmap_secstore
from sapmap_attack import techniques_for, CAPABILITY_MAP
from sapmap_findings import snapshot, clear as clear_findings
from sap_soap_consumer_probe import (
    parse_soap_runtime_ident,
    _is_self_or_localhost,
    probe_endpoint,
)


# ======================================================================
# Categoriser / ident parser
# ======================================================================

@pytest.mark.parametrize("ident, expected", [
    ("/SOAP RUNTIME/MY_PROXY/LP_DEFAULT",
     {"proxy_name": "MY_PROXY", "logical_port": "LP_DEFAULT"}),
    ("/SOAP RUNTIME/MY_PROXY",
     {"proxy_name": "MY_PROXY", "logical_port": ""}),
    ("/WSP_SOAP_RUNTIME",
     {"proxy_name": "SOAP_RUNTIME", "logical_port": ""}),
    ("/SRT/CTR_1234",
     {"proxy_name": "CTR_1234", "logical_port": ""}),
    ("not a soap ident",
     {"proxy_name": "", "logical_port": ""}),
])
def test_parse_soap_runtime_ident(ident, expected):
    assert parse_soap_runtime_ident(ident) == expected


def test_categoriser_places_soap_before_other():
    """Pin that the categoriser stamps 'soap_consumer' on the
    three canonical prefixes.  Regression for the ordered-cascade
    placement — if a later PR adds a rule above, it must still
    let soap_consumer through."""
    for ident, proxy in [
        ("/SOAP RUNTIME/MY_PROXY/LP", "MY_PROXY"),
        ("/WSP_MY_PROXY",             "MY_PROXY"),
        ("/SRT/MY_PROXY",             "MY_PROXY"),
    ]:
        e = sapmap_secstore.categorise_entry({"ident": ident})
        assert e["category"] == "soap_consumer"
        assert e["soap_proxy_name"] == proxy


# ======================================================================
# ATT&CK + remediation
# ======================================================================

def test_capability_registered():
    assert "creds.soap_consumer" in CAPABILITY_MAP
    assert "recon.soap_consumer_probe" in CAPABILITY_MAP


def test_techniques_resolve():
    assert set(techniques_for("creds.soap_consumer")) == {"T1555", "T1078"}
    assert set(techniques_for("recon.soap_consumer_probe")) == {
        "T1046", "T1595.002"}


def test_remediation_entry_present():
    import sapmap_remediation as rm
    assert "creds.soap_consumer" in rm.CATALOG


# ======================================================================
# Finding emission
# ======================================================================

def test_soap_finding_emitted():
    state = SAPMAPState()
    node = SAPNode(sid="PRD", hostname="prd", ip="192.0.2.10")
    state.nodes["PRD"] = node
    clear_findings()

    sapmap_secstore.integrate_results(node, state, [
        {"ident": "/SOAP RUNTIME/MY_PROXY/LP_DEFAULT",
         "password": "soap_pw!", "password_len": 8, "error": None},
        {"ident": "/SOAP RUNTIME/OTHER_PROXY",
         "password": "other_pw!", "password_len": 9, "error": None},
    ])

    sf = [f for f in snapshot()
          if (f.get("ref") or "") == "soap_consumer.credential_recovered"]
    assert len(sf) == 1
    assert sf[0]["severity"].upper() == "MEDIUM"
    assert "T1555" in (sf[0].get("attack_techniques") or [])
    meta = sf[0].get("meta") or {}
    assert "MY_PROXY" in (meta.get("soap_proxies") or [])
    assert "OTHER_PROXY" in (meta.get("soap_proxies") or [])


def test_soap_finding_not_emitted_when_no_entries():
    state = SAPMAPState()
    node = SAPNode(sid="DEV", hostname="dev", ip="192.0.2.11")
    state.nodes["DEV"] = node
    clear_findings()
    sapmap_secstore.integrate_results(node, state, [
        {"ident": "/RFC/USER@TGT", "password": "rfcpw",
         "password_len": 5, "error": None},
    ])
    sf = [f for f in snapshot()
          if (f.get("ref") or "") == "soap_consumer.credential_recovered"]
    assert sf == []


# ======================================================================
# Blocklist — localhost / self-IP / malformed URLs
# ======================================================================

def test_blocklist_refuses_localhost():
    node = SAPNode(sid="PRD", hostname="prd.example.com",
                   ip="192.0.2.10")
    for url in [
        "http://localhost/svc",
        "http://127.0.0.1:8000/svc",
        "https://[::1]/svc",
        "http://0.0.0.0/svc",
    ]:
        assert _is_self_or_localhost(url, node) is True, url


def test_blocklist_refuses_own_host():
    """A URL pointing at the SAPMAP node's own ip/hostname must be
    refused — the decrypted creds are FROM that node, probing it
    is self-DoS risk + no new information."""
    node = SAPNode(sid="PRD", hostname="prd.example.com",
                   ip="192.0.2.10")
    assert _is_self_or_localhost(
        "https://prd.example.com/svc", node) is True
    assert _is_self_or_localhost(
        "https://192.0.2.10:8443/svc", node) is True


def test_blocklist_allows_external_url():
    node = SAPNode(sid="PRD", hostname="prd.example.com",
                   ip="192.0.2.10")
    assert _is_self_or_localhost(
        "https://partner.example.net/svc", node) is False


def test_blocklist_refuses_malformed_url():
    node = SAPNode(sid="PRD", hostname="prd", ip="192.0.2.10")
    # ValueError inside urlparse → defensive "don't probe"
    # Current urlparse accepts most odd inputs — only true parse
    # errors return True.  Empty-hostname URLs fall into
    # _LOOPBACK_HOSTS and are refused.
    assert _is_self_or_localhost("http:///no-host", node) is True


# ======================================================================
# NEVER-POST-ENVELOPE invariant (hard scope pin)
# ======================================================================

def test_probe_module_source_never_posts_soap_envelope():
    """Hard scope pin: the probe is GET-only.  If a later PR adds a
    POST path or constructs a <soap:Envelope>, the item moves out
    of 'reachability probe' scope and needs a new plan review."""
    path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "modules", "data_extraction", "sap_soap_consumer_probe.py")
    code_only = []
    with open(path, "rb") as f:
        for tok in tokenize.tokenize(f.readline):
            if tok.type in (tokenize.STRING, tokenize.COMMENT,
                            tokenize.NEWLINE, tokenize.NL,
                            tokenize.ENCODING, tokenize.INDENT,
                            tokenize.DEDENT):
                continue
            code_only.append(tok.string)
    code_text = " ".join(code_only)
    for pat in ("soap:Envelope", "<Envelope", "POST",
                "method='POST'", 'method="POST"',
                "Request.method", "method=POST"):
        assert pat not in code_text, (
            f"forbidden envelope/POST token {pat!r} found in "
            f"sap_soap_consumer_probe.py live code — PR 4 scope "
            f"explicitly keeps the probe GET-only; adding a POST "
            f"path needs a new plan review")


# ======================================================================
# probe_endpoint — 4 canonical socket outcomes
# ======================================================================

def test_probe_200_wsdl():
    """Reachable + WSDL body present → reachable_200_wsdl."""
    class FakeResp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n=0):
            return b'<definitions xmlns:wsdl="..."><service/></definitions>'

    with patch("sap_soap_consumer_probe.urllib.request.urlopen",
               return_value=FakeResp()):
        r = probe_endpoint("https://partner.example.net/svc")
    assert r["probe_result"] == "reachable_200_wsdl"
    assert r["http_status"] == 200


def test_probe_401_basic_challenge_no_creds():
    """401 with Basic challenge + no creds → reachable_401, no
    retry fires."""
    class FakeHdrs:
        def get(self, k, default=""):
            return 'Basic realm="SAP"' if k == "WWW-Authenticate" else default

    def _raise(req, **kw):
        err = urllib.error.HTTPError(
            req.full_url, 401, "Unauthorized", FakeHdrs(), None)
        raise err

    with patch("sap_soap_consumer_probe.urllib.request.urlopen",
               side_effect=_raise):
        r = probe_endpoint("https://partner.example.net/svc")
    assert r["probe_result"] == "reachable_401"
    assert r["auth_scheme"] == "basic"


def test_probe_401_then_cred_valid():
    """401 → retry with creds → 200 = cred_valid."""
    class FakeHdrs:
        def get(self, k, default=""):
            return 'Basic realm="SAP"' if k == "WWW-Authenticate" else default

    class FakeResp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n=0): return b"<some response/>"

    call_count = [0]

    def _side(req, **kw):
        call_count[0] += 1
        if call_count[0] == 1:
            err = urllib.error.HTTPError(
                req.full_url, 401, "Unauthorized", FakeHdrs(), None)
            raise err
        return FakeResp()

    with patch("sap_soap_consumer_probe.urllib.request.urlopen",
               side_effect=_side):
        r = probe_endpoint("https://partner.example.net/svc",
                           user="svc", password="pw")
    assert r["probe_result"] == "cred_valid"
    assert call_count[0] == 2   # one WSDL GET + one Basic retry


def test_probe_cert_pinned():
    """TLS verify failure → cert_pinned."""
    with patch("sap_soap_consumer_probe.urllib.request.urlopen",
               side_effect=ssl.SSLCertVerificationError(
                   "cert verify failed")):
        r = probe_endpoint("https://pinned.example.net/svc")
    assert r["probe_result"] == "cert_pinned"


def test_probe_dns_fail():
    """DNS resolution failure → dns_fail."""
    import socket
    with patch("sap_soap_consumer_probe.urllib.request.urlopen",
               side_effect=socket.gaierror(-2, "name or service not known")):
        r = probe_endpoint("https://missing.example.net/svc")
    assert r["probe_result"] == "dns_fail"


# ======================================================================
# GUI route — WRITE_ROUTES membership + blocklist enforcement
# ======================================================================

def test_soap_probe_route_in_write_routes():
    import sapmap_gui
    assert "/api/node/<sid>/soap_consumer_probe" in sapmap_gui.WRITE_ROUTES
    assert "/api/node/<sid>/soap_consumer_probe" \
        not in sapmap_gui.READ_ONLY_SAFE


# ======================================================================
# GUI panel wiring
# ======================================================================

def test_gui_renders_soap_badge():
    path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "modules", "core", "sapmap_html.py")
    src = open(path).read()
    assert "soap_consumer:'#2da44e'" in src
    assert "soap_proxy_name" in src
    assert "soap_probe_result" in src
    assert "SOA Manager consumer proxy" in src
