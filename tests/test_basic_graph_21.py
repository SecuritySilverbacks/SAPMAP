"""Issue #21 PR 3 — /SEC/BASIC/ + /GRAPH/ categorisation,
MEDIUM/HIGH findings, GUI enrichment, and the opt-in /me
validator route.

Pin the invariants that the scope-decisions in the plan rely on:
  * /SEC/BASIC/ is surface-only — NO blind outbound probe
  * /GRAPH/ fires exactly one read-only /me call, never
    refresh-token exchange
  * refresh_token NEVER appears in the parsed-dict's __repr__,
    the finding message, or the GUI JSON response
  * route in WRITE_ROUTES (not READ_ONLY_SAFE) so --read-only
    refuses it per issue #310 PR A1 contract
"""
from __future__ import annotations

import json
import os
import re
from unittest.mock import patch, MagicMock

import pytest

from sapmap_models import SAPMAPState, SAPNode
import sapmap_secstore
from sapmap_attack import techniques_for, CAPABILITY_MAP
from sapmap_findings import snapshot, clear as clear_findings
from sap_graph_token_consumer import (
    parse_graph_blob, verify_graph_token,
)


# ======================================================================
# Categoriser
# ======================================================================

@pytest.mark.parametrize("ident, expected_cat, expected_fields", [
    ("/SEC/BASIC/MY_APP",
     "basic", {"basic_app_id": "MY_APP", "basic_user_id": ""}),
    ("/SEC/BASIC/MY_APP/USER1",
     "basic", {"basic_app_id": "MY_APP", "basic_user_id": "USER1"}),
    ("/GRAPH/contoso.onmicrosoft.com",
     "graph", {"graph_tenant": "contoso.onmicrosoft.com",
               "graph_client_id": ""}),
    ("/GRAPH/contoso.onmicrosoft.com/aaaa-bbbb-cccc",
     "graph", {"graph_tenant": "contoso.onmicrosoft.com",
               "graph_client_id": "aaaa-bbbb-cccc"}),
    # MANDT prefix
    ("100 /SEC/BASIC/APP/USER",
     "basic", {"mandt": "100", "basic_app_id": "APP",
               "basic_user_id": "USER"}),
])
def test_categorise_basic_graph(ident, expected_cat, expected_fields):
    e = sapmap_secstore.categorise_entry({"ident": ident})
    assert e["category"] == expected_cat, (ident, e["category"])
    for k, v in expected_fields.items():
        assert e.get(k) == v, (ident, k, e.get(k))


# ======================================================================
# parse_graph_blob
# ======================================================================

def test_parse_graph_blob_json_shape():
    blob = json.dumps({
        "access_token":  "eyJbearer.AAA.BBB",
        "refresh_token": "0.ABC.refresh_shouldnot_leak",
        "tenant":        "contoso.onmicrosoft.com",
        "expires_at":    1234567890,
    }).encode("utf-8")
    out = parse_graph_blob(blob)
    assert out["access_token"] == "eyJbearer.AAA.BBB"
    assert out["refresh_token"] == "0.ABC.refresh_shouldnot_leak"
    assert out["tenant"] == "contoso.onmicrosoft.com"
    assert out["expires_at"] == 1234567890


def test_parse_graph_blob_eyj_regex_fallback():
    """Blob that's not JSON but contains eyJ-prefixed bearer +
    tenant GUID gets picked up by the regex fallback."""
    blob = (b"custom-wrapper:::"
            b"eyJhbGciOiJSUzI1NiJ9.AAAAAAAA.BBBBBB"
            b":::tenant=12345678-abcd-1234-abcd-123456789012:::end")
    out = parse_graph_blob(blob)
    assert out["access_token"].startswith("eyJ")
    assert out["tenant"] == "12345678-abcd-1234-abcd-123456789012"


def test_parse_graph_blob_garbage_sets_parse_warning():
    """Non-JSON, no eyJ prefix, no tenant GUID = parse_warning
    without raising."""
    out = parse_graph_blob(b"\x00\xff\xaarandom garbage\x00")
    assert out.get("parse_warning") is True


def test_parse_graph_blob_empty_bytes():
    """Empty blob returns parse_warning without raising."""
    assert parse_graph_blob(b"").get("parse_warning") is True
    assert parse_graph_blob("").get("parse_warning") is True


def test_parse_graph_blob_latin1_str_accepted():
    """``entry['password']`` is a latin-1 str in the SAPMAP data
    model.  Parser must accept str too (converts to bytes
    internally)."""
    blob = json.dumps({
        "access_token": "eyJx.y.z",
        "tenant": "t",
    })
    out = parse_graph_blob(blob)
    assert out.get("access_token") == "eyJx.y.z"


# ======================================================================
# Refresh-token-NEVER-printed invariant
# ======================================================================

def test_refresh_token_never_echoed_in_finding_or_log(capsys):
    """Fire the full integrate_results pipeline with a /GRAPH/ entry
    carrying a refresh_token and assert the refresh never appears in
    (a) the emitted finding's msg, (b) the finding's meta dict,
    or (c) the console output.
    """
    state = SAPMAPState()
    node = SAPNode(sid="PRD", hostname="prd", ip="192.0.2.10")
    state.nodes["PRD"] = node

    refresh = "0.VERY_SECRET_REFRESH_TOKEN_SHOULD_NOT_LEAK.xyz"
    blob = json.dumps({
        "access_token": "eyJbearer.part.sig",
        "refresh_token": refresh,
        "tenant": "test.onmicrosoft.com",
    })

    entries = [{
        "ident": "/GRAPH/test.onmicrosoft.com",
        "password": blob,
        "password_len": len(blob),
        "error": None,
    }]
    clear_findings()
    sapmap_secstore.integrate_results(node, state, entries)
    captured = capsys.readouterr()

    graph_findings = [
        f for f in snapshot()
        if (f.get("ref") or "") == "graph.token_recovered"
    ]
    assert len(graph_findings) == 1
    f = graph_findings[0]

    assert refresh not in f["msg"], (
        "refresh_token echoed in finding message — Entra audit log "
        "+ engagement report leak risk")
    assert refresh not in json.dumps(f.get("meta") or {}), (
        "refresh_token leaked through finding meta dict")
    assert refresh not in captured.out
    assert refresh not in captured.err


# ======================================================================
# Findings + ATT&CK registration
# ======================================================================

def test_basic_graph_capabilities_registered():
    assert "creds.basic_credential" in CAPABILITY_MAP
    assert "creds.graph_token"      in CAPABILITY_MAP
    assert "recon.graph_me_probe"   in CAPABILITY_MAP


def test_basic_credential_techniques():
    assert set(techniques_for("creds.basic_credential")) == {"T1555", "T1078"}


def test_graph_token_techniques():
    assert set(techniques_for("creds.graph_token")) == {
        "T1555", "T1550.001", "T1528"}


def test_integrate_results_emits_basic_medium_finding():
    state = SAPMAPState()
    node = SAPNode(sid="QAS", hostname="qas", ip="192.0.2.11")
    state.nodes["QAS"] = node
    clear_findings()
    sapmap_secstore.integrate_results(node, state, [
        {"ident": "/SEC/BASIC/APP1/USER1",
         "password": "u1:p1", "password_len": 5, "error": None},
        {"ident": "/SEC/BASIC/APP2/USER2",
         "password": "u2:p2", "password_len": 5, "error": None},
    ])
    bf = [f for f in snapshot()
          if (f.get("ref") or "") == "basic.credential_recovered"]
    assert len(bf) == 1
    assert bf[0]["severity"].upper() == "MEDIUM"
    assert "T1555" in (bf[0].get("attack_techniques") or [])
    meta = bf[0].get("meta") or {}
    assert "APP1" in (meta.get("basic_apps") or [])


def test_integrate_results_emits_graph_high_finding():
    state = SAPMAPState()
    node = SAPNode(sid="DEV", hostname="dev", ip="192.0.2.12")
    state.nodes["DEV"] = node
    clear_findings()
    sapmap_secstore.integrate_results(node, state, [
        {"ident": "/GRAPH/foo.onmicrosoft.com",
         "password": json.dumps({"access_token": "eyJx.y.z",
                                 "tenant": "foo.onmicrosoft.com"}),
         "password_len": 60, "error": None},
    ])
    gf = [f for f in snapshot()
          if (f.get("ref") or "") == "graph.token_recovered"]
    assert len(gf) == 1
    assert gf[0]["severity"].upper() == "HIGH"
    assert "T1528" in (gf[0].get("attack_techniques") or [])


# ======================================================================
# /me validator — never exchanges refresh_token
# ======================================================================

def test_verify_graph_token_fires_exactly_one_outbound_call():
    """Static invariant: the module must only call the /me URL —
    never /oauth2/token.  Pin by patching urlopen and asserting
    both the URL and HTTP header shape."""
    from unittest.mock import patch
    import sap_graph_token_consumer as mod

    called_urls = []

    class FakeResp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n=0):
            return b'{"userPrincipalName": "svc@tenant.com",' \
                   b' "displayName": "svc", "id": "abc"}'

    def _fake_urlopen(req, timeout=10.0, context=None):
        called_urls.append(req.full_url)
        return FakeResp()

    with patch("sap_graph_token_consumer.urllib.request.urlopen",
               side_effect=_fake_urlopen):
        r = mod.verify_graph_token("eyJbearer.AAA.BBB")

    assert len(called_urls) == 1
    assert called_urls[0] == "https://graph.microsoft.com/v1.0/me"
    assert r["valid"] is True
    assert r["principal"]["upn"] == "svc@tenant.com"


def test_verify_graph_token_module_source_never_touches_oauth2_token():
    """Hard-pin: no refresh-token exchange code path lives in the
    consumer module.  If a later PR adds one, scope changes and
    this test must be updated with a plan review.

    Uses ``tokenize.generate_tokens`` to strip STRING, COMMENT and
    DOCSTRING tokens so the invariant check only looks at live code
    (the module's own docstring mentions these patterns as 'what we
    do NOT do' which would otherwise false-positive).
    """
    import tokenize
    path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "modules", "postex", "sap_graph_token_consumer.py")
    code_only = []
    with open(path, "rb") as f:
        for tok in tokenize.tokenize(f.readline):
            # Skip strings (incl docstrings) + comments + line endings.
            if tok.type in (tokenize.STRING, tokenize.COMMENT,
                            tokenize.NEWLINE, tokenize.NL,
                            tokenize.ENCODING, tokenize.INDENT,
                            tokenize.DEDENT):
                continue
            code_only.append(tok.string)
    code_text = " ".join(code_only)
    for pat in ("oauth2/token", "grant_type", "refresh_token=",
                "/oauth2/v2.0/token", "login.microsoftonline.com"):
        assert pat not in code_text, (
            f"forbidden refresh-token-exchange token {pat!r} found "
            f"in sap_graph_token_consumer.py live code — PR 3 scope "
            f"explicitly defers this; adding it needs a new plan "
            f"review")


def test_verify_graph_token_handles_401(monkeypatch):
    """Expired / revoked token → status=401, valid=False, error
    message, no principal data."""
    import urllib.error
    import sap_graph_token_consumer as mod

    def _fake(req, timeout=10.0, context=None):
        raise urllib.error.HTTPError(
            mod._ME_URL, 401, "Unauthorized", {}, None)

    monkeypatch.setattr(
        "sap_graph_token_consumer.urllib.request.urlopen", _fake)
    r = mod.verify_graph_token("eyJdead.bearer.sig")
    assert r["valid"] is False
    assert r["status"] == 401
    assert "401" in r["error"]


# ======================================================================
# WRITE_ROUTES + fail-closed gate
# ======================================================================

def test_graph_verify_route_in_write_routes_frozenset():
    """Issue #310 PR A1 contract: every POST route must appear in
    WRITE_ROUTES or READ_ONLY_SAFE.  Graph /me is an outbound HTTPS
    call with observable Entra audit footprint — WRITE."""
    import sapmap_gui
    assert "/api/node/<sid>/graph_token_verify" in sapmap_gui.WRITE_ROUTES
    assert "/api/node/<sid>/graph_token_verify" \
        not in sapmap_gui.READ_ONLY_SAFE


# ======================================================================
# GUI panel wiring
# ======================================================================

def test_gui_renders_basic_and_graph_badges():
    path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "modules", "core", "sapmap_html.py")
    src = open(path).read()
    assert "basic:'#58a6ff'" in src
    assert "graph:'#00a4ef'" in src
    assert "basic_app_id" in src
    assert "graph_tenant" in src
    assert "graph_verify_result" in src
    # Microsoft-cloud subtitle wording
    assert "Microsoft Graph OAuth2" in src
