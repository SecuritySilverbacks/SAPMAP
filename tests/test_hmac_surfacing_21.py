"""Issue #21 PR 5 — HMAC signing-key surfacing-only wiring.

Pins:
  * broadened _RE_HMAC_APP + namespace capture for /SMD/HMAC_*,
    /SIGNALL/HMAC_*, /ZSEC/HMAC_*, /BC/HMAC_*, /XYZ/HMAC_* (catchall)
  * SHA256 key fingerprint + length stamped on the entry; raw bytes
    survive via PR 0's _raw_pw_b64 retrofit
  * MEDIUM `hmac.signing_key_recovered` finding emission with
    ATT&CK T1555 + T1606
  * GUI panel never echoes the raw key in the enrichment subtitle
    (fingerprint-only invariant)
  * DEFERRED scope: no in-SAPMAP forger GUI, no POST /forge_hmac_url
    route.  Hard pin that no such route is in WRITE_ROUTES.
"""
from __future__ import annotations

import base64
import hashlib
import os

import pytest

from sapmap_models import SAPMAPState, SAPNode
import sapmap_secstore
from sapmap_attack import techniques_for, CAPABILITY_MAP
from sapmap_findings import snapshot, clear as clear_findings


# ======================================================================
# Categoriser — broadened regex
# ======================================================================

@pytest.mark.parametrize("ident, expected_ns, expected_hint_present", [
    ("/HMAC_INDEP/MY_KEY",       "HMAC_INDEP", True),
    ("/SMD/HMAC_SECRET",         "SMD",        True),
    ("/SIGNALL/HMAC_KEY",        "SIGNALL",    True),
    ("/SEC/HMAC_FIORI",          "SEC",        True),
    ("/ZSEC/HMAC_CUSTOM",        "ZSEC",       True),
    ("/BC/HMAC_KERNEL",          "BC",         True),
    # Broad fallback — unknown namespace, no app hint but still 'hmac'
    ("/XYZ/HMAC_FOO",            "XYZ",        False),
])
def test_categoriser_broad_hmac_namespaces(
        ident, expected_ns, expected_hint_present):
    e = sapmap_secstore.categorise_entry({"ident": ident})
    assert e["category"] == "hmac", (ident, e["category"])
    assert e["hmac_namespace"] == expected_ns
    assert bool(e.get("hmac_app_hint")) is expected_hint_present
    assert e["hmac_alg_guess"] == "sha256"


def test_categoriser_does_not_claim_non_hmac_ns():
    """Regressions — these must NOT match the broadened HMAC regex:
      * /BC/XOAUTH2/ is SMTP (OAuth2 mail) per PR 1
      * /SEC/BASIC/  is BASIC credentials per PR 3
      * /GRAPH/      is GRAPH tokens per PR 3
      * /SOAP RUNTIME/ is SOAP consumer per PR 4
      * MY_HMAC_RELAY is not HMAC (no leading slash + namespace).
    """
    for ident, expected_cat in [
        ("/BC/XOAUTH2/O365/SECRET",     "smtp"),
        ("/SEC/BASIC/APP/USER",         "basic"),
        ("/GRAPH/tenant",               "graph"),
        ("/SOAP RUNTIME/PROXY/LP",      "soap_consumer"),
        ("MY_HMAC_RELAY",               "other"),
    ]:
        e = sapmap_secstore.categorise_entry({"ident": ident})
        assert e["category"] == expected_cat, (ident, e["category"])


# ======================================================================
# SHA256 fingerprint stamped — NEVER the raw key
# ======================================================================

def test_fingerprint_matches_known_vector():
    """Known-key fingerprint pin — if the categoriser's SHA256
    computation changes, the engagement report + GUI badge both
    break silently.  Lock to a concrete value."""
    key = b"test-hmac-key"
    # Simulate what decrypt_entry would stamp on the row.
    entry = {
        "ident": "/HMAC_INDEP/LAB_KEY",
        "password": key.decode("latin-1"),
        "_raw_pw_b64": base64.b64encode(key).decode("ascii"),
        "password_len": len(key),
    }
    sapmap_secstore.categorise_entry(entry)
    assert entry["hmac_key_length"] == 13
    expected_fp = hashlib.sha256(key).hexdigest()[:16]
    assert entry["hmac_key_fingerprint"] == expected_fp


def test_fingerprint_lossless_for_high_bit_bytes():
    """The whole point of the PR 0 _raw_pw_b64 retrofit: binary
    keys with 0x80+ bytes survive JSON round-trip losslessly, so
    the fingerprint computed from _raw_pw_b64 is the real one
    (not the latin-1 'password' str re-encoded)."""
    key = b"\x00\x80\xff\xaa" * 8  # 32-byte binary key
    entry = {
        "ident": "/SMD/HMAC_SECRET",
        "password": key.decode("latin-1"),
        "_raw_pw_b64": base64.b64encode(key).decode("ascii"),
        "password_len": len(key),
    }
    sapmap_secstore.categorise_entry(entry)
    assert entry["hmac_key_length"] == 32
    expected_fp = hashlib.sha256(key).hexdigest()[:16]
    assert entry["hmac_key_fingerprint"] == expected_fp


def test_pre_pr0_state_file_without_raw_pw_b64_handled_gracefully():
    """Old state file (pre-PR-0) has no _raw_pw_b64 — categoriser
    must not crash; fingerprint field is empty + length comes from
    the latin-1 password str as a weaker fallback."""
    entry = {
        "ident": "/HMAC_INDEP/OLD_KEY",
        "password": "legacy_password",
        # No _raw_pw_b64
        "password_len": 15,
    }
    sapmap_secstore.categorise_entry(entry)
    assert entry["category"] == "hmac"
    assert entry["hmac_key_fingerprint"] == ""
    assert entry["hmac_key_length"] == 15


# ======================================================================
# ATT&CK + remediation
# ======================================================================

def test_capability_registered():
    assert "creds.hmac_signing_key" in CAPABILITY_MAP


def test_techniques_resolve():
    assert set(techniques_for("creds.hmac_signing_key")) == {
        "T1555", "T1606"}


def test_remediation_entry_present():
    import sapmap_remediation as rm
    assert "creds.hmac_signing_key" in rm.CATALOG


# ======================================================================
# Finding emission
# ======================================================================

def test_hmac_finding_emitted():
    state = SAPMAPState()
    node = SAPNode(sid="PRD", hostname="prd", ip="192.0.2.10")
    state.nodes["PRD"] = node
    clear_findings()

    keyA = b"A" * 32
    keyB = b"B" * 16
    sapmap_secstore.integrate_results(node, state, [
        {"ident": "/SMD/HMAC_SECRET",
         "password": keyA.decode("latin-1"),
         "_raw_pw_b64": base64.b64encode(keyA).decode("ascii"),
         "password_len": 32, "error": None},
        {"ident": "/ZSEC/HMAC_CUSTOM",
         "password": keyB.decode("latin-1"),
         "_raw_pw_b64": base64.b64encode(keyB).decode("ascii"),
         "password_len": 16, "error": None},
    ])
    hf = [f for f in snapshot()
          if (f.get("ref") or "") == "hmac.signing_key_recovered"]
    assert len(hf) == 1
    assert hf[0]["severity"].upper() == "MEDIUM"
    assert "T1606" in (hf[0].get("attack_techniques") or [])
    meta = hf[0].get("meta") or {}
    assert sorted(meta.get("hmac_namespaces") or []) == ["SMD", "ZSEC"]
    assert meta.get("total_bytes") == 48


def test_hmac_finding_message_never_leaks_raw_key(capsys):
    """The MEDIUM finding message + the console print must NEVER
    contain the raw key bytes (even latin-1 decoded).  Fingerprint
    + length + namespace is the safe-to-echo surface."""
    state = SAPMAPState()
    node = SAPNode(sid="PRD", hostname="prd", ip="192.0.2.10")
    state.nodes["PRD"] = node
    clear_findings()

    secret_marker = "SIGNING_KEY_SHOULD_NOT_LEAK_ANYWHERE_SECRET123"
    secret = secret_marker.encode("ascii")
    sapmap_secstore.integrate_results(node, state, [
        {"ident": "/HMAC_INDEP/MY_KEY",
         "password": secret.decode("latin-1"),
         "_raw_pw_b64": base64.b64encode(secret).decode("ascii"),
         "password_len": len(secret), "error": None},
    ])
    captured = capsys.readouterr()

    hf = [f for f in snapshot()
          if (f.get("ref") or "") == "hmac.signing_key_recovered"][0]
    import json as _json
    assert secret_marker not in hf["msg"]
    assert secret_marker not in _json.dumps(hf.get("meta") or {})
    assert secret_marker not in captured.out
    assert secret_marker not in captured.err


# ======================================================================
# GUI panel — fingerprint-only invariant
# ======================================================================

def test_gui_renders_hmac_fingerprint_but_never_raw_key():
    """The HMAC enrichment subtitle must render hmac_key_fingerprint
    (safe) but NEVER the raw key (``pwd`` / ``e.password``).  The
    existing reveal-on-click still works for operators who want
    the raw bytes — the ENRICHMENT subtitle must not leak them
    into a screenshot / Slack / report path."""
    html_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "modules", "core", "sapmap_html.py")
    src = open(html_path).read()

    # Find the HMAC enrichment branch (between the sentinel comment
    # and the next ``if (cat === ...`` branch).
    hmac_start = src.index("PR 5 — HMAC signing-key enrichment")
    hmac_end = src.index("Issue #21 PR 4 — SOAP consumer", hmac_start)
    hmac_section = src[hmac_start:hmac_end]

    # Fingerprint is rendered
    assert "hmac_key_fingerprint" in hmac_section
    assert "sha256(key)[0:16]" in hmac_section
    # Length + namespace + hint are rendered
    assert "hmac_key_length" in hmac_section
    assert "hmac_namespace" in hmac_section
    # CRITICAL: raw-key-related JS variable 'pwd' / 'e.password' must
    # NOT appear in the enrichment branch itself (reveal-on-click
    # lives in the SHARED masked/plain spans below, after the
    # enrichment).
    assert "pwd" not in hmac_section
    assert "e.password" not in hmac_section


# ======================================================================
# No in-SAPMAP forger route (deferred scope)
# ======================================================================

def test_no_forge_hmac_url_route_exists():
    """Plan deferred the in-SAPMAP HMAC URL-forger GUI modal.
    Pin that no such route landed accidentally.  When the follow-
    up PR lands, update this test to the WRITE_ROUTES membership
    pattern used by graph_token_verify + soap_consumer_probe."""
    import sapmap_gui
    for route_candidate in ("/api/node/<sid>/forge_hmac_url",
                            "/api/node/<sid>/hmac_forge_url",
                            "/api/node/<sid>/hmac_sign_url"):
        assert route_candidate not in sapmap_gui.WRITE_ROUTES, (
            f"forger route {route_candidate} landed unexpectedly; "
            f"the plan explicitly defers the GUI forger until "
            f"operators report real-world URL-shape templates")
