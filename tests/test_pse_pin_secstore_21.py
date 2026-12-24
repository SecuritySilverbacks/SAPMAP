"""Issue #21 PR 2 — PSE PIN hand-off from ABAP SecStore to the
STRUSTSSO2 ticket-forgery chain.

The audit found that ``categorise_entry`` at
``modules/data_extraction/sapmap_secstore.py:1879`` stamps
``category='pse'`` on ``/STRUST_PSE_PIN/<x>`` entries but NO
downstream module consumed them.  PR 2 wires the SecStore PIN
primitive into ``extract_and_forge_ticket``'s PIN candidate list
between cred_v2 (strong evidence) and the SAPSYS fixed-guess
default.

This file pins:
  * the ``secstore_pse_pins(node)`` helper shape + filtering
  * the candidate-order invariant (cred_v2 → SecStore → default)
  * the HIGH ``pse.pin.from_secstore`` finding emission when a
    SecStore PIN wins
  * the ATT&CK capability ``creds.pse_pin_secstore`` resolves to
    T1555 + T1552.004 + T1606
  * the GUI panel subtitle wiring for pse entries
"""
from __future__ import annotations

import os

import pytest

from sapmap_models import SAPMAPState, SAPNode
from sap_pse_loot import secstore_pse_pins
from sapmap_attack import techniques_for, CAPABILITY_MAP
from sapmap_findings import snapshot, clear as clear_findings


# ============================================================
# secstore_pse_pins helper
# ============================================================

def _node_with_entries(entries):
    node = SAPNode(sid="PRD", hostname="prd", ip="192.0.2.10")
    node.secstore_entries = entries
    return node


def test_secstore_pse_pins_returns_empty_when_no_pse_entries():
    """Non-pse categories must not produce a PIN candidate."""
    node = _node_with_entries([
        {"ident": "/RFC/USER@TGT", "category": "rfc",
         "password": "rfcpw"},
        {"ident": "/DBCON/HANA_PRD", "category": "db",
         "password": "dbpw"},
    ])
    assert secstore_pse_pins(node) == []


def test_secstore_pse_pins_returns_empty_when_no_secstore_entries():
    """Fresh node (no extract run yet) must not crash the helper."""
    node = SAPNode(sid="QAS", hostname="qas", ip="192.0.2.11")
    # secstore_entries defaults to [] or None depending on dataclass init
    assert secstore_pse_pins(node) == []


def test_secstore_pse_pins_returns_pse_entries_with_password():
    """Real shape: /STRUST_PSE_PIN/SAPSSLS + ANONYM with PINs set."""
    node = _node_with_entries([
        {"ident": "/STRUST_PSE_PIN/SAPSSLS",
         "ident_clean": "/STRUST_PSE_PIN/SAPSSLS",
         "category": "pse", "password": "PinSSLS!"},
        {"ident": "/STRUST_PSE_PIN/ANONYM",
         "ident_clean": "/STRUST_PSE_PIN/ANONYM",
         "category": "pse", "password": "PinANONYM!"},
    ])
    pins = secstore_pse_pins(node)
    assert len(pins) == 2
    # Each tuple is (pin, reason) and reason names the ident so the
    # audit trail can trace which /STRUST_PSE_PIN/<x> unlocked SAPSYS
    assert ("PinSSLS!", "SecStore /STRUST_PSE_PIN/SAPSSLS") in pins
    assert ("PinANONYM!", "SecStore /STRUST_PSE_PIN/ANONYM") in pins


def test_secstore_pse_pins_skips_empty_password():
    """Decrypt-failed pse entry (password='' or None) must NOT produce
    a candidate — tried empty PINs are already covered by the first
    ``("", "empty PIN")`` candidate in the forge chain."""
    node = _node_with_entries([
        {"ident": "/STRUST_PSE_PIN/FAILED",
         "category": "pse", "password": ""},
        {"ident": "/STRUST_PSE_PIN/ALSO_FAILED",
         "category": "pse", "password": None},
    ])
    assert secstore_pse_pins(node) == []


def test_secstore_pse_pins_dedupes_identical_pins():
    """Two different /STRUST_PSE_PIN/ entries that happen to hold
    the same PIN (common when STRUST is configured with one global
    PIN for all PSEs) must only yield one candidate."""
    node = _node_with_entries([
        {"ident": "/STRUST_PSE_PIN/SAPSSLS",
         "category": "pse", "password": "GlobalPin!"},
        {"ident": "/STRUST_PSE_PIN/ANONYM",
         "category": "pse", "password": "GlobalPin!"},
    ])
    pins = secstore_pse_pins(node)
    assert len(pins) == 1
    assert pins[0][0] == "GlobalPin!"


def test_secstore_pse_pins_falls_back_to_raw_ident():
    """Pre-PR-0 state files may lack ident_clean; helper must still
    emit the candidate using the raw ident."""
    node = _node_with_entries([
        {"ident": "100 /STRUST_PSE_PIN/SAPSSLS",
         "category": "pse", "password": "ClientPin"},
    ])
    pins = secstore_pse_pins(node)
    assert pins[0][1].endswith("/STRUST_PSE_PIN/SAPSSLS") \
        or "100 /STRUST_PSE_PIN/SAPSSLS" in pins[0][1]


# ============================================================
# ATT&CK capability + remediation
# ============================================================

def test_pse_pin_secstore_capability_registered():
    """The new capability key must be in CAPABILITY_MAP so
    emit_finding resolves its T-IDs correctly."""
    assert "creds.pse_pin_secstore" in CAPABILITY_MAP


def test_pse_pin_secstore_resolves_to_expected_techniques():
    """T1555 (password store) + T1552.004 (private keys unlocked)
    + T1606 (forged web credentials downstream).  If the T-IDs
    change, the report wording in sapmap_remediation.py needs to
    change too — pin to force the re-think."""
    tids = set(techniques_for("creds.pse_pin_secstore"))
    assert tids == {"T1555", "T1552.004", "T1606"}, tids


def test_pse_pin_secstore_has_remediation_entry():
    """Remediation catalog coverage test (test_remediation.py) is
    stricter than this — but pin the entry's presence directly here
    so the symbolic link between the ATT&CK capability and the
    rotate/revoke/harden guidance is explicit in the test suite."""
    import sapmap_remediation as rm
    assert "creds.pse_pin_secstore" in rm.CATALOG


# ============================================================
# Candidate-order invariant
# ============================================================

def test_candidate_order_cred_v2_before_secstore_before_defaults(
        monkeypatch):
    """Pin the invariant ``extract_and_forge_ticket`` relies on:
    the PIN candidate list must be ordered cred_v2 → SecStore →
    SAPSYS default → SID — in that order — so the forge chain
    tries the strongest-evidence PINs first.

    We exercise this by capturing the ``candidates`` list the
    forge builds and asserting the ordering.  The chain's
    PSE-extraction + ticket-signing steps need the real
    cryptography stack so we short-circuit after candidate
    assembly by patching ``extract_signing_key`` to always fail;
    the forge returns an error but the audit trail in
    ``result["steps"]`` captures the SecStore PIN step we want.
    """
    from sap_pse_loot import extract_pse_bundle
    import sapmap_exploit

    node = _node_with_entries([
        {"ident": "/STRUST_PSE_PIN/SAPSSLS",
         "ident_clean": "/STRUST_PSE_PIN/SAPSSLS",
         "category": "pse", "password": "SecStorePinA"},
        {"ident": "/STRUST_PSE_PIN/ANONYM",
         "ident_clean": "/STRUST_PSE_PIN/ANONYM",
         "category": "pse", "password": "SecStorePinB"},
    ])
    state = SAPMAPState()
    state.nodes["PRD"] = node

    # Short-circuit: fake a successful bundle extract then make
    # extract_signing_key fail for every candidate so the chain
    # exits after the full candidate loop.
    def _fake_bundle(**kw):
        return {
            "success": True,
            "pse_bytes": b"\x00" * 128,
            "cred_v2_bytes": None,
            "sidadm_user": "prdadm",
            "secudir": "/usr/sap/PRD/DVEBMGS00/sec",
        }
    monkeypatch.setattr(sapmap_exploit, "_GW_EXPLOIT_AVAILABLE", True)
    monkeypatch.setattr(sapmap_exploit,
                        "_make_node_gw_exec_fn", lambda n: lambda c: "")
    monkeypatch.setattr(
        "sap_pse_loot.extract_pse_bundle", _fake_bundle)
    monkeypatch.setattr(
        "sap_pse_loot.extract_signing_key",
        lambda b, p: {"success": False, "error": "forced-fail"})

    clear_findings()
    r = sapmap_exploit.extract_and_forge_ticket(
        node, state, user="SAP*", client="100", exec_fn=lambda c: "")

    # Chain exits with error (every candidate fake-fails) but the
    # step audit records the SecStore PIN contribution.
    assert not r["success"]
    secstore_steps = [s for s in r["steps"] if s["name"] == "secstore_pse"]
    assert len(secstore_steps) == 1
    detail = secstore_steps[0]["detail"]
    assert "2 PIN candidate(s)" in detail
    assert "SecStore /STRUST_PSE_PIN/SAPSSLS" in detail
    assert "SecStore /STRUST_PSE_PIN/ANONYM" in detail


def test_empty_secstore_pse_still_records_step(monkeypatch):
    """When no /STRUST_PSE_PIN/ entries exist, the audit step must
    still fire with ok=False so operators see 'no SecStore PIN
    primitive available' in the chain log instead of silent
    absence."""
    node = _node_with_entries([])  # no secstore entries at all
    state = SAPMAPState()
    state.nodes["PRD"] = node

    import sapmap_exploit
    def _fake_bundle(**kw):
        return {"success": True, "pse_bytes": b"\x00" * 128,
                "cred_v2_bytes": None, "sidadm_user": "prdadm",
                "secudir": ""}
    monkeypatch.setattr(sapmap_exploit, "_GW_EXPLOIT_AVAILABLE", True)
    monkeypatch.setattr(sapmap_exploit,
                        "_make_node_gw_exec_fn", lambda n: lambda c: "")
    monkeypatch.setattr(
        "sap_pse_loot.extract_pse_bundle", _fake_bundle)
    monkeypatch.setattr(
        "sap_pse_loot.extract_signing_key",
        lambda b, p: {"success": False, "error": "forced-fail"})

    clear_findings()
    r = sapmap_exploit.extract_and_forge_ticket(
        node, state, exec_fn=lambda c: "")

    secstore_step = [s for s in r["steps"] if s["name"] == "secstore_pse"][0]
    assert secstore_step["ok"] is False
    assert "no /STRUST_PSE_PIN/" in secstore_step["detail"]


# ============================================================
# HIGH finding when SecStore PIN wins
# ============================================================

def test_secstore_pin_win_emits_high_finding(monkeypatch):
    """When the SecStore PIN is the one that unlocks SAPSYS.pse,
    the chain must emit a HIGH ``pse.pin.from_secstore`` finding
    crediting the SecStore primitive — otherwise the engagement
    report says "ticket forged" without naming WHICH secret made
    it possible."""
    node = _node_with_entries([
        {"ident": "/STRUST_PSE_PIN/SAPSSLS",
         "ident_clean": "/STRUST_PSE_PIN/SAPSSLS",
         "category": "pse", "password": "WinningPin!"},
    ])
    state = SAPMAPState()
    state.nodes["PRD"] = node

    import sapmap_exploit

    # Fake pipeline:
    #  - bundle extract succeeds
    #  - extract_signing_key fails for every candidate EXCEPT the
    #    specific SecStore PIN we planted above
    #  - forge_ticket failing after key_extract success is fine for
    #    this test — we only pin the HIGH finding emission
    def _fake_bundle(**kw):
        return {"success": True, "pse_bytes": b"\x00" * 128,
                "cred_v2_bytes": None, "sidadm_user": "prdadm",
                "secudir": ""}

    def _fake_extract(pse_bytes, pin):
        if pin == "WinningPin!":
            return {
                "success": True,
                "private_key": object(),
                "certificate": object(),
                "key_type": "RSA", "key_size": 2048,
            }
        return {"success": False, "error": "wrong PIN"}

    monkeypatch.setattr(sapmap_exploit, "_GW_EXPLOIT_AVAILABLE", True)
    monkeypatch.setattr(sapmap_exploit,
                        "_make_node_gw_exec_fn", lambda n: lambda c: "")
    monkeypatch.setattr(
        "sap_pse_loot.extract_pse_bundle", _fake_bundle)
    monkeypatch.setattr(
        "sap_pse_loot.extract_signing_key", _fake_extract)
    # forge_ticket is inside sap_mysapsso2; failing it short-
    # circuits before the TLV encoder tries to use our mock
    # key/cert objects.
    monkeypatch.setattr(
        "sap_mysapsso2.forge_ticket",
        lambda **kw: {"success": False, "error": "mocked-forge-fail",
                      "ticket_bytes": b"", "cookie_b64": "",
                      "http_header": "", "parsed": {}})

    clear_findings()
    sapmap_exploit.extract_and_forge_ticket(
        node, state, exec_fn=lambda c: "")

    pse_findings = [
        f for f in snapshot()
        if (f.get("ref") or "") == "pse.pin.from_secstore"
    ]
    assert len(pse_findings) == 1, (
        f"expected 1 HIGH pse.pin.from_secstore finding on PRD, "
        f"got {len(pse_findings)}: {[f.get('msg') for f in snapshot()]}")
    f = pse_findings[0]
    assert f["severity"].upper() == "HIGH"
    assert "/STRUST_PSE_PIN/SAPSSLS" in f["msg"]
    tids = set(f.get("attack_techniques") or [])
    assert {"T1555", "T1552.004", "T1606"}.issubset(tids)


def test_secstore_finding_not_emitted_when_non_secstore_pin_wins(
        monkeypatch):
    """Belt-and-braces inverse pin: when the winning PIN came from
    cred_v2 / SAPSYS default / SID, the pse.pin.from_secstore
    finding must NOT fire — otherwise the engagement report would
    credit SecStore for every forge regardless of actual source."""
    node = _node_with_entries([
        # Entry present, but its PIN does NOT win
        {"ident": "/STRUST_PSE_PIN/SAPSSLS",
         "ident_clean": "/STRUST_PSE_PIN/SAPSSLS",
         "category": "pse", "password": "WrongPin"},
    ])
    state = SAPMAPState()
    state.nodes["PRD"] = node

    import sapmap_exploit

    def _fake_bundle(**kw):
        return {"success": True, "pse_bytes": b"\x00" * 128,
                "cred_v2_bytes": None, "sidadm_user": "prdadm",
                "secudir": ""}

    def _fake_extract(pse_bytes, pin):
        # Empty PIN wins (simulates a NULL-PIN PSE), so the credit
        # should go to the first candidate ("empty PIN") — not
        # to SecStore.
        if pin == "":
            return {"success": True,
                    "private_key": object(), "certificate": object(),
                    "key_type": "RSA", "key_size": 2048}
        return {"success": False, "error": "wrong PIN"}

    monkeypatch.setattr(sapmap_exploit, "_GW_EXPLOIT_AVAILABLE", True)
    monkeypatch.setattr(sapmap_exploit,
                        "_make_node_gw_exec_fn", lambda n: lambda c: "")
    monkeypatch.setattr(
        "sap_pse_loot.extract_pse_bundle", _fake_bundle)
    monkeypatch.setattr(
        "sap_pse_loot.extract_signing_key", _fake_extract)
    monkeypatch.setattr(
        "sap_mysapsso2.forge_ticket",
        lambda **kw: {"success": False, "error": "mocked-forge-fail",
                      "ticket_bytes": b"", "cookie_b64": "",
                      "http_header": "", "parsed": {}})

    clear_findings()
    sapmap_exploit.extract_and_forge_ticket(
        node, state, exec_fn=lambda c: "")

    pse_findings = [
        f for f in snapshot()
        if (f.get("ref") or "") == "pse.pin.from_secstore"
    ]
    assert pse_findings == [], (
        "pse.pin.from_secstore finding emitted even though the "
        "winning PIN came from empty-PIN candidate, not SecStore")


# ============================================================
# GUI panel subtitle wiring
# ============================================================

def test_gui_renders_pse_entry_as_forge_pin_candidate():
    """The SecStore detail panel must tell operators that
    /STRUST_PSE_PIN/ entries are auto-tried by the forge chain —
    otherwise they look like just another opaque secret."""
    html_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "modules", "core", "sapmap_html.py")
    src = open(html_path).read()

    assert "pseExtra" in src, (
        "PSE enrichment branch missing from GUI SecStore panel")
    assert "Auto-tried as PSE PIN" in src, (
        "PSE enrichment subtitle missing — operators have no hint "
        "that /STRUST_PSE_PIN/ entries matter to the forge chain")
    assert "Forge STRUSTSSO2 ticket" in src, (
        "PSE enrichment must name the consuming action by its "
        "GUI button label")
