"""Issue #21 PR 1 — SMTP detection-only wiring.

Pins the MEDIUM ``smtp.credential_recovered`` finding emission,
ATT&CK capability resolution (``creds.smtp_outbound`` →
T1555/T1114/T1534), Markdown + HTML report sub-sections, and the
GUI detail-panel badge subtitle.

Ships NO probe — issue text pins SMTP as "mostly defensive info"
and an AUTH LOGIN probe against O365/Google Workspace/Exchange is a
classic IR trigger.  The invariant "no outbound socket to SMTP
hosts" is pinned by a static source-scan below.
"""
from __future__ import annotations

import os
import re
import sys

import pytest

from sapmap_models import SAPMAPState, SAPNode
import sapmap_secstore
from sapmap_attack import techniques_for, CAPABILITY_MAP
from sapmap_findings import SEVERITIES, snapshot, clear as clear_findings


def get_findings_for(node_sid: str) -> list:
    """Filter the global findings snapshot by node_sid."""
    return [f for f in snapshot() if (f.get("node") or "") == node_sid]


# ============================================================
# Fixture: a node with SMTP-category secstore entries
# ============================================================

@pytest.fixture
def node_with_smtp_creds():
    state = SAPMAPState()
    node = SAPNode(
        sid="PRD", hostname="prd.example.com", ip="192.0.2.10")
    state.nodes["PRD"] = node
    entries = [
        {"ident": "BC_SX_SMTP",
         "password": "RelaySecret!",
         "password_len": 12,
         "error": None},
        {"ident": "BC_SX_SMTP_PROD01",
         "password": "NodeSecret!",
         "password_len": 11,
         "error": None},
        {"ident": "/BC/XOAUTH2/O365_GRAPH/SECRET_01",
         "password": "eyJbearertoken.AAA.BBB",
         "password_len": 22,
         "error": None},
        # Non-SMTP entry — must NOT trigger the SMTP finding path.
        {"ident": "/RFC/DEST@TGT",
         "password": "rfcpw",
         "password_len": 5,
         "error": None},
    ]
    clear_findings()
    return state, node, entries


# ============================================================
# ATT&CK + capability wiring
# ============================================================

def test_creds_smtp_outbound_capability_registered():
    """The new capability key is in CAPABILITY_MAP so emit_finding
    can resolve it to T-IDs + compliance frameworks."""
    assert "creds.smtp_outbound" in CAPABILITY_MAP, (
        "creds.smtp_outbound missing from CAPABILITY_MAP — "
        "the emit_finding call in sapmap_secstore.integrate_results "
        "will not resolve T1555/T1114/T1534")


def test_creds_smtp_outbound_resolves_to_expected_techniques():
    """Issue #21 PR 1 design: T1555 (password store), T1114 (email
    collection), T1534 (internal spearphishing).  Pinned as the
    minimum set — operators flipping through the engagement report
    see 'why does the recovered SMTP creds matter?' from the T-IDs."""
    tids = set(techniques_for("creds.smtp_outbound"))
    assert tids == {"T1555", "T1114", "T1534"}, (
        f"creds.smtp_outbound techniques changed from "
        f"{{T1555, T1114, T1534}} to {tids} — if this is a scope "
        f"change (added T1110.001 for AUTH probe?), update the issue "
        f"#21 PR 1 plan + report sub-section wording")


# ============================================================
# Finding emission (unit)
# ============================================================

def test_integrate_results_emits_smtp_medium_finding(node_with_smtp_creds):
    state, node, entries = node_with_smtp_creds
    sapmap_secstore.integrate_results(node, state, entries)

    smtp_findings = [
        f for f in get_findings_for("PRD")
        if (f.get("ref") or "") == "smtp.credential_recovered"
    ]
    assert len(smtp_findings) == 1, (
        f"expected exactly 1 smtp.credential_recovered finding on "
        f"PRD, got {len(smtp_findings)}: {smtp_findings}")

    f = smtp_findings[0]
    assert f["severity"].upper() == "MEDIUM", (
        f"smtp finding severity should be MEDIUM (defensive-info "
        f"scope), got {f['severity']!r}")

    # T-IDs resolved by emit_finding — pins the ATT&CK roundtrip.
    tids = set(f.get("attack_techniques") or [])
    assert {"T1555", "T1114", "T1534"}.issubset(tids), (
        f"ATT&CK tags on the finding record missing — got {tids}")

    # Meta carries OAuth2 vs AUTH LOGIN counts for the report.
    meta = f.get("meta") or {}
    assert meta.get("n_auth_login") == 2, meta
    assert meta.get("n_oauth2") == 1, meta
    assert "<default>" in (meta.get("smtp_nodes") or [])
    assert "PROD01" in (meta.get("smtp_nodes") or [])


def test_integrate_results_emits_nothing_when_no_smtp_entries():
    """A node with only RFC entries must NOT emit an SMTP finding —
    the new block gates on ``category == 'smtp' and password``."""
    state = SAPMAPState()
    node = SAPNode(sid="DEV", hostname="dev", ip="192.0.2.11")
    state.nodes["DEV"] = node
    clear_findings()

    sapmap_secstore.integrate_results(node, state, [
        {"ident": "/RFC/USER@PRD",
         "password": "pw",
         "password_len": 2,
         "error": None},
    ])
    smtp_findings = [
        f for f in get_findings_for("DEV")
        if (f.get("ref") or "") == "smtp.credential_recovered"
    ]
    assert smtp_findings == [], (
        "SMTP finding emitted despite no smtp-category entries present")


def test_integrate_results_skips_smtp_entries_with_no_password():
    """Decrypt-failed SMTP rows (password=None) must NOT fire the
    finding — the credential is not actually recovered."""
    state = SAPMAPState()
    node = SAPNode(sid="QAS", hostname="qas", ip="192.0.2.12")
    state.nodes["QAS"] = node
    clear_findings()

    sapmap_secstore.integrate_results(node, state, [
        {"ident": "BC_SX_SMTP",
         "password": None,  # decrypt failed
         "password_len": 0,
         "error": "decrypt failed"},
    ])
    smtp_findings = [
        f for f in get_findings_for("QAS")
        if (f.get("ref") or "") == "smtp.credential_recovered"
    ]
    assert smtp_findings == [], (
        "SMTP finding emitted on a decrypt-failed entry with no "
        "recovered password")


# ============================================================
# NO-PROBE invariant — defensive-info scope
# ============================================================

def test_no_outbound_smtp_probe_added_to_secstore_module():
    """Hard pin on the PR 1 scope decision: no AUTH LOGIN probe,
    no EHLO fingerprint, no socket connection to SMTP hosts of any
    kind.  If a later PR adds those, the item moves out of
    'defensive-only' and needs a different scope review (issue #21
    plan explicitly drops the probe).

    Scan the secstore module source for red-flag patterns.  A false
    positive here (e.g. a comment mentioning 'AUTH LOGIN') is
    cheap to fix — a silent probe is not.
    """
    path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "modules", "data_extraction", "sapmap_secstore.py")
    src = open(path).read()

    # These must NOT appear anywhere outside a comment line.  The
    # cheap check strips comments then substring-greps.
    stripped = "\n".join(
        line for line in src.splitlines()
        if not line.lstrip().startswith("#")
    )

    forbidden = [
        "smtplib",
        "SMTP(",
        "starttls(",
        "AUTH LOGIN",
        "AUTH PLAIN",
        "EHLO",
    ]
    for pat in forbidden:
        assert pat not in stripped, (
            f"forbidden SMTP-probe token {pat!r} found in "
            f"sapmap_secstore.py source outside comments — the PR 1 "
            f"scope explicitly dropped the probe; if adding one, "
            f"that is a new PR + plan review, not a line here")


# ============================================================
# Markdown report sub-section
# ============================================================

def test_markdown_report_renders_smtp_subsection(node_with_smtp_creds):
    state, node, entries = node_with_smtp_creds
    # integrate_results writes to node.secstore_entries
    sapmap_secstore.integrate_results(node, state, entries)

    from sapmap_report import _secstore_section
    lines = _secstore_section(state)
    joined = "\n".join(lines)

    assert "SMTP outbound-mail credentials" in joined, (
        "Markdown report missing dedicated SMTP sub-section")
    # ATT&CK references
    assert "T1534" in joined
    assert "T1114" in joined
    # OAuth2 bearer vs AUTH LOGIN differentiation surfaces
    assert "OAuth2 bearer" in joined
    assert "AUTH LOGIN password" in joined
    # And the no-probe disclosure is explicit (so the engagement
    # team doesn't ask "did SAPMAP already try these creds?")
    assert "No AUTH LOGIN probe was fired" in joined


# ============================================================
# HTML report sub-section
# ============================================================

def test_html_report_renders_smtp_subsection(node_with_smtp_creds):
    state, node, entries = node_with_smtp_creds
    sapmap_secstore.integrate_results(node, state, entries)

    from sapmap_report import _html_secstore_section
    html = _html_secstore_section(state)

    assert "SMTP outbound-mail credentials" in html
    assert "T1534" in html
    assert "T1114" in html
    # OAuth2 bearer rendered as the yellow 'badge-mid' badge
    assert "badge-mid" in html and "OAuth2 bearer" in html
    # AUTH LOGIN rendered as the red 'badge-bad' badge
    assert "badge-bad" in html and "AUTH LOGIN" in html


# ============================================================
# GUI detail-panel badge wiring
# ============================================================

def test_gui_renders_smtp_node_id_and_attack_footer():
    """The SecStore detail panel must show (a) the SCOT node id
    when present, (b) the credential kind (AUTH LOGIN vs OAuth2
    bearer), and (c) the ATT&CK T1534 / T1114 footer so operators
    see the capability at a glance."""
    html_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "modules", "core", "sapmap_html.py")
    src = open(html_path).read()

    assert "smtp_node_id" in src, (
        "smtp_node_id not referenced in GUI rendering — the SCOT "
        "node id enrichment is missing from the SecStore panel")
    assert "smtp_is_oauth" in src, (
        "smtp_is_oauth flag not read by the GUI — OAuth2 vs AUTH "
        "LOGIN differentiation is missing from the panel")
    assert "T1534" in src and "T1114" in src, (
        "SMTP ATT&CK footer missing from GUI — operators lose the "
        "capability-at-a-glance signal")
