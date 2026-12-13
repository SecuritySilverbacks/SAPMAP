"""CVE-2026-120179 (SAP Note 3830809) surfacing regressions.

Operator-reported: the Message Server text/dump information disclosure
(menu: Scanning -> "Check MS Info Disclosure (text/dump ACL)") is now
tracked by SAP as CVE-2026-120179 / SAP Note 3830809.  The CVE must be
visible on the operator-facing menu/labels and the note must appear in
the remediation documentation, so an operator can cross-reference the
finding without digging.

These pins guard against a future refactor silently dropping either the
CVE from the menu labels or the note from the remediation catalogue.
"""
from __future__ import annotations

import pathlib

import modules  # noqa: F401  (path registration)

CVE = "CVE-2026-120179"
NOTE = "3830809"

_REPO = pathlib.Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Operator-facing menu / labels carry the CVE
# ---------------------------------------------------------------------------

def test_per_node_scan_menu_item_carries_cve():
    """The per-node Scanning -> Check MS Info Disclosure context-menu
    item must show CVE-2026-120179 so the operator recognises the
    official CVE at the point of action."""
    import sapmap_html
    html = sapmap_html.get_html()
    assert (f"{CVE} — Check MS Info Disclosure (text/dump ACL)"
            in html), "per-node MS Info Disclosure menu item lost the CVE"


def test_check_all_menu_item_carries_cve():
    """The landscape-wide 'Check All MS Info Disclosure' launcher must
    carry the CVE too (parity with the per-node item)."""
    import sapmap_html
    html = sapmap_html.get_html()
    assert (f"{CVE} — Check All MS Info Disclosure (text/dump ACL)"
            in html), "Check All MS Info Disclosure launcher lost the CVE"


def test_scan_all_vulns_modal_checkbox_carries_cve():
    """The 'Scan for All Vulnerabilities' modal checkbox for the MS
    text/dump leak must name the CVE, matching its sibling CVE rows."""
    import sapmap_html
    html = sapmap_html.get_html()
    assert (f"{CVE} — MS text/dump Info Disclosure (ABAP / dual-stack / WD)"
            in html), (
        "scan-all-vulns modal MS-info checkbox lost the CVE")


def test_node_detail_panel_header_carries_cve():
    """The vulnerable-node detail panel header must name the CVE so the
    result view and the menu stay consistent."""
    import sapmap_html
    html = sapmap_html.get_html()
    assert (f"{CVE} — MS Info Disclosure (Vulnerable" in html), (
        "MS Info Disclosure detail-panel header lost the CVE")


# ---------------------------------------------------------------------------
# Documentation carries the SAP note number
# ---------------------------------------------------------------------------

def test_remediation_entry_documents_the_note_and_cve():
    """The recon.ms_info_disclosure remediation entry must cite SAP Note
    3830809 (CVE-2026-120179) alongside the ACL-config notes, so the
    engagement report hands the operator the authoritative reference."""
    import sapmap_remediation as rm
    r = rm.CATALOG["recon.ms_info_disclosure"]
    assert CVE in r.fix_summary, "fix_summary must name the CVE"
    flat = " ".join(str(ref) for ref in r.refs)
    assert NOTE in flat, "remediation refs must include SAP Note 3830809"
    assert CVE in flat, "remediation refs must name the CVE"
    # The pre-existing ACL-config notes stay as the fix mechanism.
    assert "1421005" in flat and "2696233" in flat, (
        "ACL-config notes must remain in the refs")


def test_scanner_finding_name_carries_cve():
    """The emitted Finding title must carry the CVE so it shows in the
    findings panel / report tally, not just in the menu."""
    src = (_REPO / "modules" / "discovery"
           / "sapmap_scanner.py").read_text(encoding="utf-8")
    assert (f"Message Server HTTP text/dump Info Disclosure ({CVE})"
            in src), "scanner MS-info Finding name lost the CVE"
