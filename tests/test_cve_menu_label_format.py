#!/usr/bin/env python3
"""Regression: vuln-check menu items render the CVE number at the START of
the label, em-dash separated — never in the middle or wrapped in brackets.

Operator preference: the per-node Scanning context menu, the exploitation
menu, the "Check All" bulk menus and the "Scan for All Vulnerabilities"
modal all lead with the CVE.  Canonical form::

    CVE-XXXX-NNNNN — <action / description>

with the CVE as the first token (after the leading icon glyph).  These
tests pin that so a newly added vuln item can't reintroduce the drift.
"""
from __future__ import annotations

import re

import pytest

import sapmap_html


# CVE as the leading token, followed by an em-dash separator.
_CVE_AT_START = re.compile(r"^CVE-\d{4}-\d{3,}\s*—")
_ANY_CVE = re.compile(r"CVE-\d{4}-\d{3,}")

# Per-node Scanning context-menu actions whose label carries a CVE.
_PER_NODE_CVE_ACTIONS = [
    "check_ms",            # CVE-2020-6207 — Check MS Betrusted (10KBlaze)
    "check_cve_58240",     # CVE-2026-58240 — Check MS ASCS_GW rogue reg.
    "check_cve_31324",     # CVE-2025-31324 — Check Java VisualComposer
    "check_cve_42884",     # CVE-2025-42884 — Check Java EP PCM JNDI inj.
    "check_cve_6287",      # CVE-2020-6287 — Check RECON
    "check_cve_22536",     # CVE-2022-22536 — Check ICMAD smuggle
    "check_ms_info_leak",  # CVE-2026-120179 — Check MS Info Disclosure
]

# Exploitation context-menu actions whose label carries a CVE.
_EXPLOIT_CVE_ACTIONS = [
    "exploit_cve_58240_register",  # CVE-2026-58240 — Register Rogue ASCS Gateway
    "exploit_cve_31324_drop",      # CVE-2025-31324 — Drop JSP Webshell
    "exploit_cve_42884_drop",      # CVE-2025-42884 — Drop JSP Webshell
    "icmad_acl_bypass",            # CVE-2022-22536 — ICMAD ACL Bypass Sweep
]

# "Scan for All Vulnerabilities" modal checkbox ids whose label carries a CVE.
_MODAL_CVE_VSEL = [
    "vsel-ms",          # CVE-2020-6207 — MS Betrusted (every SAP)
    "vsel-cve-31324",   # CVE-2025-31324 — VisualComposer JSP unauth
    "vsel-cve-42884",   # CVE-2025-42884 — Enterprise Portal PCM JNDI inj.
    "vsel-cve-6287",    # CVE-2020-6287 — RECON
    "vsel-cve-22536",   # CVE-2022-22536 — ICMAD smuggle
    "vsel-cve-58240",   # CVE-2026-58240 — MS ASCS_GW rogue registration
    "vsel-ms-info",     # CVE-2026-120179 — MS text/dump Info Disclosure
]

# AutoPwn config-panel checkbox ids whose label carries a CVE.
_AUTOPWN_CVE_IDS = [
    "apwn-scan-31324",  # CVE-2025-31324 — VisualComposer RCE
    "apwn-scan-42884",  # CVE-2025-42884 — EP PCM JNDI inj. (Note 3660969)
    "apwn-scan-recon",  # CVE-2020-6287 — RECON
    "apwn-det-icmad",   # CVE-2022-22536 — ICMAD
]


def _html():
    return sapmap_html.get_html()


def _strip_glyph(s):
    """Drop the leading icon HTML-entity glyph(s) + whitespace."""
    return re.sub(r"^\s*(?:&#\d+;\s*)+", "", s).strip()


def _label_for_action(html, action):
    m = re.search(
        r'data-action="' + re.escape(action) + r'"[^>]*>(.*?)</div>',
        html, re.DOTALL)
    assert m, f"menu item data-action={action!r} not found in rendered HTML"
    return _strip_glyph(m.group(1))


def _modal_label_for(html, vsel_id):
    m = re.search(
        r'id="' + re.escape(vsel_id) + r'"[^>]*>\s*(.*?)</label>',
        html, re.DOTALL)
    assert m, f"scan-all modal checkbox id={vsel_id!r} not found in rendered HTML"
    return _strip_glyph(m.group(1))


def _bulk_cve_labels(html):
    """Inner labels of every "Check All" bulk entry (toolbar dropdown +
    canvas right-click) whose label names a CVE."""
    labels = []
    for m in re.finditer(
            r'(?:data-action="map_check_all_[^"]+"'
            r'|onclick="checkAll[A-Za-z0-9]+\(\)")[^>]*>(.*?)</div>',
            html, re.DOTALL):
        inner = _strip_glyph(m.group(1))
        if _ANY_CVE.search(inner):
            labels.append(inner)
    return labels


def _assert_cve_at_start(label):
    assert _CVE_AT_START.match(label), (
        f"label must start with 'CVE-XXXX — ': {label!r}")
    tail = _CVE_AT_START.sub("", label, count=1)
    assert not _ANY_CVE.search(tail), (
        f"a CVE appears after the leading token: {label!r}")
    assert "(CVE-" not in label, (
        f"the CVE must not be wrapped in brackets: {label!r}")


@pytest.mark.parametrize("action", _PER_NODE_CVE_ACTIONS)
def test_per_node_cve_label_starts_with_cve(action):
    """Each per-node Scanning menu item starts with ``CVE-XXXX-NNNNN —``."""
    _assert_cve_at_start(_label_for_action(_html(), action))


@pytest.mark.parametrize("action", _EXPLOIT_CVE_ACTIONS)
def test_exploit_cve_label_starts_with_cve(action):
    """Each exploitation menu item that names a CVE leads with it."""
    _assert_cve_at_start(_label_for_action(_html(), action))


@pytest.mark.parametrize("vsel_id", _MODAL_CVE_VSEL)
def test_scan_all_modal_cve_label_starts_with_cve(vsel_id):
    """Each "Scan for All Vulnerabilities" modal checkbox that names a CVE
    leads with it (the eligibility tag stays a trailing parenthetical)."""
    _assert_cve_at_start(_modal_label_for(_html(), vsel_id))


@pytest.mark.parametrize("vsel_id", _AUTOPWN_CVE_IDS)
def test_autopwn_panel_cve_label_starts_with_cve(vsel_id):
    """Each AutoPwn config-panel checkbox that names a CVE leads with it."""
    _assert_cve_at_start(_modal_label_for(_html(), vsel_id))


def test_check_all_bulk_cve_labels_start_with_cve():
    """Every "Check All <vuln>" bulk-menu entry that names a CVE leads
    with it (toolbar dropdown + canvas right-click)."""
    labels = _bulk_cve_labels(_html())
    assert len(labels) >= 6, (
        f"expected to find the bulk CVE items, got: {labels}")
    for label in labels:
        _assert_cve_at_start(label)
