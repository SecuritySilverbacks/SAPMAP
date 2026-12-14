"""Regression guard — Scan All's betrusted check must print a verdict
banner for every outcome, not just VULNERABLE.

Lab bug surfaced on 2026-12-14: in a "scan all vulnerabilities" run,
``check_ms_betrusted`` was called from the vuln-sweep loop without the
post-call verdict print that the standalone ctx-menu handler does.
When the MS server replied non-vulnerable (common right after a prior
probe — the MS source-IP cache dedups), the operator saw the
``[*] <SID>: check_ms_betrusted`` header and then the next check's
header, with NO verdict text in between.  Standalone check 10s earlier
on the same box had printed ``VULNERABLE — betrusted attack possible!``
because its handler mirrors ``not_found / VULNERABLE / TLS /
ACL-protected`` after the call.  The two call sites were out of sync —
Scan All had to be made as loud as the standalone action.

This test pins the fix at the source level — the 4-branch verdict
block must live inside the Scan All loop's ``check_ms_betrusted``
branch.  A future refactor that removes any branch (or moves the
``found = ...`` capture) breaks this test.
"""
from __future__ import annotations

from pathlib import Path

_GUI_PATH = Path(__file__).resolve().parent.parent / "modules" / "core" / "sapmap_gui.py"


def _scan_all_betrusted_block() -> str:
    """Return the slice of sapmap_gui.py between the Scan All betrusted
    header and the next check's section comment, so assertions only
    match text in THIS branch (not the standalone handler's twin)."""
    src = _GUI_PATH.read_text()
    anchor = 'print(f"[*] {node.sid}: check_ms_betrusted")'
    start = src.index(anchor)
    # Next numbered check in the sweep is "# 3. CVE-2025-31324"
    end = src.index("# 3. CVE-2025-31324", start)
    return src[start:end]


def test_scan_all_betrusted_captures_found_return():
    """The scanner call must capture ``found`` so the verdict branch
    can key on it — a bare ``sapmap_scanner.check_ms_betrusted(node)``
    is the pre-fix shape and leaves the verdict block unreachable."""
    block = _scan_all_betrusted_block()
    assert "found = sapmap_scanner.check_ms_betrusted(node)" in block


def test_scan_all_betrusted_prints_not_found_verdict():
    """The silent-on-not-found case was the actual lab bug. Pin the
    cache hint too — operators need to know a recent probe can
    dedup."""
    block = _scan_all_betrusted_block()
    assert "if not found:" in block
    # Split string fragments (python f-strings across lines don't
    # appear as one substring, so pin the leading phrase only).
    assert "MS internal port not " in block
    assert "found/reachable" in block
    # Cache-hint language so operators understand the apparent
    # non-vulnerability may be a stale probe reply.
    assert "may be cached" in block
    assert "~60s" in block


def test_scan_all_betrusted_prints_vulnerable_verdict():
    """Mirrors the standalone handler's ``[+] VULNERABLE`` banner so
    Scan All is at least as loud as the ctx-menu action."""
    block = _scan_all_betrusted_block()
    assert "elif node.ms_vulnerable:" in block
    assert "VULNERABLE" in block
    assert "betrusted attack possible!" in block


def test_scan_all_betrusted_prints_secure_comms_verdict():
    """Secure-communication (TLS/SystemPKI) compensating control must
    be surfaced in Scan All too — without this the operator thinks the
    box is unprotected when it's actually hardened."""
    block = _scan_all_betrusted_block()
    assert "elif node.ms_secure_comms_required:" in block
    assert "system/secure_communication = ON" in block
    assert "betrusted attack CLOSED at the wire" in block


def test_scan_all_betrusted_prints_acl_protected_verdict():
    """ACL-protected (port reachable, auth refused) is a distinct
    posture from "not reachable" — must land as its own line."""
    block = _scan_all_betrusted_block()
    assert "elif node.ms_acl_protected:" in block
    assert "reachable but ACL-protected" in block


def test_scan_all_betrusted_verdict_block_order():
    """The 4-branch block must match the standalone handler's order
    (not-found → VULNERABLE → TLS → ACL-protected) so the first
    matching branch is the most-severe-fit verdict."""
    block = _scan_all_betrusted_block()
    _not_found = block.index("if not found:")
    _vulnerable = block.index("elif node.ms_vulnerable:")
    _tls = block.index("elif node.ms_secure_comms_required:")
    _acl = block.index("elif node.ms_acl_protected:")
    assert _not_found < _vulnerable < _tls < _acl
