"""Issue #381 PR4 — report section + script verb + MCP tool surfacing.

Pins the non-GUI operator surfaces for the TLS/PQC posture feature:
  * engagement report section (truthiness-gated)
  * scripting verb (maps to the route, NOT destructive, labelled)
  * MCP tool present (AST parse — the SDK is optional/not importable in CI)
"""
from __future__ import annotations

import ast
import os

import pytest

from sapmap_models import SAPMAPState, SAPNode


# ---------------------------------------------------------------------------
# Report section (surface 6) — truthiness-gated
# ---------------------------------------------------------------------------

def test_report_section_empty_when_no_posture():
    import sapmap_report
    state = SAPMAPState()
    state.nodes["S4H"] = SAPNode(sid="S4H")
    assert sapmap_report._html_tls_posture_section(state) == ""


def test_report_section_omits_unreachable_only():
    import sapmap_report
    state = SAPMAPState()
    n = SAPNode(sid="S4H")
    n.tls_posture = {8000: {"reachable": False, "service": "icm_https"}}
    state.nodes["S4H"] = n
    # a node with only unreachable probes contributes no rows → omitted
    assert sapmap_report._html_tls_posture_section(state) == ""


def test_report_section_renders_posture():
    import sapmap_report
    state = SAPMAPState()
    n = SAPNode(sid="S4H")
    n.tls_posture = {
        44300: {"reachable": True, "service": "icm_https",
                "tls_version": "TLSv1.3", "tls13_capable": True,
                "pq_hybrid": True, "group_name": "X25519MLKEM768",
                "classification": "pq_hybrid", "cert_curve": "secp256r1",
                "cert_weak_curve": True},
        50014: {"reachable": True, "service": "sapstartsrv_s",
                "tls_version": "TLSv1.2", "tls13_capable": False,
                "tls13_proven_absent": True, "pq_hybrid": False,
                "classification": "tls12_only"},
    }
    state.nodes["S4H"] = n
    html = sapmap_report._html_tls_posture_section(state)
    assert 'id="sec-tls-posture"' in html
    assert "X25519MLKEM768" in html
    assert "PQ-hybrid (protected)" in html
    assert "No TLS 1.3 — no PQ" in html
    assert "harvest-now-decrypt-later" in html


def test_report_section_wired_into_builder():
    import sapmap_report
    src = open(sapmap_report.__file__, encoding="utf-8").read()
    assert "tls_posture_section_html = _html_tls_posture_section(state)" in src
    assert '"sec-tls-posture"' in src
    assert "{tls_posture_section_html}" in src


# ---------------------------------------------------------------------------
# Scripting verb (surface 1)
# ---------------------------------------------------------------------------

def test_script_verb_maps_and_is_not_destructive():
    import sapmap_script
    method, path, payload, wait = sapmap_script._map_step(
        {"action": "check_tls_posture", "target": "S4H"})
    assert method == "POST"
    assert path == "/api/node/S4H/check_tls_posture"
    assert wait is True
    assert "check_tls_posture" in sapmap_script._ACTION_LABELS
    # unauthenticated external probe — must NOT require --confirm
    assert "check_tls_posture" not in sapmap_script.DESTRUCTIVE_ACTIONS


# ---------------------------------------------------------------------------
# MCP tool (surface 4) — AST parse; SDK not importable in CI
# ---------------------------------------------------------------------------

def test_mcp_tool_present_and_unguarded():
    path = os.path.join(os.path.dirname(__file__), "..", "modules", "mcp",
                        "sapmap_mcp_server.py")
    src = open(path, encoding="utf-8").read()
    tree = ast.parse(src)
    fn = next((n for n in ast.walk(tree)
               if isinstance(n, ast.FunctionDef)
               and n.name == "check_tls_posture"), None)
    assert fn is not None, "check_tls_posture MCP tool missing"
    # read-only external probe: no _read_only_guard() call in the body
    body_src = ast.get_source_segment(src, fn)
    assert "_read_only_guard" not in body_src
    assert "/api/node/" in body_src and "check_tls_posture" in body_src
