#!/usr/bin/env python3
"""Tests for the empty-map right-click context menu.

Locks the per-vulnerability "Check All XX" menu entries:

  * Each entry has an `id` attribute used by showMapCtxMenu to
    gate visibility on the presence of eligible target nodes.
    Without this, the operator sees no-op entries that would
    iterate zero candidates.

  * Each entry's click handler maps to a JS function that
    eventually fires the matching backend endpoint.

  * Each backend endpoint exists.

Operator scenario: open SAPMAP, scan a landscape with only ABAP
nodes (no Java).  The "Check All CVE-2025-31324" entry must not
appear in the right-click menu — there's nothing to scan against.
Same for CVE-2020-6287, ICMAD, etc.

These tests guard against future refactors silently dropping a
menu entry, gating signal, click-handler case, or backend
endpoint.
"""
from __future__ import annotations

import re

import pytest


def _html():
    import sapmap_html
    return sapmap_html.get_html()


# ===========================================================================
# Menu entries present in HTML + each has a stable id for gating
# ===========================================================================

@pytest.mark.parametrize("entry_id,entry_label_fragment", [
    ("map-ctx-check-all-gw",          "GW Vulnerabilities"),
    ("map-ctx-check-all-betrusted",   "10KBlaze"),
    ("map-ctx-check-all-cve-31324",   "CVE-2025-31324"),
    ("map-ctx-check-all-cve-6287",    "CVE-2020-6287"),
    ("map-ctx-check-all-cve-22536",   "CVE-2022-22536"),
    ("map-ctx-check-all-router-info", "SAProuter Info Leak"),
])
def test_check_all_entry_present_with_stable_id(entry_id, entry_label_fragment):
    """Every Check All XX entry needs a stable id so the JS gating
    code can show/hide it based on whether the map has eligible
    nodes.  Label fragment must be present so the operator can
    visually find the entry."""
    html = _html()
    assert f'id="{entry_id}"' in html, (
        f"Missing id={entry_id!r} on a Check All menu entry; "
        f"gating wiring will silently break")
    assert entry_label_fragment in html, (
        f"Missing label fragment {entry_label_fragment!r} on the "
        f"corresponding Check All menu entry")


# ===========================================================================
# Per-entry gating logic references the right "hasAny" signal
# ===========================================================================

@pytest.mark.parametrize("entry_id,gate_var", [
    ("map-ctx-check-all-gw",          "hasAnyGwPort"),
    ("map-ctx-check-all-betrusted",   "hasAnyMsPort"),
    ("map-ctx-check-all-cve-31324",   "hasAnyJava"),
    ("map-ctx-check-all-cve-6287",    "hasAnyJava"),
    ("map-ctx-check-all-cve-22536",   "hasAnyHttp"),
    ("map-ctx-check-all-router-info", "hasAnySaprouter"),
])
def test_entry_gating_uses_correct_signal(entry_id, gate_var):
    """showMapCtxMenu must compute each per-vuln eligibility signal
    AND apply it to the matching entry's style.display.  Without
    the matching `<id>.style.display = <gate_var> ? '' : 'none'`
    line, the entry is always visible (operator can trigger a
    no-op scan).
    """
    html = _html()
    # The gating signal must be computed in showMapCtxMenu.
    assert f"const {gate_var}" in html, (
        f"Gating variable `const {gate_var} = ...` not computed "
        f"in showMapCtxMenu; entry {entry_id} would have no live "
        f"gating signal")
    # And the variable must be applied to the entry's display style.
    pattern = re.compile(
        re.escape(f"document.getElementById('{entry_id}').style.display")
        + r".*?"
        + re.escape(gate_var),
        re.DOTALL)
    assert pattern.search(html), (
        f"Entry {entry_id!r} not gated by signal {gate_var!r}; "
        f"the style.display assignment is missing or wired to "
        f"a different variable")


# ===========================================================================
# Click handler routes each data-action to the JS function
# ===========================================================================

@pytest.mark.parametrize("action,js_fn", [
    ("map_check_all_gw",          "checkAllGateways"),
    ("map_check_all_betrusted",   "checkAllBetrusted"),
    ("map_check_all_cve_31324",   "checkAllCve31324"),
    ("map_check_all_cve_6287",    "checkAllCve6287"),
    ("map_check_all_cve_22536",   "checkAllCve22536"),
    ("map_check_all_router_info", "checkAllRouterInfo"),
])
def test_action_routes_to_js_function(action, js_fn):
    """The map-ctx-menu's click handler must have a `case 'X': fn()`
    line for each data-action; without it, clicking the menu
    entry silently no-ops."""
    html = _html()
    # case in the switch
    case_pattern = f"case '{action}':"
    assert case_pattern in html, (
        f"No `{case_pattern}` in map-ctx-menu click handler")
    # function definition exists
    assert f"async function {js_fn}(" in html or f"function {js_fn}(" in html, (
        f"JS function `{js_fn}` not defined; the click handler "
        f"would throw ReferenceError when the operator clicks "
        f"the menu entry")


# ===========================================================================
# Each JS function fires the matching backend endpoint
# ===========================================================================

@pytest.mark.parametrize("js_fn,endpoint", [
    ("checkAllGateways",    "actions/check_all_gw"),
    ("checkAllBetrusted",   "actions/check_all_betrusted"),
    ("checkAllCve31324",    "actions/check_all_cve_31324"),
    ("checkAllCve6287",     "actions/check_all_cve_6287"),
    ("checkAllCve22536",    "actions/check_all_cve_22536"),
    ("checkAllRouterInfo",  "actions/check_all_router_info"),
])
def test_js_function_calls_correct_backend_endpoint(js_fn, endpoint):
    """Lock the JS → backend mapping so a refactor that renames an
    endpoint also notices the JS side needs to update."""
    html = _html()
    # Find the function body and verify the endpoint is referenced
    # within it (within ~1500 chars of the def — these functions
    # are short).
    fn_match = re.search(
        rf"function\s+{re.escape(js_fn)}\s*\(",
        html)
    assert fn_match, f"JS function {js_fn} not found"
    body = html[fn_match.start(): fn_match.start() + 1500]
    assert endpoint in body, (
        f"JS function {js_fn} does not reference "
        f"endpoint {endpoint!r}; the click would fire the wrong "
        f"backend or 404")


# ===========================================================================
# Backend endpoints exist
# ===========================================================================

# ===========================================================================
# Regression: ICMAD is part of "Scan for All Vulnerabilities"
# ===========================================================================

def _gui_src():
    with open("modules/core/sapmap_gui.py", encoding="utf-8") as f:
        return f.read()


def test_scan_all_vulns_includes_icmad_check():
    """Operator-reported: ICMAD (CVE-2022-22536) was missing from the
    "Scan for All Vulnerabilities" sweep.  The check_all_vulns
    backend must call sapmap_scanner.check_cve_2022_22536 for any
    HTTP-serving SAP stack (ABAP / Java / WD / is_web_dispatcher)."""
    src = _gui_src()
    # Find the check_all_vulns endpoint body
    import re
    m = re.search(
        r"def actions_check_all_vulns\(\).*?\n        _bg\(",
        src, re.DOTALL)
    assert m, "actions_check_all_vulns endpoint not found"
    body = m.group(0)
    assert "check_cve_2022_22536" in body, (
        "Scan for All Vulnerabilities must invoke "
        "check_cve_2022_22536 (ICMAD) - operator-reported "
        "regression on a landscape with HTTP-serving stacks")
    # Must be eligibility-gated to HTTP-serving stacks (not run on
    # SAProuter which has no ICM).
    assert "is_router" in body and "WEB_DISPATCHER" in body, (
        "ICMAD step must skip SAProuter and explicitly include "
        "web-dispatcher stacks; eligibility wiring missing")


def test_scan_all_vulns_summary_collects_icmad_hits():
    """The post-sweep summary that prints `<sid>: GW, 10KBlaze, ...`
    must collect cve_2022_22536_vulnerable as 'ICMAD' so the
    operator sees ICMAD hits in the final tally, not just in
    per-node logs."""
    src = _gui_src()
    import re
    # Locate the vulns-summary block (between the `vulns = []` and
    # the `print(f"[+] Vuln sweep complete")` lines).
    m = re.search(
        r"vulns = \[\].*?Vuln sweep complete",
        src, re.DOTALL)
    assert m, "vuln-summary block not found"
    body = m.group(0)
    assert "cve_2022_22536_vulnerable" in body, (
        "summary block must check cve_2022_22536_vulnerable to "
        "report ICMAD hits in the final tally")
    assert '"ICMAD"' in body or "'ICMAD'" in body, (
        "summary block must label the hit as 'ICMAD' in the tally")


def test_scan_all_vulns_confirm_dialog_mentions_icmad():
    """The Scan for All Vulnerabilities modal enumerates every check
    the sweep runs.  ICMAD must appear in the modal checkbox list so
    the operator knows what they're triggering BEFORE pressing Run
    Selected — hidden behavioural changes are worse than visible ones.

    The former confirm() dialog was replaced with a multi-select modal
    (#vulns-select-modal) that lets the operator deselect individual
    checks; the ICMAD entry still has to be visible in the modal
    label to preserve the enumeration guarantee.
    """
    import sapmap_html
    html = sapmap_html.get_html()
    import re
    # Locate the vulnerability-select modal block and confirm the
    # ICMAD label sits inside it.
    m = re.search(
        r'id="vulns-select-modal".*?</div>\s*</div>\s*</div>',
        html, re.DOTALL)
    assert m, "vulns-select-modal not found in HTML"
    dialog = m.group(0)
    assert "ICMAD" in dialog or "22536" in dialog, (
        "vulns-select-modal must list ICMAD / CVE-2022-22536 - "
        "operator-visible enumeration of every check in the sweep")


# ===========================================================================
# Regression: CVE-2025-42884 is part of "Scan for All Vulnerabilities"
# ===========================================================================
#
# Operator-reported (same shape as the ICMAD gap above): right-clicking
# empty canvas → "Scan for All Vulnerabilities" offered no CVE-2025-42884
# (EP PCM JNDI injection) entry.  The backend already dispatched it, but
# the GUI modal omitted the checkbox, so runSelectedVulns POSTed a checks
# dict WITHOUT cve_42884 and `selected.get("cve_42884")` was falsy — the
# check never ran and never showed up in the summary tally.


def test_scan_all_vulns_includes_cve_42884_check():
    """The check_all_vulns backend must dispatch
    sapmap_scanner.check_cve_2025_42884 for Java / double-stack nodes,
    gated on the ``cve_42884`` selection key — the same Java-only
    gating the CVE-2025-31324 step uses."""
    src = _gui_src()
    import re
    m = re.search(
        r"def actions_check_all_vulns\(\).*?\n        _bg\(",
        src, re.DOTALL)
    assert m, "actions_check_all_vulns endpoint not found"
    body = m.group(0)
    assert "check_cve_2025_42884" in body, (
        "Scan for All Vulnerabilities must invoke "
        "check_cve_2025_42884 (EP PCM JNDI injection)")
    assert 'selected.get("cve_42884")' in body and "is_java" in body, (
        "CVE-2025-42884 step must be gated on the cve_42884 selection "
        "and Java eligibility")


def test_scan_all_vulns_summary_collects_cve_42884_hits():
    """The post-sweep summary must collect cve_2025_42884_vulnerable
    as 'CVE-2025-42884' so the operator sees EP PCM JNDI hits in the
    final tally, not just in per-node logs (mirrors the ICMAD tally
    guarantee above)."""
    src = _gui_src()
    import re
    m = re.search(
        r"vulns = \[\].*?Vuln sweep complete",
        src, re.DOTALL)
    assert m, "vuln-summary block not found"
    body = m.group(0)
    assert "cve_2025_42884_vulnerable" in body, (
        "summary block must check cve_2025_42884_vulnerable to "
        "report CVE-2025-42884 hits in the final tally")
    assert '"CVE-2025-42884"' in body or "'CVE-2025-42884'" in body, (
        "summary block must label the hit as 'CVE-2025-42884'")


def test_scan_all_vulns_modal_and_js_wire_cve_42884():
    """The empty-canvas 'Scan for All Vulnerabilities' modal must
    surface a CVE-2025-42884 checkbox, and both JS helpers
    (selectAllVulns / runSelectedVulns) must drive + POST it.  Without
    the checkbox the GUI silently omits cve_42884 from the checks dict
    it POSTs, so the backend never runs the check (operator-reported)."""
    import sapmap_html
    html = sapmap_html.get_html()
    import re
    # (a) checkbox visible inside the modal block
    m = re.search(
        r'id="vulns-select-modal".*?</div>\s*</div>\s*</div>',
        html, re.DOTALL)
    assert m, "vulns-select-modal not found in HTML"
    dialog = m.group(0)
    assert 'id="vsel-cve-42884"' in dialog and "42884" in dialog, (
        "vulns-select-modal must list a CVE-2025-42884 checkbox "
        "(id=vsel-cve-42884) so the operator can see/toggle it")
    # (b) runSelectedVulns posts cve_42884, read from the checkbox id
    assert "cve_42884:" in html and "_q('vsel-cve-42884')" in html, (
        "runSelectedVulns must POST a cve_42884 key read from "
        "vsel-cve-42884 — else the checks dict omits it and the "
        "backend's selected.get('cve_42884') is falsy")
    # (c) selectAllVulns Select-all / Deselect-all toggles it too
    i = html.find("function selectAllVulns(on)")
    assert i != -1, "selectAllVulns function not found"
    assert "vsel-cve-42884" in html[i:i + 400], (
        "selectAllVulns must include vsel-cve-42884 so Select all / "
        "Deselect all also toggle the CVE-2025-42884 checkbox")


# ===========================================================================
# Regression: 10KBlaze gating reads port list, NOT just ms_port
# ===========================================================================

def test_router_info_gating_targets_saprouter_nodes_not_sap_nodes():
    """Critical attribution fix: the SAProuter Info Leak sweep
    must iterate SAProuter nodes (which actually listen on the
    router port + can respond to ROUTER_ADM info requests), NOT
    non-SAProuter SAP nodes.

    Operator-reported regression: on a landscape where multiple
    SAP systems share a host with the SAProuter (S4D, S4H, RD1
    all on 192.168.2.209), the previous sweep iterated S4D and
    S4H, probed each on :3299, HIT the actual SAProuter (RD1)
    every time, and attributed the HIGH finding to S4D / S4H -
    coloring them red while RD1 (the real culprit) stayed green.

    The gating signal name (hasAnySaprouter) AND the eligibility
    test (system_type SAPROUTER or 'saprouter'-tagged port) must
    both be SAProuter-positive, not SAP-positive."""
    import sapmap_html
    html = sapmap_html.get_html()
    # The signal name itself must be the positive form so future
    # operators reading the code don't double-take.
    assert "hasAnySaprouter" in html, (
        "hasAnySaprouter gating signal not found - the SAProuter "
        "Info Leak sweep would iterate the wrong nodes")
    assert "hasAnyNonSaprouter" not in html, (
        "Old hasAnyNonSaprouter signal still present - this was "
        "the regression that mis-attributed findings on shared-"
        "host landscapes")
    # The gating expression must look for SAProuter membership
    # positively, not negatively.
    import re
    pat = re.compile(
        r"const\s+hasAnySaprouter\s*=\s*nodes\.some\(",
        re.DOTALL)
    assert pat.search(html), (
        "hasAnySaprouter must be defined via nodes.some(...) "
        "to check at least one SAProuter is on the map")


def test_betrusted_gating_reads_instance_ports_not_just_ms_port():
    """Critical chicken-and-egg fix: the 10KBlaze entry's gating
    must inspect the instance.ports dict for 39XX, NOT rely on
    n.ms_port being already populated.

    Why this matters: n.ms_port only gets set AFTER the MS
    betrusted check has run against a node and confirmed the
    port answers.  Gating the menu on n.ms_port means the menu
    HIDES the check that would populate ms_port - operator
    can never run the sweep on a freshly-scanned landscape.

    Operator-reported regression on S4H: node had port 3901
    in n.instances[0].ports (discovered by standard scan), but
    "Check All 10KBlaze" was hidden from the empty-map context
    menu because n.ms_port was still 0.

    The fix mirrors the GW gating pattern: walk instance.ports
    looking for 3900-3999 OR the explicit 'ms_internal'
    service tag.  Either signal counts as "this node could
    be 10KBlaze-vulnerable, show the sweep option"."""
    import sapmap_html
    html = sapmap_html.get_html()
    # The hasAnyMsPort definition must walk n.instances[].ports
    # rather than checking n.ms_port directly.
    import re
    pat = re.compile(
        r"const\s+hasAnyMsPort\s*=\s*nodes\.some\([^;]*\)",
        re.DOTALL)
    m = pat.search(html)
    assert m, "hasAnyMsPort definition not found in showMapCtxMenu"
    body = m.group(0)
    # Must inspect instances + ports - not just n.ms_port.
    assert "instances" in body, (
        f"hasAnyMsPort must walk n.instances[].ports to find 39XX "
        f"ports - relying on n.ms_port alone is the chicken-and-"
        f"egg bug.  Definition: {body!r}")
    assert "ports" in body, (
        f"hasAnyMsPort must inspect instance.ports dict; "
        f"definition: {body!r}")
    # Must recognise the 39XX port range.
    assert "3900" in body and "3999" in body, (
        f"hasAnyMsPort must match port range 3900-3999; "
        f"definition: {body!r}")


@pytest.mark.parametrize("endpoint_path", [
    "/api/actions/check_all_gw",
    "/api/actions/check_all_betrusted",
    "/api/actions/check_all_cve_31324",
    "/api/actions/check_all_cve_6287",
    "/api/actions/check_all_cve_22536",
    "/api/actions/check_all_router_info",
])
def test_backend_endpoint_exists(endpoint_path):
    """Each Check-All endpoint must be wired in create_app.
    Without this, the JS function fires a POST that 404s and the
    operator sees no progress."""
    with open(
            "modules/core/sapmap_gui.py",
            encoding="utf-8") as f:
        gui_source = f.read()
    route_decorator = f'@app.route("{endpoint_path}", method="POST")'
    assert route_decorator in gui_source, (
        f"Backend route for {endpoint_path} not found in "
        f"modules/core/sapmap_gui.py")


# ===========================================================================
# Import Landscape XML entry — operator ask 2026-10-09
# ===========================================================================

def test_map_ctx_has_import_landscape_xml_entry_right_below_add_system():
    """Operator asked (2026-10-09): add "Import Landscape XML" to the
    empty-map right-click menu, just below "Add System Manually".
    The feature already exists under File → Import Landscape XML
    (loadLandscapeXML()); this entry just gives it a second surface
    so operators mid-map-interaction don't have to leave the canvas.

    Pin the order so a future menu-reshuffle doesn't move the entry
    away from Add System Manually — the two are the only "load more
    systems onto the map" actions and belong together."""
    html = _html()
    # Both entries must be present via data-action attributes.
    assert 'data-action="map_add_system"' in html, (
        "map_add_system entry disappeared from the ctx menu")
    assert 'data-action="map_import_landscape_xml"' in html, (
        "map_import_landscape_xml entry missing — operator asked "
        "to add this surface to the empty-map ctx menu")

    # And they must appear in that order, right next to each other,
    # with import directly below add-manually (no other entry between).
    pat = re.compile(
        r'data-action="map_add_system"[^<]*</div>\s*'
        r'<div class="ctx-item"[^>]*data-action="map_import_landscape_xml"',
        re.DOTALL)
    assert pat.search(html), (
        "map_import_landscape_xml must be the ctx-item IMMEDIATELY "
        "after map_add_system — operator asked for 'just below Add "
        "System Manually'")


def test_map_ctx_import_landscape_xml_routes_to_existing_js_fn():
    """The dispatch case for the new ctx entry must call the
    SAME loadLandscapeXML() function the File menu uses, so the
    operator sees the same modal + runs the same backend route
    (/api/import_landscape_xml).  Routing to a new JS wrapper
    would risk divergence in behaviour."""
    html = _html()
    assert "case 'map_import_landscape_xml': loadLandscapeXML();" in html, (
        "ctx menu's dispatch case for map_import_landscape_xml "
        "must call loadLandscapeXML() directly — reusing the "
        "same path File → Import Landscape XML takes")
    # Sanity: loadLandscapeXML() must still be defined somewhere
    # (regression guard against renaming the File-menu function
    # out from under the new ctx entry).
    assert "function loadLandscapeXML" in html, (
        "loadLandscapeXML() must stay defined — the new ctx entry "
        "and the File-menu entry both call it")
