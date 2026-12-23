#!/usr/bin/env python3
"""Regression pins for issue #310 PR D.

PR D is the fourth stage of the issue #310 response.  Where PRs A0,
A1 and C made the read-only gate fail-closed and taught cleanup to
live in ``READ_ONLY_SAFE``, PR D closes two residual gaps that
operators hit as soon as they actually try to use the safe-by-default
behaviour:

  1. ``AutoPwnConfig.include_dbcon_pivot`` defaulted to ``True``.
     Its own code comment said "off by default only because it hits
     external DBs the operator may not have explicit authorisation
     for" — but the field value was ``True``, so every autopwn ran
     the DBCON pivot phase 4b (create SAPMAP00 on hdbcli-reachable
     HANA tenants + dump USR02/USR04/UST04/USRBF2).  PR D flips the
     default to ``False`` and makes the GUI's ``/api/actions/autopwn``
     builder accept an opt-in kwarg.  Operators who want the pivot
     must pass ``include_dbcon_pivot=true`` explicitly.
  2. PR B shipped three passive HTTP routes (``check_gw_passive``,
     ``check_cve_2025_31324_passive``, ``check_cve_2022_22536_passive``)
     but never wired them into the ``sapmap_script.py`` action
     dispatcher, so a scripted engagement in ``--read-only`` could not
     reference them.  PR D wires them (+ labels, + module header).
     As a related fix, the ``java_pipeline`` macro's first step now
     dispatches to ``check_cve_31324_passive`` instead of the
     invasive ``check_cve_31324`` (which drops a JSP), AND the
     macro's docstring is corrected: pre-PR-D it claimed the whole
     macro was "read-only / passive", which was wrong — steps 2-5
     (``java_secstore``, ``extract_java_hashes``,
     ``read_java_destinations``, ``impact_assess_java``) are POST-
     compromise primitives that drop JSPs.  A new
     ``java_pipeline_detect`` macro is added for operators who
     actually want detection-only.

Test groups below:
  - DBCON DEFAULT     — the dataclass default is False.
  - DBCON GUI KWARG   — the autopwn route accepts include_dbcon_pivot.
  - PASSIVE ACTIONS   — the three passive script actions dispatch.
  - JAVA PIPELINE     — macro has passive first step + corrected docs.
  - JAVA PIPELINE DETECT — new macro is all-passive.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import sapmap_autopwn
import sapmap_script


_REPO_ROOT = Path(__file__).resolve().parent.parent


# =========================================================================
# DBCON DEFAULT — the autopwn config dataclass default is False
# =========================================================================

def test_include_dbcon_pivot_default_is_false():
    """Pre-PR-D: ``AutoPwnConfig.include_dbcon_pivot`` was True, so
    every autopwn ran the DBCON pivot phase 4b (SAPMAP00 on HANA
    tenants + USR02/USR04/UST04/USRBF2 dump).  PR D flips the
    default to False — opt-in only.
    """
    cfg = sapmap_autopwn.AutoPwnConfig()
    assert cfg.include_dbcon_pivot is False, (
        "AutoPwnConfig.include_dbcon_pivot MUST default to False "
        "after PR D — pivot hits external HANA tenants and must be "
        "opt-in, not accidentally on.  Current default: "
        f"{cfg.include_dbcon_pivot!r}")


def test_include_dbcon_pivot_source_literal():
    """Source-grep pin: the literal in sapmap_autopwn.py is
    ``include_dbcon_pivot: bool = False``.  A refactor that reverts
    the literal would be the pre-PR-D bug; CI must fail loudly.
    """
    src = (_REPO_ROOT /
           "modules/exploitation/sapmap_autopwn.py").read_text()
    assert "include_dbcon_pivot: bool = False" in src, (
        "The AutoPwnConfig dataclass field literal must be "
        "``include_dbcon_pivot: bool = False`` after PR D.  A "
        "refactor that reverts to True would silently re-arm the "
        "DBCON pivot in every autopwn.")


def test_include_dbcon_pivot_docstring_reflects_the_default():
    """The source comment immediately above the field used to say
    "off by default only because..." while the actual field was True.
    PR D flipped the field — the comment MUST agree so a reader of
    the dataclass sees consistent state."""
    src = (_REPO_ROOT /
           "modules/exploitation/sapmap_autopwn.py").read_text()
    # Grab the 20 lines before the field literal.
    m = re.search(
        r"(.{0,2000})\n\s*include_dbcon_pivot: bool = False",
        src, re.DOTALL)
    assert m, "Could not locate the field + preceding comment"
    comment = m.group(1).rsplit("\n\n", 1)[-1]
    assert "OFF by default" in comment or "off by default" in comment, (
        "The comment above include_dbcon_pivot must state that the "
        "pivot is off by default (matches the literal after PR D).  "
        f"Comment:\n{comment}")


# =========================================================================
# DBCON GUI KWARG — the autopwn route accepts an include_dbcon_pivot kwarg
# =========================================================================

def test_autopwn_route_reads_include_dbcon_pivot_from_body():
    """The GUI's ``POST /api/actions/autopwn`` builder must pass
    ``include_dbcon_pivot`` through from the request body to
    ``AutoPwnConfig(...)``.  Otherwise the dataclass default would
    always win and an operator who wants the pivot can't opt in via
    the GUI.
    """
    src = (_REPO_ROOT / "modules/core/sapmap_gui.py").read_text()
    # The builder block sits around line 22154.  Pin the line that
    # reads the kwarg from the request body.
    assert 'data.get("include_dbcon_pivot"' in src, (
        "The /api/actions/autopwn route must read the "
        "include_dbcon_pivot kwarg from the request body so "
        "operators can opt into the DBCON pivot explicitly.")
    # And pass it to AutoPwnConfig.
    assert re.search(
        r"include_dbcon_pivot\s*=\s*bool\(\s*\n?\s*data\.get\("
        r'"include_dbcon_pivot"',
        src), (
        "AutoPwnConfig constructor call in /api/actions/autopwn "
        "must pass include_dbcon_pivot=bool(data.get(...)).")


def test_autopwn_route_default_is_still_false_when_kwarg_missing():
    """Behavioural pin: when the request body omits
    ``include_dbcon_pivot``, the fallback MUST be False (not True)
    so an operator who forgets the kwarg still gets the safe
    default.  Pinned via source-level default."""
    src = (_REPO_ROOT / "modules/core/sapmap_gui.py").read_text()
    # The fallback literal is the second arg to ``data.get``.
    m = re.search(
        r'data\.get\("include_dbcon_pivot",\s*(\w+)\)',
        src)
    assert m, "Could not locate the data.get fallback literal"
    assert m.group(1) == "False", (
        "The data.get fallback for include_dbcon_pivot must be "
        "False, not True (otherwise an unrecognised request would "
        "silently re-arm the pivot).  Current fallback: "
        f"{m.group(1)!r}")


# =========================================================================
# PASSIVE SCRIPT ACTIONS — PR B's passive HTTP routes now have script
# dispatcher bindings so scripted engagements can reference them.
# =========================================================================

@pytest.mark.parametrize("action,expected_path", [
    ("check_gw_passive",
     "/api/node/<T>/check_gw_passive"),
    ("check_cve_31324_passive",
     "/api/node/<T>/check_cve_2025_31324_passive"),
    ("check_cve_22536_passive",
     "/api/node/<T>/check_cve_2022_22536_passive"),
])
def test_passive_script_action_dispatches_to_correct_route(
        action, expected_path):
    """Each passive action must dispatch to the matching HTTP route.
    Routes come from PR B and are already in
    ``sapmap_gui.READ_ONLY_SAFE`` — this test pins only the dispatch
    side.
    """
    step = {"action": action, "target": "S4H"}
    # ``_map_step`` returns (method, path, body, want_response).
    method, path, body, _ = sapmap_script._map_step(step)
    assert method == "POST", (
        f"Passive script action {action!r} must be a POST, got "
        f"{method!r}")
    expected = expected_path.replace("<T>", "S4H")
    assert path == expected, (
        f"Passive script action {action!r} must dispatch to "
        f"{expected!r}, got {path!r}")


@pytest.mark.parametrize("action", [
    "check_gw_passive",
    "check_cve_31324_passive",
    "check_cve_22536_passive",
])
def test_passive_script_action_has_human_label(action):
    """Pin that _ACTION_LABELS carries a human label for each passive
    action.  Missing labels make the GUI activity bar show the raw
    action name instead of a friendly description."""
    assert action in sapmap_script._ACTION_LABELS, (
        f"Passive action {action!r} is missing a _ACTION_LABELS "
        "entry — the GUI activity bar will fall back to the raw "
        "name instead of a friendly description.")
    label = sapmap_script._ACTION_LABELS[action]
    # The label should say "passive" so operators distinguish from
    # the invasive sibling in a long activity log.
    assert "passive" in label.lower(), (
        f"Label for {action!r} should contain 'passive' to "
        "disambiguate from the invasive sibling; got "
        f"{label!r}")


@pytest.mark.parametrize("action", [
    "check_gw_passive",
    "check_cve_31324_passive",
    "check_cve_22536_passive",
])
def test_passive_script_action_not_in_destructive_actions(action):
    """Passive variants must NOT be gated by ``--confirm`` — they
    are safe by definition.  A regression that adds them to
    DESTRUCTIVE_ACTIONS would silently require --confirm and defeat
    the whole purpose of the passive variants."""
    assert action not in sapmap_script.DESTRUCTIVE_ACTIONS, (
        f"Passive action {action!r} must NOT be in "
        "DESTRUCTIVE_ACTIONS — passive variants are safe by "
        "definition.")


# =========================================================================
# JAVA_PIPELINE — macro re-wire: first step uses passive variant;
# docstring no longer lies about "read-only / passive".
# =========================================================================

def test_java_pipeline_first_step_remains_invasive():
    """Adversarial-review-driven reversal: PR D's FIRST draft swapped
    the macro's first step to the passive variant, but the passive
    scanner deliberately does NOT set ``node.cve_2025_31324_vulnerable``
    and the macro's post-ex steps (2-5) gate on that flag at
    ``sap_java_secstore_runner.py:180`` (``use_cve =
    node.cve_2025_31324_vulnerable``).  Swapping to passive silently
    breaks the macro on hardened Java-only nodes where CVE-31324 is
    the only viable deploy channel.  The final shape keeps step 1
    INVASIVE (self-arms the flag the chain needs); operators who
    want detection-only use ``java_pipeline_detect`` instead."""
    steps = sapmap_script.MACRO_ACTIONS["java_pipeline"]
    assert len(steps) >= 1
    assert steps[0] == {"action": "check_cve_31324"}, (
        "The first sub-step of java_pipeline must be the INVASIVE "
        "'check_cve_31324' (not 'check_cve_31324_passive').  The "
        "post-ex steps 2-5 gate on node.cve_2025_31324_vulnerable "
        "which only the invasive scanner sets.  Got: " + repr(steps[0]))


def test_java_pipeline_full_shape_preserved():
    """Backward compat: PR D preserves the full pre-PR-D step list so
    engagement scripts calling ``java_pipeline`` as a post-compromise
    chain still succeed.  The adversarial-review driven reversal
    means this test is also the primary pin that the macro's
    semantics are preserved (step 1 self-arms the flag for steps
    2-5)."""
    steps = sapmap_script.MACRO_ACTIONS["java_pipeline"]
    assert len(steps) == 5
    expected_actions = [
        "check_cve_31324",
        "java_secstore",
        "extract_java_hashes",
        "read_java_destinations",
        "impact_assess_java",
    ]
    actual_actions = [s["action"] for s in steps]
    assert actual_actions == expected_actions, (
        "java_pipeline must preserve the pre-PR-D step list exactly "
        "(step 1 invasive so steps 2-5's use_cve gate fires).  "
        f"Expected: {expected_actions}, got: {actual_actions}")


def test_java_pipeline_docstring_no_longer_claims_read_only():
    """The pre-PR-D docstring said "All steps are read-only / passive
    (no user creation, no RCE)".  That claim was false — steps 2-5
    drop JSPs.  PR D corrects it; this test pins the correction.
    """
    src = (_REPO_ROOT / "modules/automation/sapmap_script.py").read_text()
    # Isolate the comment block above the java_pipeline literal.
    m = re.search(
        r'(.{0,3000})\s*"java_pipeline":',
        src, re.DOTALL)
    assert m, "Could not locate java_pipeline literal + preceding doc"
    doc_region = m.group(1)
    # Pin negative: the old lie is gone.
    assert "All steps are read-only" not in doc_region, (
        "The pre-PR-D 'All steps are read-only' claim must be "
        "removed from the java_pipeline docstring.")
    # Pin positive: the docstring explicitly calls out the lie.
    assert "NOT a" in doc_region or \
           "post-compromise primitives" in doc_region.lower() or \
           "docstring correction" in doc_region.lower(), (
        "The java_pipeline docstring must explicitly state that "
        "steps 2-5 are post-ex / JSP-dropping primitives (so "
        "operators aren't misled).")
    # Pin positive: the docstring calls out WHY step 1 must stay
    # invasive (self-arms node.cve_2025_31324_vulnerable for steps
    # 2-5).  Protects against a future reversal of the reversal.
    assert "keep this step INVASIVE" in doc_region or \
           "self-arms" in doc_region.lower() or \
           "cve_2025_31324_vulnerable" in doc_region.lower(), (
        "The java_pipeline docstring must explain why step 1 is "
        "the invasive variant — otherwise a well-meaning future PR "
        "might swap it to passive and re-break the macro.")


# =========================================================================
# JAVA_PIPELINE_DETECT — new macro: all-passive detection-only chain
# =========================================================================

def test_java_pipeline_detect_macro_exists():
    """PR D adds ``java_pipeline_detect`` as the detection-only
    counterpart for operators who want an all-passive sweep."""
    assert "java_pipeline_detect" in sapmap_script.MACRO_ACTIONS, (
        "PR D must add a 'java_pipeline_detect' macro — the "
        "detection-only counterpart to the post-ex java_pipeline.")


def test_java_pipeline_detect_is_all_passive():
    """Every sub-step of ``java_pipeline_detect`` must dispatch to a
    route that is in ``sapmap_gui.READ_ONLY_SAFE`` — i.e. the whole
    macro can be run in ``--read-only`` without hitting the gate.
    """
    import sapmap_gui
    steps = sapmap_script.MACRO_ACTIONS["java_pipeline_detect"]
    assert len(steps) >= 1, (
        "java_pipeline_detect must have at least one sub-step.")
    for sub in steps:
        resolved = sapmap_script._map_step({**sub, "target": "SID"})
        method, path, _, _ = resolved
        # Rewrite the concrete SID back to the <sid> placeholder so
        # we can look the path up in READ_ONLY_SAFE.
        rule = path.replace("SID", "<sid>")
        assert rule in sapmap_gui.READ_ONLY_SAFE, (
            f"java_pipeline_detect sub-step {sub['action']!r} "
            f"dispatches to {path!r} ({rule!r}) which is NOT in "
            "READ_ONLY_SAFE — the whole point of the detect macro "
            "is to be safe under --read-only.")


def test_java_pipeline_detect_has_at_least_one_passive_variant():
    """A safety-focussed detect macro should include at least one of
    PR B's passive variants.  Otherwise operators would sweep only
    the non-invasive CVE-42884 timing oracle and miss CVE-31324 /
    CVE-22536 posture entirely."""
    steps = sapmap_script.MACRO_ACTIONS["java_pipeline_detect"]
    action_names = {s["action"] for s in steps}
    passive_variants = {
        "check_gw_passive",
        "check_cve_31324_passive",
        "check_cve_22536_passive",
    }
    assert action_names & passive_variants, (
        "java_pipeline_detect must include at least one PR B "
        f"passive variant.  Got: {sorted(action_names)}")


# =========================================================================
# INVASIVE SIBLING — the macro-only switch doesn't break standalone use
# =========================================================================

def test_check_cve_31324_action_still_dispatches_to_invasive_route():
    """Control pin: an explicit ``check_cve_31324`` step must still
    hit the invasive route (``check_cve_2025_31324``).  PR D changed
    only the macro's first step; the standalone action name retains
    its original semantics for engagement scripts that explicitly
    want the invasive check."""
    _, path, _, _ = sapmap_script._map_step(
        {"action": "check_cve_31324", "target": "S4H"})
    assert path == "/api/node/S4H/check_cve_2025_31324", (
        "Standalone 'check_cve_31324' must still dispatch to the "
        "invasive route /api/node/<sid>/check_cve_2025_31324 after "
        f"PR D.  Got: {path}")


# =========================================================================
# MACRO EXPANSION — propagates target + labels work after PR D
# =========================================================================

def test_java_pipeline_expansion_propagates_target():
    """The macro expansion helper (``_expand_macros``) must copy the
    outer step's ``target`` onto every sub-step.  PR D's addition
    of a new macro can't break this invariant."""
    expanded = sapmap_script._expand_macros([
        {"action": "java_pipeline_detect", "target": "S4H"},
    ])
    assert len(expanded) >= 1
    for sub in expanded:
        assert sub["target"] == "S4H", (
            f"java_pipeline_detect sub-step must inherit target='S4H': "
            f"{sub}")


def test_java_pipeline_detect_sub_actions_have_labels():
    """Every action inside the new detect macro must have an
    _ACTION_LABELS entry so the GUI activity bar renders friendly
    descriptions.  Catches a drift where a new sub-step is added but
    the label dict isn't updated."""
    steps = sapmap_script.MACRO_ACTIONS["java_pipeline_detect"]
    for sub in steps:
        action = sub["action"]
        assert action in sapmap_script._ACTION_LABELS, (
            f"java_pipeline_detect sub-step {action!r} missing from "
            "_ACTION_LABELS — GUI activity bar will show the raw "
            "action name.")


# =========================================================================
# ABAP_PIPELINE_DETECT — ABAP-side detection-only companion to
# java_pipeline_detect (adversarial-review follow-up).
# =========================================================================

def test_abap_pipeline_detect_macro_exists():
    """PR D's adversarial review flagged the feature-parity gap: a
    Java detect macro without an ABAP sibling meant ABAP-stack
    operators had to hand-roll ``[check_gw_passive,
    check_cve_22536_passive]`` on every target."""
    assert "abap_pipeline_detect" in sapmap_script.MACRO_ACTIONS, (
        "PR D must add an 'abap_pipeline_detect' macro for symmetry "
        "with java_pipeline_detect.")


def test_abap_pipeline_detect_is_all_passive():
    """Every sub-step of abap_pipeline_detect must dispatch to a
    READ_ONLY_SAFE route so the whole macro runs under --read-only
    without hitting the gate."""
    import sapmap_gui
    steps = sapmap_script.MACRO_ACTIONS["abap_pipeline_detect"]
    assert len(steps) >= 1
    for sub in steps:
        method, path, _, _ = sapmap_script._map_step(
            {**sub, "target": "SID"})
        rule = path.replace("SID", "<sid>")
        assert rule in sapmap_gui.READ_ONLY_SAFE, (
            f"abap_pipeline_detect sub-step {sub['action']!r} "
            f"dispatches to {path!r} ({rule!r}) which is NOT in "
            "READ_ONLY_SAFE.")


def test_abap_pipeline_detect_includes_both_abap_passive_variants():
    """Pin the two expected passive variants.  Prevents a drift
    where someone replaces one with a different action."""
    steps = sapmap_script.MACRO_ACTIONS["abap_pipeline_detect"]
    actions = {s["action"] for s in steps}
    assert "check_gw_passive" in actions, (
        "abap_pipeline_detect must include check_gw_passive — the "
        "Gateway SAPXPG CVE-2019-0330 passive detector.")
    assert "check_cve_22536_passive" in actions, (
        "abap_pipeline_detect must include check_cve_22536_passive "
        "— the ICMAD patch-table verdict.")


# =========================================================================
# MCP AUTOPWN — adversarial-review follow-up: the MCP tool now
# accepts and forwards include_dbcon_pivot so MCP callers have
# parity with the GUI route + dataclass default.
# =========================================================================

def test_mcp_autopwn_tool_accepts_include_dbcon_pivot():
    """The MCP ``autopwn`` tool must expose ``include_dbcon_pivot``
    as a kwarg with default False (matches the dataclass + the GUI
    route fallback)."""
    import sapmap_mcp_server as m
    import inspect
    tool_attr = getattr(m, "autopwn")
    fn = getattr(tool_attr, "fn", tool_attr)
    sig = inspect.signature(fn)
    assert "include_dbcon_pivot" in sig.parameters, (
        "MCP autopwn tool must expose include_dbcon_pivot as a "
        "kwarg — otherwise MCP callers cannot opt into phase 4b "
        "after PR D flipped the default to False.")
    default = sig.parameters["include_dbcon_pivot"].default
    assert default is False, (
        "MCP autopwn's include_dbcon_pivot kwarg must default to "
        f"False (safe-by-default).  Got: {default!r}")


def test_mcp_autopwn_tool_forwards_include_dbcon_pivot(monkeypatch):
    """Behavioural pin: the MCP autopwn tool must forward the kwarg
    into the POST body to /api/actions/autopwn.  A regression that
    takes the kwarg but drops it before the HTTP call would silently
    revert the parity fix."""
    import sapmap_mcp_server as m
    tool_attr = getattr(m, "autopwn")
    fn = getattr(tool_attr, "fn", tool_attr)

    captured = {}
    def fake_api(method, path, payload=None, **kw):
        captured["payload"] = payload
        return {"status": "started"}
    monkeypatch.setattr(m, "_api", fake_api)
    monkeypatch.setattr(m, "_wait_for_tasks", lambda *a, **kw: True)
    # Pin the cache so _read_only_guard doesn't fire.
    with m._READ_ONLY_LOCK:
        m._READ_ONLY_CACHE.update({
            "checked": True, "read_only": False,
            "last_probe": 0.0, "attempt_count": 0,
        })

    fn(confirm=True, include_dbcon_pivot=True)
    assert captured.get("payload") is not None, (
        "MCP autopwn tool must call _api with a payload")
    assert captured["payload"].get("include_dbcon_pivot") is True, (
        "MCP autopwn tool must forward include_dbcon_pivot=True "
        f"into the POST body.  Got payload: {captured['payload']!r}")

    # Also pin the default-False case.
    captured.clear()
    fn(confirm=True)  # no include_dbcon_pivot kwarg
    assert captured["payload"].get("include_dbcon_pivot") is False, (
        "MCP autopwn tool must forward include_dbcon_pivot=False "
        "by default.  Got payload: "
        f"{captured['payload']!r}")


# =========================================================================
# SCRIPT AUTOPWN — adversarial-review follow-up: _map_step's autopwn
# action must now pass the kwarg through from YAML.
# =========================================================================

def test_script_autopwn_dispatcher_forwards_include_dbcon_pivot():
    """Pin that a YAML step ``- action: autopwn, include_dbcon_pivot:
    true`` reaches the POST body."""
    method, path, body, _ = sapmap_script._map_step({
        "action": "autopwn", "include_dbcon_pivot": True,
    })
    assert method == "POST"
    assert path == "/api/actions/autopwn"
    assert body.get("include_dbcon_pivot") is True, (
        "Script autopwn dispatcher must forward "
        f"include_dbcon_pivot=True.  Got body: {body!r}")


def test_script_autopwn_dispatcher_defaults_include_dbcon_pivot_to_false():
    """Control: a YAML step without the kwarg must result in a body
    with include_dbcon_pivot=False (matches the MCP tool default and
    the dataclass default)."""
    _, _, body, _ = sapmap_script._map_step({"action": "autopwn"})
    assert body.get("include_dbcon_pivot") is False, (
        "Script autopwn dispatcher must default include_dbcon_pivot "
        f"to False.  Got body: {body!r}")


# =========================================================================
# YAML DOCSTRINGS — adversarial-review follow-up: three shipped YAML
# scenarios carried the stale "All read-only / passive probes" claim
# above their ``- action: java_pipeline`` line.
# =========================================================================

@pytest.mark.parametrize("yaml_path", [
    "scripts/java_full_chain.yaml",
    "scripts/java_full_chain_to_ABAP.yaml",
    "scripts/demo_cve-2025-31324_java_to_abap.yaml",
])
def test_yaml_scenarios_do_not_claim_java_pipeline_is_read_only(yaml_path):
    """The pre-PR-D comment ``All read-only / passive probes; no
    user creation or RCE happens here.`` above java_pipeline was
    the SAME lie PR D corrected in the Python docstring.  The
    adversarial review caught that the YAMLs still had it; this
    test pins the fix.
    """
    src = (_REPO_ROOT / yaml_path).read_text()
    assert "All read-only / passive probes" not in src, (
        f"YAML scenario {yaml_path!r} must not carry the stale "
        "'All read-only / passive probes' claim above its "
        "java_pipeline step — the macro drops JSP webshells in "
        "steps 2-5.")
    # Positive pin: the YAML now explicitly says NOT read-only.
    assert "NOT read-only" in src or \
           "java_pipeline_detect" in src, (
        f"YAML scenario {yaml_path!r} should explain that "
        "java_pipeline is destructive AND point operators who want "
        "detection-only at java_pipeline_detect.")


# =========================================================================
# PASSIVE DISPATCHER COMMENT INVARIANT — passive script actions now
# document that they do NOT set node.*_vulnerable flags (so macro
# authors don't assume a passive check arms the chain).
# =========================================================================

@pytest.mark.parametrize("action,flag_name", [
    ("check_gw_passive", "node.gw_vulnerable"),
    ("check_cve_31324_passive", "node.cve_2025_31324_vulnerable"),
    ("check_cve_22536_passive", "node.cve_2022_22536_vulnerable"),
])
def test_passive_action_comment_warns_about_flag_invariant(
        action, flag_name):
    """Each passive action comment must mention that it does NOT
    set the matching ``node.*_vulnerable`` flag.  Prevents a macro
    author from assuming a passive check arms the exploit chain."""
    src = (_REPO_ROOT / "modules/automation/sapmap_script.py").read_text()
    # Isolate the block for the action.
    m = re.search(
        rf'if action == "{action}":(.*?)(?=\n    if action == |\n    #)',
        src, re.DOTALL)
    assert m, f"Could not isolate the {action!r} dispatcher block"
    block = m.group(1)
    # Comment must mention the invariant.
    assert "does NOT set" in block or \
           "deliberately does NOT" in block, (
        f"The {action!r} dispatcher comment must warn that this "
        f"variant does NOT set {flag_name} — adversarial-review "
        "finding on PR D.  Block:\n" + block[:500])
