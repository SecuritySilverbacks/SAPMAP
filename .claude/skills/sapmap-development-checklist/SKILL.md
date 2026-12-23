---
name: sapmap-development-checklist
description: Enforce SAPMAP's surface-coverage checklist whenever new SAPMAP functionality is being developed — new exploit modules, discovery methods, post-ex techniques, system-node types, CVE handlers, or GUI menu actions. USE THIS SKILL whenever work in this repo adds, changes, or exposes a user-facing SAPMAP capability — new files under `modules/exploitation/` (sap_cve_*, sap_*_exploit.py), `modules/discovery/`, `modules/postex/`; a new ctx-menu entry, status counter, or detail-panel section in `modules/core/sapmap_html.py`; a new system-node family (dataclass in `sapmap_models.py`, or a scanner `upsert_*` path that produces a distinct node kind); or a new CVE check anywhere (new detection logic, not tests or doc tweaks against an existing CVE module). Do NOT use for pure bug fixes, test-only PRs, doc fixes, or refactors that only reshape existing code (splitting helpers, renaming, moving logic) even when the refactor touches `modules/exploitation/`, `modules/discovery/`, or `modules/postex/`. Also do NOT use when the request names exactly one surface and does not ask about coverage; in that case propose the matrix as a follow-up question before building it unprompted. On the first substantive feature step of a work session (before writing the implementation, not after), build a surface×feature coverage matrix and decide which boxes apply.
---

# SAPMAP development checklist

## Why this exists

A SAPMAP operator does not drive the tool from only one surface. The same person runs it from the GUI during a live engagement, from a YAML playbook in `scripts/`, from an MCP client when chaining it into a larger agent run, and hands the engagement report to management afterward. A new feature that is only wired into the GUI route it was first built on is **invisible** in all those other workflows — the playbook can't invoke it, the MCP agent can't drive it, and the report doesn't tell the client it happened.

Equally, GUI features have their own internal surfaces (tooltips, menu-type gating, suggested-next, phase-progress, status-bar counters, trust-chain analysis, ATT&CK mapping). A new capability that forgets any of those will look half-finished to the operator — a menu item they can click but can't get a reason text for, a pwned system that doesn't bump the counter, a new node family with no 5-pip bar.

This checklist is the **definition of done** the operator expects every new SAPMAP feature to meet. Build the surface×feature matrix on the first substantive step of the work session — NOT at the end as a retrofit — so decisions about what to skip are deliberate and visible, not forgotten.

## The workflow

**Step 1 — classify.** Before writing a single line, decide what kind of feature this is. The classification drives which surfaces matter:

- **New exploit / CVE check** → surfaces 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17 (CVE-first labels critical; surface 12 is near-mandatory for landscape-sweepable checks).
- **New discovery / probe** → surfaces 1, 2, 3, 4, 5, 6, 10, 11, 17.
- **New post-ex / enrichment** → surfaces 1, 2, 3, 4, 5, 6, 9 (if it bumps pwned/users/loot counters), 10, 11, 12, 13, 17.
- **New system-node family** (e.g. a new entity class in `sapmap_models.py`) → surfaces 2, 6, 7, 8, 9, 10, 11, 14, 15, 17, plus every per-system-type GUI gate.
- **New ctx-menu action only** → surfaces 7, 8, 11, 12, 13 (both sides of the parity invariant), 16, 17.
- **Passive enrichment** (auto-tagging, auto-classification, flow-through on existing emit paths) → scripting/autopwn/MCP usually DO NOT apply; just 5, 6, 17.

**Step 2 — build the matrix.** Produce a surface×feature table in your reply to the operator (one feature, 17 surface rows, ✅ / ❌ / N/A per row) and commit to it. If uncertain which boxes apply, prefer ✅ and justify any ❌ with a one-line reason.

**Step 3 — implement + wire.** Do the feature itself, then walk the ✅ rows one at a time. Check off each as you land it.

**Step 4 — verify.** Run `pytest tests/`; grep the test marker for CVE-first labels (surface 16) if a ctx-menu entry was added; confirm the matrix has no missed ✅ rows.

## The 17 surfaces

Line numbers are from the head this skill was authored at (upstream/main `1788bc1`). Treat them as starting points — the file may have drifted; grep for the named function or dict if the line is off.

### 1. Scripting engine — `modules/automation/sapmap_script.py`

Where a YAML/JSON playbook step becomes an HTTP call to the running SAPMAP server.

- **Action dispatch**: `_map_step()` at `:159`. Add an `if action == "<verb>":` block returning `(METHOD, path, payload, wait)`.
- **Destructive registry**: `DESTRUCTIVE_ACTIONS = {...}` at `:1570`. Add the verb here if it mutates state, creates loot, writes to the target, or creates a user. Destructive verbs are blocked unless the operator passed `--confirm`.
- **Action labels**: `_ACTION_LABELS = {...}` at `:1632`. Add a `"<verb>": "Human-readable progress line"` entry so the script runner prints meaningful status.
- **Macros** (optional): `MACRO_ACTIONS = {...}` at `:1593` — only if the new verb composes several existing verbs into a named chain.

**When it applies:** any action-shaped feature the operator could invoke on its own ("scan X", "exploit Y", "extract Z"). Passive auto-classifiers that flow through emit paths do not need a verb.

### 2. Wiki Scripted-Scenarios page

The scriptable-actions reference lives in the wiki (`Scripted-Scenarios`), not in `README.md`. `README.md:90` links it. Update the wiki table in the same session, mirroring surface 1. If you have no direct wiki tool, draft the table row in the PR body for the operator to paste.

### 3. AutoPwn — `modules/exploitation/sapmap_autopwn.py` + `_post_exploit_enrichment`

- **Wave loop**: `WAVE {n} / {config.max_waves}` print at `:3712`; accumulator `wave_results = []` at `:3680`.
- **Universal post-op hook**: `_post_exploit_enrichment(node, state, ...)` at `sapmap_exploit.py:7641`, invoked from ~12 sites in `sapmap_exploit.py` (1151, 1182, 1209, 1280, 1309, 1336, 1367, 1410, 1444, 1468, 2309, 2455).

**When it applies:**
- A new *wave-appropriate exploit* needs its own call site in the wave loop.
- A new *post-ex enrichment* (findings stamp, state side-effect) is almost always transitive — hook it inside `_post_exploit_enrichment` once and every existing autopwn call picks it up. Check this before adding call sites; duplicating work here is the #1 autopwn mistake.

### 4. MCP server — `modules/mcp/sapmap_mcp_server.py`

- 50 existing `@mcp.tool()` decorators; first at `:205`.
- Destructive guard: `_read_only_guard()` at `:122`; destructive tools open with `if (ro := _read_only_guard()): return ro`.
- The MCP SDK is an **optional** dependency — CI does not install it. Test tool presence via **AST parse** of the file, not by `import`.

**When it applies:** mirrors surface 1 almost exactly. A verb in the scripting engine almost always wants a dedicated `@mcp.tool()` (clearer than piping through the generic `run_sapmap_action` passthrough). Confirm-gate + `_read_only_guard()` on anything destructive.

### 5. README / docs — `README.md`

Section headers to pick from: `### Protocol libraries & wire-format reverse-engineering`, `### Pure-Python RFC & anonymous CPIC recon`, `### Exploit primitives & vulnerability research`, `### SSO2 ticket forgery`, `### SAP Cloud Connector`, `### Windows LPE gadgets (vendored)`, `### Linux LPE gadgets (vendored)`, `### Post-exploitation`, `### Frameworks & documentation`. A new feature gets a feature bullet in the right `###` section.

**When it applies:** every substantive feature. If this box is ❌ in your matrix, the reason must be "doc-only change below README visibility".

### 6. Engagement/management report — `modules/core/sapmap_report.py`

The report is what the engagement delivers to management. A feature that produces reportable state (loot, findings, pwned systems, created users, trust-chain edges) must appear here.

- **Markdown section**: `def _<topic>_section(state) -> list` — ~45–50 existing (grep `^def _[a-z_]+_section\(state` to enumerate; e.g. `:498`, `:1836` for `_wsrfc_section`, `:2103` for `_created_users_section`).
- **HTML twin**: `def _html_<topic>_section(state) -> str` — the HTML section must be *truthiness-gated* so it is omitted when empty.
- **TOC entry**: `_toc_entries = [...]` at `:6074` — add a tuple `(anchor_id, "🗺️ Label", present_bool)`.
- **Template placeholder**: HTML template f-string at `:6381–6422`; add `{foo_section_html}`.
- `build_html_report(...)` at `:5582`.

**When it applies:** any feature that writes to `state` in a way the operator would want in a report. Passive enrichments usually land through an existing section.

### 7. Menu-type gating — `modules/core/sapmap_html.py` ctx-menu dicts

`function showCtxMenu(e, sid)` at `:7406`. Three parallel dicts control every menu item:

- **`rules`** at `:7637` — `"<action>": <boolean-or-expression>` — is this action *enabled*? False = greyed out with a hint. The enabled check fires at `:8458` (`const enabled = rules[action] !== false`).
- **`hints`** at `:7971` — tooltip text to show when `rules[action] === false`. Required whenever `rules` is false, else the operator sees a disabled item with no reason.
- **`hidden`** at `:8191` — `"<action>": <boolean>` — *remove* the item for this node type (as opposed to greying it out). Use for actions that make no sense for the system type at all.

Capability flags fed to those dicts: `hasVerifiedCred`, `isAbapStack`, `isJavaStack`, `isWindows`, `hasGwVuln`, etc. — computed at `:7427–7445`.

**The gating rule the operator asks for:** menu items should only be *visible* for the right system types (some for All, some ABAP-only, some JAVA-only, some HANA-only, some HostControl-only) via the `hidden` dict — and only *active* (`rules`) when prerequisites (credentials, RCE, vuln confirmed) are met, otherwise greyed with an explanatory `hints` entry.

**Trap:** forgetting the `hidden` dict is the single most common mistake — the item ends up disabled-with-tooltip on the wrong node type instead of removed. See memory [[gui_context_menu_hidden_dict]].

### 8. Tooltips / hover-overs

Any new menu item inherits surface 7's `hints` entry as its disabled-state tooltip. In addition:

- **Detail-panel tooltips** go next to the HTML they annotate inside `showDetails()` (`:12578`, ~1500 lines). Example at `:12942`: `'<div style="color:#8b949e;font-size:11px;margin:4px 0">DIAG/Router traffic is unencrypted on the wire…</div>'`.

**When it applies:** any new menu item (via surface 7), any new detail-panel row that would benefit from a one-line explanation.

### 9. Status bar — `modules/core/sapmap_html.py` + `sapmap_models.py`

Bottom-of-screen counters: *N systems • M connections • K pwned • U users*.

- **DOM**: `:1403–1412` (`#st-systems`, `#st-connections`, `#st-pwned`, `#st-users`, `#st-status`).
- **Client-side updater**: `updateStatusBar()` at `:23826` — reads `mapState.stats` with a fallback sum over `nodes`+`scc_nodes`+`btp_subaccounts`.
- **Server-side source of truth**: `SAPMAPState.stats` property at `sapmap_models.py:4565` — already counts SAP+SCC+BTP+HostControl+DBCON pwned.

**When it applies:** any new entity family (new map-node kind) MUST extend `SAPMAPState.stats` or the counter under-reports. Any feature that creates users / exploits new systems / adds connection edges should be covered by the existing counters — verify, don't duplicate.

### 10. Trust-chain analyzer — `modules/postex/sapmap_chain.py`

BFS over the RFC adjacency graph from entry points, ranked by severity.

- `_entry_points(state)` at `:484` — returns `[(sid, method), ...]`. Current families covered: regular `SAPNode`, `BTP:<uuid8>` subaccounts (`:502`), `HOSTCTL:<host>` SAP Host Agents (`:510`).

**When it applies:** any new system-node family needs (a) a sentinel SID scheme, (b) an entry rule in `_entry_points`, (c) an adjacency builder reference (search the file for `scc_nodes` / `host_control_nodes` to find the pattern). Otherwise the new family is excluded from "Analyze trust chain" and operators get surprised by missing paths.

### 11. ATT&CK map — `modules/core/sapmap_attack.py`

ATT&CK Enterprise v19.1 (2026-04-28) — comments at `:33–45`.

- **Tactics**: `TACTICS: Dict[str,str]` at `:55`.
- **Tactic order** (heatmap column order): `TACTIC_ORDER: List[str]` at `:74`.
- **Techniques**: `TECHNIQUES: Dict[str, Dict]` at `:86`.
- **Capability map** (SAPMAP verb → T-codes): `CAPABILITY_MAP: Dict[str, List[str]]` at `:203`.

**When it applies:** every new feature that maps to a specific attack technique. Pick a capability key `<area>.<verb>` (e.g. `recon.fast_scan`, `exploit.cve_31324`, `credaccess.secstore_decrypt`), map to a list of T-codes. If a technique isn't in `TECHNIQUES` yet, add it there too.

### 12. Check-all-vulnerabilities sweep

The top-nav "Check All" menu runs a per-system family of CVE checks in parallel. A new CVE check that is not wired into all three sites below is invisible to this sweep.

- **GUI top-nav dd-items**: `sapmap_html.py:1105–1114` (`checkAllGateways`, `checkAllBetrusted`, `checkAllCve31324`, `checkAllCve42884`, `checkAllCve6287`, `checkAllCve22536`, `checkAllCve58240`, `checkAllRouterInfo`, `checkAllMsInfoDisclosure`, `checkAllSnc`).
- **Map ctx-menu twins**: `sapmap_html.py:1678–1687` (`map_check_all_*`).
- **Server routes**: `sapmap_gui.py:~22001–22520` — `@app.route("/api/actions/check_all_<slug>", method="POST")` + `_bg("_check_all_<slug>", "Check All <Label>", _run)`. Grep `@app.route\("/api/actions/check_all_` to enumerate the 13 live routes.

**When it applies:** any new CVE or landscape-wide vuln check. One route + top-nav dd-item + map ctx-item + scripting verb (surface 1) + `_ACTION_LABELS` entry.

### 13. Blank-canvas ctx menu ↔ top-bar Actions-menu parity

**Invariant:** every top-bar `dd-item` must have a sibling map-canvas `ctx-item` with `data-action="map_<same>"` and vice-versa. The operator should be able to trigger landscape-wide actions either way.

- **Top-bar dropdown** ("Actions"): `sapmap_html.py:1105–1114`.
- **Blank-canvas ctx menu** (`showMapCtxMenu(e)` at `:24383`): `sapmap_html.py:1678–1687`.

**When it applies:** any action that is landscape-wide (operates on all systems) and therefore makes sense without a specific target node. Per-node actions do NOT need blank-canvas entries.

### 14. Suggested-next-steps — `getSuggestedActions(n, sid)` at `sapmap_html.py:7285`

Branches on `sysType`, `isAbap`, `isJava`, `isWin`, `hasGwPort`, `hasCve31324`, `pwned`, etc. Returns `[{icon, label, action}, ...]`.

- Rendered as a `.ctx-suggested` div above the ctx-menu at `:8557`, `:8869`, `:8952`.
- Highlight pass at `:8569` adds `.ctx-highlighted` to any `.ctx-item` whose `data-action` matches a suggestion.

**When it applies:** any new feature that has a clear prerequisite ladder — "after check succeeds → suggest exploit", "after RCE → suggest SecStore extract". Add a branch returning the `{icon, label, action}` tuple for the state where this feature becomes the natural next step.

### 15. Phase-progress 5-pip — `renderPhaseProgress(phases)` at `sapmap_html.py:12561`

Expects `phases = [{label, done, active}, ...]`. CSS at `:704`. Called from `showDetails()` at `:12578`.

**When it applies:** every new system-node family (BTP, SCC, HostControl, HANA-DB-user, …) needs its own `computePhases`-style helper feeding `renderPhaseProgress`. Grep `renderPhaseProgress(` for all call sites when adding. Without this the new node family has no progress bar in its detail panel.

### 16. CVE-first menu label convention — pinned by `tests/test_cve_menu_label_format.py`

Regex at `:24`: `^CVE-\d{4}-\d{3,}\s*—` — CVE as leading token, **em-dash** separator (`—`, NOT hyphen `-`, NOT bracketed). Three enumerating arrays:

- `_PER_NODE_CVE_ACTIONS` at `:28` — per-node Scanning ctx-menu.
- `_EXPLOIT_CVE_ACTIONS` at `:39` — per-node Exploitation ctx-menu.
- `_MODAL_CVE_VSEL` at `:47` — "Scan for All Vulnerabilities" modal checkbox ids.

**When it applies:** any new CVE-referencing ctx-menu item. Add it to the right array; the test fails if the label doesn't start with `CVE-YYYY-NNNNN —`. See memory [[gui_cve_label_cve_first]].

### 17. Unit tests — `tests/`

~260 test files. Naming convention: `test_<feature_slug>_<pr_or_issue_num>.py`. Recent examples: `test_sxpg_broken_gateway_shortcircuit_328.py`, `test_snc_diag_probe_false_positive_330.py`, `test_port_scheme_249.py`.

`tests/conftest.py` registers `modules/**` on `sys.path`, so flat imports (`from sapmap_models import ...`) work.

**When it applies:** **always.** Unit tests are never optional, never ❌ on the matrix. If the feature is user-facing it has at least one test file named after its PR or issue number.

## Long-running operations — operator feedback is mandatory

**When it applies:** any backend action whose expected runtime is **> ~5 seconds** (scanner, enumerator, exploit chain, harvester, LPE, hash cracker, bulk RFC call, URL sweep). If in doubt, it probably qualifies.

The operator must see progress as the task runs, not silence followed by a completion line. Silence makes operators click the action twice and file "it's broken" tickets.

**All four signals are required** — a partial subset is not acceptable:

1. **Top-bar active-task tracker.** Register the task via `_bg(f"{sid}:<action>", "Human-readable label", fn)`. The GUI's active-task bar reads the registry and shows the label + a pulse. This is non-negotiable — if a task runs without a `_bg` registration, the operator has no way to see it's alive.

2. **Diagnostic lines at every major phase transition.** Not just start+done. Baseline learning → one line. Per-port start → one line. Per-port done → one line. Per-row completion → one line if the row is a distinct unit (e.g. per-ICM-port, per-instance, per-CVE-sub-probe). Overall done → one summary line with timing + counts + loot paths.

3. **Mid-flight progress lines with the right cadence.** Aim for **10–20 progress lines across the full run**, not one every 100 iterations on a small list. If the total item count is ~170, print every 10 — not every 100 (would only fire once per port). Scale the interval to the total: `interval = max(1, total // 20)`. On a cancellable long run, also emit a line every ~5 s even if no new items completed (operator sees the scan is alive, not deadlocked).

4. **Completion summary line.** Format: `[+] <SID>: <feature> done — <N> <units> in <T>s; <key metric>; loot → <paths>`. The operator reads this line to decide what to do next — it must carry the counts they'd otherwise have to grep the loot file for.

**Example (correct — SICF enumerator after the #322 follow-up fix):**

```
[*] S4H: SICF URL enumeration starting (focused=True, threads=8, timeout=2.0s, sleep=100ms) ...
[*] S4H: SICF baseline learned for http://s4hanadev:8080 (7 probes → 1 signature)
[*] S4H: SICF scanning 170 paths on http://s4hanadev:8080 ...
[*] S4H: SICF progress 10/170 on http://s4hanadev:8080
[*] S4H: SICF progress 20/170 on http://s4hanadev:8080
... (one line every 10 URLs — ~17 lines per port)
[+] S4H: SICF http://s4hanadev:8080 done — 170 paths probed, 12 responses kept, 3 interesting
[*] S4H: SICF baseline learned for https://s4hanadev:8000 ...
... (same pattern for the next port)
[+] S4H: SICF enumeration done — 340 paths × 2 ports, 24 responses kept, 7 interesting, 4 findings emitted; loot → loot/webservices/S4H/urlscan_*.json
```

**Example (broken — initial #322 PR):**

```
[*] S4H: SICF URL enumeration starting (focused=True, threads=8, timeout=2.0s, sleep=100ms) ...
... (silence for 60+ seconds)
```

The operator clicked the action twice because they couldn't tell if it was running. **Caught post-merge during live testing** — the regression gap: the progress callback fired every 100 URLs on a 170-path focused scan = exactly 1 progress line per port, rendered invisible by the per-port baseline latency. Fixed in the follow-up PR; this rule exists to prevent re-discovery.

**Not covered here (but expected):** cancel-check inside the worker loop so the operator can stop a runaway scan, and surfacing errors on the findings bus rather than only in logs.

## Read-only mode classification — mandatory for every new POST/DELETE route

**When it applies:** any new `@app.route(..., method="POST")` or `method="DELETE"` on the Bottle app in `modules/core/sapmap_gui.py`.

Issue #310 found that 150-ish POST/DELETE routes had silently fallen through the `--read-only` gate because adding a route was de-coupled from classifying it. The CI test `tests/test_route_classification_310.py::test_every_post_delete_route_is_classified` now **fails on any unlabelled POST/DELETE**. Fix: add the new route to exactly one of the two module-level sets in `modules/core/sapmap_gui.py`:

- **`WRITE_ROUTES`** — the route creates users, uploads files, runs OS commands, mints tokens, plants persistence, hits auth counters, drops credentials, extracts secrets from the target, reads sensitive tables via RFC, or is a vulnerability check that executes / uploads / disrupts.
- **`READ_ONLY_SAFE`** — the route only mutates local GUI / in-memory state (no packet to the target) OR sends packets but does NOT change target state, drop credentials, create files, execute commands, or risk account lockout.

**When in doubt: `WRITE_ROUTES`** (fail-closed by default). PR A1 flipped the gate to **default-deny**: a POST/DELETE whose path is NOT in `READ_ONLY_SAFE` is refused in `--read-only`, whether or not it is in `WRITE_ROUTES`. Omitting a new route from BOTH sets fails CI (the classification test) AND blocks the route under `--read-only` (the gate itself). A new scan that sends unauth probe bytes is typically SAFE; a check that sends a `whoami` or uploads a ZIP is DESTRUCTIVE even when its docstring says "detection only".

**Cleanup-shaped routes.** PR C set the precedent that some target-touching routes can live in `READ_ONLY_SAFE` as **restorative** actions (undo SAPMAP's own side effects). Those routes MUST be backed by a defense-in-depth guard that structurally refuses to touch anything SAPMAP didn't create — look at `modules/ops/sapmap_cleanup.py:_is_sapmap_managed_username` for the pattern (SAPMAP-prefix whitelist + SID-scoped schema match). Without that guard, the "restorative only" claim doesn't hold and the route belongs in `WRITE_ROUTES`.

**Do NOT** rely on the issue reporter's rationale — the three invasive checks (`check_gw` runs whoami, `check_cve_2025_31324` uploads a ZIP, `check_cve_2022_22536` can desync the ICM) were initially mis-labelled SAFE by a classifier agent reading surface docstrings. Read the handler. Follow the module chain.

## Anti-patterns

- **Retrofitting the matrix after the PR is drafted.** Forces awkward conversations about which boxes to skip and tempts you to "just open a follow-up for the report section". Build the matrix FIRST.
- **Duplicating `_post_exploit_enrichment` calls in autopwn.** Hook inside the enrichment function; the wave loop calls it from ~12 sites already.
- **Top-bar Actions dd-item with no blank-canvas ctx-item twin (or vice-versa).** The invariant is symmetric — both or neither. Pick one and surface 13 is wrong.
- **Menu item disabled with no `hints` entry.** Grey-out with no tooltip is operator-hostile.
- **Menu item irrelevant for a node type, but gated by `rules` (disabled) instead of `hidden` (removed).** Use `hidden` for structural non-applicability; use `rules` for state-dependent availability.
- **New system-node family without extending `SAPMAPState.stats` (surface 9).** Status bar silently under-reports.
- **New system-node family without `renderPhaseProgress` wiring (surface 15).** Detail panel looks half-built.
- **CVE in a ctx-menu label but not at the start of the line.** The test pins this; CI will fail.

## Verification before you report "done"

- `pytest tests/` passes (no regressions in the 5475-test suite).
- `grep -r "<new verb or label>" .` surfaces hits in every ✅ row of the matrix.
- The matrix in your reply has no missed ✅ rows.
- Memory [[feature_surfacing_checklist]] is the pointer; this skill is the canonical content.
