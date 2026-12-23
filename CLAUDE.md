# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

SAPMAP (SAP Landscape Attack Path Mapper) is a security research tool for SAP NetWeaver environments. It discovers SAP systems, maps RFC trust relationships, executes known exploits (Gateway SAPXPG unauth RCE, 10KBLAZE MS betrusted chain, CVE-2025-31324, etc.), and visualizes the attack surface as an interactive web map. Requires written authorization before use — see `DISCLAIMER.md`.

## Commands

```bash
# Install dependencies
pip3 install -r requirements.txt

# Optional: enable authenticated RFC operations
export LD_LIBRARY_PATH=/opt/nwrfcsdk/lib:$LD_LIBRARY_PATH

# Launch with GUI (pywebview or browser fallback)
python3 sapmap.py

# Launch with SAP NW RFC SDK path
python3 sapmap.py --sdk /opt/nwrfcsdk/lib

# CLI-only (no GUI)
python3 sapmap.py --no-gui --targets 10.0.0.0/24 --fast

# Run a scripted scenario
python3 sapmap.py --script scripts/demo_10kblaze.yaml

# Run all tests
pytest tests/

# Run a single test file
pytest tests/test_models.py

# Run a single test
pytest tests/test_models.py::test_credentials_roundtrip
```

No build step, no linting config, no pre-commit hooks.

## Architecture

### Entry & State

- **`sapmap.py`** — CLI parsing, Bottle HTTP server launch, GUI window management
- **`modules/core/sapmap_state.py`** — Session persistence via `.sapmap` JSON files; RFC cache; loot directory management
- **`modules/core/sapmap_models.py`** — Core dataclasses (`SAPNode`, `RFCConnection`, `Credentials`, `SAPMAPState`); all support `to_dict()` / `from_dict()` for JSON serialization
- **`modules/core/sap_port_scheme.py`** — Canonical SAP port-number scheme (the single source of truth for 32NN dispatcher / 33NN gateway / 36NN MS / 3NN13 HANA SystemDB / 5NN13 Java P4 / etc.); `sapmap_config.FAST_SCAN_PORT_PATTERNS` derives from it, and the GUI mirrors it as `SAP_PORT_SCHEME_JS` for per-port tooltips (parity-tested)

### GUI & Visualization

- **`modules/core/sapmap_gui.py`** — 60+ Bottle REST API routes; spawns background threads for long-running operations; GUI polls for state changes (no callbacks). Module-level `WRITE_ROUTES` + `READ_ONLY_SAFE` frozensets classify every POST/DELETE (issue #310 PR A0); `tests/test_route_classification_310.py` fails CI if a new POST/DELETE route lands without a label. **PR A1 (issue #310 follow-up)** flipped the `_readonly_gate` from deny-by-WRITE_ROUTES to **fail-closed-unless-in-READ_ONLY_SAFE**: any POST/DELETE not explicitly listed is refused in `--read-only`. Only the two methods are gated; `_GATED_METHODS = frozenset({"POST", "DELETE"})`. The 403 payload (`{"error":"read_only_mode","message":...,"route":...}`) is a frontend contract — keep its shape stable. **PR C (issue #310 follow-up)** moved `/api/node/<sid>/cleanup` and `/api/actions/cleanup_all` from `WRITE_ROUTES` to `READ_ONLY_SAFE`: removing SAPMAP-created users is a restorative action, not new attack surface. The thesis is enforced by a defense-in-depth guard in `modules/ops/sapmap_cleanup.py` (`_is_sapmap_managed_username`) that refuses to `BAPI_USER_DELETE` any username not starting with `SAPMAP_USER_PREFIX`, plus a SID-scoped schema check in `_delete_user_via_dbcon` that refuses cross-SID DELETEs on shared-HANA tenants. Banner, argparse help, and mode-badge tooltip all reflect that cleanup remains available in `--read-only`. **PR D (issue #310 follow-up)** flipped `AutoPwnConfig.include_dbcon_pivot` from `True` to `False` (phase 4b creates SAPMAP00 on hdbcli-reachable HANA tenants and dumps USR02/USR04/UST04/USRBF2 — now opt-in, forwarded by the GUI route + MCP `autopwn` tool + script `autopwn` action), wired the three PR B passive variants into the script dispatcher (`check_gw_passive` / `check_cve_31324_passive` / `check_cve_22536_passive`), and added two detection-only macros (`java_pipeline_detect`, `abap_pipeline_detect`) whose sub-steps all dispatch to routes in `READ_ONLY_SAFE`. The existing `java_pipeline` macro's docstring was corrected (pre-PR-D it falsely claimed "All steps are read-only / passive"; in reality steps 2-5 drop JSP webshells via the live CVE-2025-31324 chain).
- **`modules/core/sapmap_html.py`** — Single-page app with SVG-based interactive map; drag-drop node repositioning; no external JS dependencies
- **`modules/core/sapmap_report.py`** — Engagement reports (Markdown + self-contained HTML) with KPI cards, SVG landscape snapshot, trust-chain analysis
- **`modules/core/sapmap_diff.py`** — Color-coded diff between two `.sapmap` snapshots

### Discovery

- **`modules/discovery/sapmap_scanner.py`** — Fast mode (dispatcher 32XX + gateway 33XX ports only) or deep mode via SAPology integration
- **`modules/discovery/sapmap_rfc.py`** — Authenticated RFC operations: BAPI calls, `RFC_READ_TABLE`, destination management, user creation
- **`modules/discovery/sap_default_creds.py`** — 16 default credential tests via DIAG; sequential to minimize lockout risk
- **`modules/discovery/sapmap_scc_*.py`** — SAP Cloud Connector TLS fingerprint, version detection, CVE bucketing, relay reachability
- **`modules/discovery/sap_sicf_paths.py` + `sap_sicf_enum.py`** — SICF / ICM Webservice URL enumeration (issue #322). Pure-stdlib HTTP/1.1 client with TLS + SAProuter tunnel (module-level `Semaphore(8)` cap), header-whitelist builder (no Authorization/Cookie/Upgrade), 7-probe baseline-200 learning catches custom 200-with-error-page handlers, HEAD verb-tampering on 401, 19 interesting-URL rules bound to CVE-2010-5326/2020-6207/2020-6286/2020-6308/2021-33690/2024-41730/2025-31324 plus admin-page/admin-CVE paths. Cross-module CVE dedup demotes to INFO when a dedicated check already fired. Focused list ≈170 paths (default) / full list 1633 paths (opt-in). Loot: `loot/webservices/<SID>/urlscan_<scheme>_<port>_<ts>.json` mode 0600. Node field: `SAPNode.webservice_scan` (capped 500, truncated flag).

### Exploitation

- **`modules/exploitation/sapmap_exploit.py`** — Orchestrator for user creation + propagation across the landscape
- **`modules/exploitation/sap_gw_xpg_standalone.py`** — Pure-Python Gateway SAPXPG exploit (unauth `STARTED_PRG=sapxpg` via permissive `reginfo`/`secinfo`; SAP Note 1408081 / CVE-2019-0330)
- **`modules/exploitation/sap_ms_betrusted.py` + `sap_betrusted_chain.py`** — Message Server internal port exploitation (CVE-2020-6207)
- **`modules/exploitation/sap_cve_2025_31324.py`** — VisualComposer JSP webshell deployment via chunked-base64 file writes
- **`modules/exploitation/sap_cve_2025_42884.py`** — SAP NetWeaver AS Java Enterprise Portal PCM admin WS unauthenticated JNDI injection → RMI deserialization RCE (SAP Note 3660969 / CVE-2025-42884). Detection via a benign JNDI timing oracle (no serialized object sent); gated RCE reuses the CVE-2025-31324 SAPojoChain gadget over a `_JRMPReturnServer`; `drop_cve_2025_42884_shell` (in `sapmap_exploit`) drops the shared `_JSP_WEBSHELL` for captured-output post-ex, so the OS-exec dispatcher, File Browser and JDBC-JSP deploy all run over it on a 42884-only box (Windows)
- **`modules/exploitation/sap_db_sql_writers.py`** — Multi-DB SQL generator (HANA, MSSQL, Oracle, MaxDB, DB2) for user creation via OS command injection
- **`modules/exploitation/sap_dpmon_sapstar.py`** — dpmon virtual SAP\* activation primitive (SAP Note 3303172, kernel ≥ 790, ABAP-only).  Pure-shell pipeline that walks `dpmon`'s menu via piped stdin, captures the one-time password, returns a parsed dict.  Caller-supplied `exec_fn(cmd) -> str` adapts to any OS-exec channel (GW SAPXPG for unauth Phase-2 exploit, SXPG_STEP_XPG_START for authenticated LPE)

### Post-Exploitation & Lateral Movement

- **`modules/postex/sapmap_lpe.py`** — LPE framework with decorator-registered methods; key methods: `bapi_profiles_assign` (direct RFC → SAP_ALL) and `webgui_rsbdcos0` (WebGUI SQL injection, bypasses S_RFC by running in dialog mode)
- **`modules/postex/sapmap_chain.py`** — BFS over RFC adjacency graph from entry points; ranks paths by severity (CRITICAL/HIGH/MEDIUM/LOW)
- **`modules/postex/sapmap_cua_hash_harvest.py`** — Central User Administration IDoc hash harvester (issue #337). Reads EDIDC/EDIDD for `MESTYP='USERCLONE'` IDocs (or calls `IDOC_READ_COMPLETELY` when `S_RFC` on function group EDI1 is available), parses `E1BPLOGOND` at offsets 53/16 (BCODE), 70/40 (PASSCODE), 111/255 (PWDSALTEDHASH), and writes `loot/cua_hashes/<SID>_cua_{bcode,passcode,pwdsaltedhash,history}_{ts}.jtr` + a JSONL sidecar — all 0600. Detects CUA role via `USZBVSYS` (central) / `EDIDC DIRECT='2'` (child). Modern CODVN=H kernels may leave BCODE/PASSCODE empty, so each non-empty hash routes to its own JTR-format file.

### Data Extraction

- **`modules/data_extraction/sapmap_secstore.py`** — ABAP RSECTAB decryption using SAP's proprietary RSECCipher (8-round Feistel over 3DES); 5-method fallback chain
- **`modules/data_extraction/sap_java_secstore*.py`** — Java SecStoreFS decryption; server-side JSP + offline 3DES
- **`modules/data_extraction/sap_btp.py`** — SAP BTP token parsing; destination-service enumeration; cleartext credential extraction; unknown backends materialize as `BTPDISC_*` placeholder nodes
- **`modules/data_extraction/sap_oa2c.py`** — ABAP OA2C OAuth2 profile mining via DDIF_FIELDINFO_GET → RFC_READ_TABLE → RFC_ABAP_INSTALL_AND_RUN fallback chain

### Protocols

- **`modules/protocols/sap_rfc_ctypes.py`** — ctypes wrapper for SAP NW RFC SDK; lazy-loaded so unauthenticated features work without it
- **`modules/protocols/sap_rsec_cipher.py`** — SAP RSECCipher with proprietary DES S-boxes
- **`modules/protocols/sap_saprouter.py`** — SAProuter NI_ROUTE tunnel; transparently wraps all RFC/scan/exploit operations
- **`modules/protocols/sap_rfc_system_info.py`** — Unauthenticated probing via three methods: V6 single-packet, V2 error-leak, Chipik-style
- **`modules/protocols/sap_wsrfc_probe.py`** — Pre-auth WebSocket-RFC endpoint fingerprint (issue #305 PR 1). Pure-stdlib (`socket` + `ssl` + `hashlib` + `base64`) WS Upgrade probe at `/sap/bc/rfc`; classifies into `confirmed_wsrfc` (HTTP 101 + crypto-valid `Sec-WebSocket-Accept` per RFC 6455) / `endpoint_disabled` / `upgrade_denied` / `non_sap` / `error`. TLS-autodetected per port. **Authenticated** wsRFC calls (issue #305 PR 2) are threaded through `_wsrfc_params_for(node)` in `sapmap_rfc.py` — the single gating helper that parses `node.wsrfc_override` (full URL OR bare path) and the scanner's `wsrfc_info` dict into saprfclib's `wshost`/`wsport`/`ws_path`/`ws_tls_verify` kwargs. The seam fires in `_get_connection`, `rfc_check_credentials` and the new `rfc_system_info_over_wsrfc` sibling; wsRFC + SNC / wsRFC + SAProuter conflicts are warned-and-skipped (mutually exclusive). The pure saprfclib backend is forced for wsRFC calls because NW RFC SDK < 7.53 lacks the ini keys. **UCON caveat (issue #305 PR 4):** wsRFC has its own UCON scenario separate from the classic CPIC-RFC scenario — an FM whitelisted on the CPIC scenario is blocked over wsRFC until explicitly added to the WebSocket-RFC scenario (see `tests/test_wsrfc_chain_audit.py` + wiki chain-compatibility matrix). The audit also pinned the invariant that every authenticated-RFC primitive funnels through `_get_connection(node, creds)`; the sole known violator is `rfc_replay_ticket` in `sap_ticket_propagate.py` (builds a raw `RFCConnection(**conn_params)` with a `mysapsso2=` cookie — operators wanting wsRFC-only MYSAPSSO2 replay should use the HTTP channel `http_replay_ticket`). **SAProuter asymmetry fix (issue #305 PR 5):** PR 1's scanner can tunnel the WS Upgrade over SAProuter `NI_RAW_IO talk_mode=1`, but `saprfclib` can't tunnel authenticated wsRFC the same way (it wants HTTP CONNECT, not NI_ROUTE). PR 5 adds a `via_saprouter` tag on `wsrfc_info` and a `_wsrfc_resolve_route(node, prefer="")` helper that dispatches wsRFC / cpic_fallback_via_router / legacy / snc_override / error routes — so tunnel-scanned endpoints fall back to classic CPIC + SAProuter instead of a silent direct-dial attempt. Operator opt-outs: `wsrfc_override` and `prefer="wsrfc"` (authed-seam kwarg lands in the escape-hatch follow-up).

### Module Path Registration

`modules/__init__.py` appends every subpackage directory to `sys.path` at import time. This allows flat imports (`from sapmap_models import ...`) anywhere in the codebase regardless of caller location. Tests rely on `tests/conftest.py` doing the same path registration.

## Key Conventions

**Single SAPMAP user/password:** All exploit methods use a hardcoded credential (`SAPMAP00` / `Andinyougo123!`) with pre-computed password hashes embedded in `modules/core/sapmap_config.py`. This avoids needing the RFC SDK just to hash a password.

**Multi-method fallback chains:** When a primary method fails (e.g. SecStore extraction, RFC probing), code silently tries the next method rather than erroring. Understand the full chain before concluding a method is "broken."

**Lazy imports:** `pyrfc`, `pyyaml`, `pyjks`, `pywebview`, and `pycryptodome` are only imported when the feature requiring them is invoked. Import errors surface at use time, not startup.

**State file format:** `.sapmap` files are plain JSON — safe to inspect and manually edit. Auto-saved on exit; Ctrl+S triggers a manual save via the GUI.

**Artifacts:** `states/` (session files) and `loot/` (extracted secrets, hashes, reports) are gitignored and created at runtime.
