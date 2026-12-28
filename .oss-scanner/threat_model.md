# Threat model

SAPMAP is an **offensive** security tool: an authorized operator runs it against SAP NetWeaver systems
they have **written permission** to test (see `DISCLAIMER.md`). That it discovers, exploits and pivots
through SAP — unauthenticated Gateway RCE, 10KBLAZE, CVE-2025-31324 webshells, user creation, SecStore
decryption, LPE — is the **intended function of the tool, not a vulnerability in it**. Please do not
report SAPMAP's ability to attack a SAP target.

The assets this threat model protects are the **operator's own machine and browser**, and the integrity
of the engagement data. The two parties SAPMAP must not trust are:

1. the **SAP target**, which may be attacker-controlled, a honeypot, or already compromised, and whose
   every response (RFC payloads, HTTP/TLS bytes, Message-Server replies, SecStore blobs, IDoc records,
   SOAP/SICF pages, table rows) is **untrusted input** flowing back into SAPMAP's parsers; and
2. an **untrusted web origin** — a page in the operator's browser while SAPMAP's local GUI server is
   running (CSRF / DNS-rebinding / reflected- or stored-XSS reaching the localhost API).

## What this project does and where untrusted input enters

SAPMAP is pure Python. Entry points, in rough order of exposure:

- **The GUI HTTP server** — `modules/core/sapmap_gui.py` (60+ Bottle REST routes) plus the single-page
  app it serves, `modules/core/sapmap_html.py`. Bound to localhost by default. This is the richest
  attack surface because it can both *read engagement loot* and *launch exploits*. Relevant existing
  controls, all in scope for regressions: the default localhost bind + `Host`/Origin checks against
  DNS-rebinding, the CSRF protection, the optional `--auth` gate, the per-request authentication-failure
  limiter, and the `--read-only` route gate (issue #310): `_GATED_METHODS = {"POST","DELETE"}`,
  fail-closed unless a route is in `READ_ONLY_SAFE`, pinned by
  `tests/test_route_classification_310.py`. Any new POST/DELETE that is not classified, or a route that
  mutates a target but is listed as read-only-safe, is a finding.
- **Wire-format parsers consuming target bytes** — `modules/protocols/` (RFC ctypes + pure RFC,
  SAProuter NI, RSECCipher, wsRFC/HTTP probes), `modules/discovery/` (scanner, SICF/ICM enumerator, SCC
  fingerprint, default-cred DIAG), `modules/data_extraction/` (ABAP + Java SecStore, BTP token parsing,
  OA2C, the TLS/PQC probe), and `modules/postex/` (CUA IDoc hash harvester). These decode
  attacker-influenced lengths, offsets, compressed blobs and XML.
- **Loot and state handling** — `modules/core/sapmap_state.py` and every `loot/` writer. Loot is
  secret-bearing and must be created `0600`; filenames are often derived from target-supplied values
  (SID, host, instance), so path components must be sanitized — a target that names itself
  `../../something` must not cause a write outside the loot/states tree.
- **The `.sapmap` state file** — plain JSON (no `pickle`), loaded via `from_dict`. A hand-edited or
  swapped state file is operator-trusted input, but malformed/hostile JSON must fail safely, not crash
  or execute.
- **The MCP server** — `modules/mcp/sapmap_mcp_server.py` exposes tools to an LLM; its `--read-only`
  guard (`_read_only_guard()`) must gate every state-mutating tool, matching the GUI gate.
- **The scripting engine** — `modules/automation/sapmap_script.py` runs operator-supplied YAML/JSON
  playbooks (operator-trusted), but its `DESTRUCTIVE_ACTIONS` set must correctly mark every verb that
  mutates a target so `--confirm` is enforced.

## Components that matter most / least

**Most:**

- `modules/core/sapmap_gui.py` — route auth, the read-only gate, CSRF/DNS-rebind defenses, any route
  that reflects target data or reads/writes operator files.
- `modules/core/sapmap_html.py` — **XSS**: it renders target-derived strings (SIDs, banners, hostnames,
  URLs, table values, SNC names scraped from the wire) into the DOM. Output that is not escaped before
  insertion is in scope, because a scanned-in payload executing in the GUI can then drive the local API.
- The target-byte parsers listed above — length/offset handling, decompression limits (the
  `RFC_READ_TABLE` / SAPCOMPRESS path has a history of multi-frame bugs), any `xml` parsing that could
  be XXE, and any `re` pattern applied to large attacker-controlled strings (ReDoS).
- `modules/core/sapmap_state.py` + loot writers — file permissions (`0600`) and path-traversal via
  target-derived names.

**Least / out of scope:**

- The vendored local-privilege-escalation PoCs (`DirtyWrap` kTLS, the Windows and Linux LPE gadgets) —
  these are intentionally dangerous third-party exploit payloads vendored from upstream PoCs; dangerous
  code in them is by design, not a SAPMAP defect.
- The hardcoded `SAPMAP00` / fixed password and the pre-computed password hashes in
  `modules/core/sapmap_config.py` — a documented design choice (so the tool need not load the native
  RFC SDK just to hash a password), not a leaked secret.
- `tests/`, `scripts/` demo playbooks, docs, and the `README`.
- The native SAP NW RFC SDK and the optional extras (pyjks, hdbcli, python-pam) — not shipped in the
  image.

## How to exercise it

The repository is at `/src` and the dependencies are installed into the image's system Python.
`tests/conftest.py` registers `modules/**` on `sys.path`, so flat imports work during collection.

- Full suite: `cd /src && pytest tests/ -q` (~6000 tests across ~280 files; takes several minutes).
- A single file / test: `pytest tests/test_route_classification_310.py -q`,
  `pytest tests/test_models.py::test_credentials_roundtrip -q`.
- Everything runs **offline**: unauthenticated probes and wire parsers are driven by synthetic byte
  strings and in-process fakes, the GUI by a localhost test client — no test contacts a live SAP system,
  which is why the audit needs no network.
- To reason about the GUI attack surface, start from the `WRITE_ROUTES` / `READ_ONLY_SAFE` frozensets
  and the auth/CSRF middleware in `modules/core/sapmap_gui.py`, and the HTML string-building helpers in
  `modules/core/sapmap_html.py`.

## How you rate severity

Rate by what an **untrusted target** or an **untrusted web origin** gains against the **operator**, not
by what SAPMAP does to an authorized target.

- **Critical** — a malicious SAP target achieves code execution or arbitrary file **write** on the
  operator's host through a parser or loot path; or a web page in the operator's browser drives the
  local GUI API (CSRF / DNS-rebinding / XSS → API) into launching an exploit, creating a user, running
  an OS command, or writing/reading arbitrary files.
- **High** — stored XSS in the GUI from target-controlled data that runs when the operator views a
  scanned node (pivotable to the local API); path traversal letting a target write inside, or read from
  outside, the loot/states tree; a bypass of the `--auth` gate or the `--read-only` / MCP read-only
  gate (including a state-mutating POST/DELETE missing from the classification, or a target-mutating
  route wrongly listed as read-only-safe); a secret written world-readable.
- **Medium** — a malicious target crashes or hangs SAPMAP (unhandled parser exception, ReDoS,
  decompression bomb, unbounded allocation) denying the operator their session; SSRF beyond the intended
  SAProuter scope; a CSRF-able state change with limited impact.
- **Low** — disclosure of non-secret engagement metadata across a boundary; a secret or credential
  written to a log file.

Every report should name which untrusted party is the attacker (target vs. web origin), the exact
entry point (route, parser, filename builder), and a reproduction that runs offline against the built
image (a crafted byte string, a forged cross-origin request, or a crafted node field), not a scenario
that needs a real SAP system.

## Anything to leave alone

- SAPMAP exploiting, scanning, creating users on, deploying webshells to, or extracting secrets from a
  **SAP target** — the whole point of the tool, performed only under the written authorization its
  `DISCLAIMER.md` requires.
- The vendored LPE PoC payloads and their inherent danger.
- The fixed `SAPMAP00` credential and embedded password hashes.
- Findings that require the operator to deliberately run SAPMAP against their own host, to pass
  `--no-gui`/CLI flags hostilely, or to feed a hand-crafted hostile `.sapmap`/playbook — those inputs
  are operator-trusted. (A malformed state/playbook that crashes rather than fails cleanly is at most
  Low.)
- Reports that need a non-default, deliberately unsafe configuration (e.g. binding the GUI to `0.0.0.0`
  with `--auth` disabled) with no demonstrated attacker path.
- Third-party dependency CVEs with no demonstrated exploit path inside SAPMAP.
