"""Critical-finding bus for SAPMAP.

Independent of the GUI so scanner / exploit modules can call
``emit_finding(...)`` regardless of whether the pywebview frontend is
running.  The GUI attaches a listener at start-up so findings appear
inline in the banner, in the session drawer, and (highlighted) in the
console log.

Severities:
    CRITICAL  red     — pwned / SAP_ALL user / SecStore grabbed / RCE confirmed
    HIGH      orange  — vulnerability confirmed (GW / MS / SAProuter / CVE-2025-31324)
    MEDIUM    yellow  — elevated exposure short of full compromise
    INFO      blue    — informational chain / trust edge / impact hit

``emit_finding`` is cheap + idempotent: repeated calls with the same
(severity, node, msg) tuple within 60s are deduplicated.
"""
from __future__ import annotations

import threading
import time
from typing import Callable, Dict, List, Optional

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "INFO")

_findings: List[Dict] = []
_lock = threading.Lock()
_next_id = 1

_listeners: List[Callable[[Dict], None]] = []
_dedupe_window = 60.0          # seconds
_max_buffered = 500            # ring-buffer soft cap


def register_listener(fn: Callable[[Dict], None]) -> None:
    """Register a callback invoked synchronously for every new finding.

    The GUI uses this to feed the console-line renderer; CLI users get
    the stdout print regardless.  Exceptions in listeners are swallowed
    so a broken UI never stalls exploit progress.
    """
    _listeners.append(fn)


# Optional reference to the live SAPMAPState.  When set, every CRITICAL
# / HIGH bus event with a matching node.sid is also persisted as a
# Finding dataclass entry on that SAPNode — so the "View Findings"
# panel and the engagement report pick it up automatically without
# requiring every emit_finding callsite to thread `state` through.
_state_ref = None


def attach_state(state) -> None:
    """Tell the findings bus which SAPMAPState to mirror persistent
    findings into.  Pass None to detach (e.g. when loading a new
    state file).  Idempotent."""
    global _state_ref
    _state_ref = state


_PERSIST_SEVERITIES = ("CRITICAL", "HIGH")


def _persist_to_node(record: Dict) -> None:
    """Append a Finding dataclass entry to the matching SAPNode for
    CRITICAL / HIGH bus events.  Deduped by name (the bus message)."""
    if _state_ref is None:
        return
    sev = record.get("severity", "")
    if sev not in _PERSIST_SEVERITIES:
        return
    sid = record.get("node", "")
    try:
        node = _state_ref.get_node(sid)
    except Exception:
        node = None
    if not node:
        return
    msg = record.get("msg", "")
    if not msg:
        return
    # Dedup by exact name match — repeated runs of the same probe
    # shouldn't grow the list every time.
    if any(getattr(f, "name", "") == msg for f in (node.findings or [])):
        return
    try:
        from sapmap_models import Finding, Severity
        sev_enum = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH":     Severity.HIGH,
        }.get(sev, Severity.HIGH)
        desc_parts = []
        if record.get("cve"):
            desc_parts.append(f"CVE / ref: {record['cve']}")
        if record.get("ref"):
            desc_parts.append(f"Detected via: {record['ref']}")
        # Carry the structured remediation through from the bus record
        # so the persistent Finding renders fix-guidance the same way
        # the live drawer does.  Empty dict => no remediation yet (e.g.
        # callsite hasn't been wired with attack_capability).
        rem = record.get("remediation") or ""
        node.findings.append(Finding(
            name=msg,
            severity=sev_enum,
            description=" · ".join(desc_parts),
            detail=record.get("ref", ""),
            remediation=rem,
            attack_techniques=list(record.get("attack_techniques", [])),
            compliance_tags=list(record.get("compliance_tags", [])),
        ))
    except Exception:
        # Persistence is best-effort.  The bus + console output are
        # unaffected if this branch errors.
        pass


def emit_finding(severity: str, node: str, msg: str,
                 cve: Optional[str] = None,
                 ref: Optional[str] = None,
                 meta: Optional[Dict] = None,
                 attack_capability: Optional[str] = None,
                 attack_techniques: Optional[List[str]] = None,
                 compliance: Optional[List[str]] = None,
                 persist_node: bool = True,
                 ) -> Optional[Dict]:
    """Publish a finding.  Returns the stored record, or None if dropped
    (e.g. severity rejected, or deduped against a recent identical entry).

    ATT&CK tagging: pass ``attack_capability="exploit.cve_2020_6287"`` (a
    key from modules.core.sapmap_attack.CAPABILITY_MAP) and the resolved
    technique IDs are stored on the record under ``attack_techniques``.
    The kwarg is optional — existing callsites continue to work and
    their findings carry no ATT&CK tags until updated.

    Compliance tagging (issue #28): the SAME ``attack_capability`` key also
    resolves compliance-framework IDs (SOX/GDPR/NIS2/ISO27001/DORA) via
    modules.core.sapmap_compliance, stored under ``compliance_tags`` — so a
    callsite already wired for ATT&CK gets compliance tags for free.  An
    explicit ``compliance=[...]`` list is merged in on top.
    """
    sev = (severity or "").strip().upper()
    if sev not in SEVERITIES:
        sev = "INFO"
    node = (node or "").strip() or "?"
    msg = (msg or "").strip()
    if not msg:
        return None

    # Resolve ATT&CK technique IDs.  Caller may supply either the
    # capability key (preferred — keeps mappings centralised) or a
    # raw list of T-IDs.  We accept both and merge.
    resolved_techniques: List[str] = []
    if attack_capability:
        try:
            from sapmap_attack import techniques_for
            resolved_techniques.extend(techniques_for(attack_capability))
        except Exception:
            pass
    if attack_techniques:
        for tid in attack_techniques:
            if tid and tid not in resolved_techniques:
                resolved_techniques.append(tid)

    # Resolve compliance-framework tags (issue #28) — anchored on the same
    # capability key as ATT&CK, plus any explicit list the caller supplies.
    resolved_compliance: List[str] = []
    if attack_capability:
        try:
            from sapmap_compliance import frameworks_for
            resolved_compliance.extend(frameworks_for(attack_capability))
        except Exception:
            pass
    if compliance:
        for fid in compliance:
            if fid and fid not in resolved_compliance:
                resolved_compliance.append(fid)

    # Resolve structured remediation from the catalog — same capability
    # key as ATT&CK so we get hardening guidance for free on every emit
    # that's already been wired with attack_capability=.
    remediation_dict: Dict = {}
    if attack_capability:
        try:
            from sapmap_remediation import to_dict as _rem_to_dict
            remediation_dict = _rem_to_dict(attack_capability)
        except Exception:
            pass

    now = time.time()
    global _next_id
    with _lock:
        # Dedupe: skip if an identical entry was raised in the dedupe window.
        for existing in reversed(_findings):
            if now - existing["ts"] > _dedupe_window:
                break
            if (existing["severity"] == sev
                    and existing["node"] == node
                    and existing["msg"] == msg):
                return None

        record = {
            "id": _next_id,
            "ts": now,
            "severity": sev,
            "node": node,
            "msg": msg,
            "cve": cve or "",
            "ref": ref or "",
            "meta": dict(meta or {}),
            "attack_capability":  attack_capability or "",
            "attack_techniques":  resolved_techniques,
            "compliance_tags":    resolved_compliance,
            "remediation":        remediation_dict,
        }
        _next_id += 1
        _findings.append(record)
        if len(_findings) > _max_buffered:
            # Drop the oldest — the API cursor is monotonic on id, not index.
            del _findings[:len(_findings) - _max_buffered]

    # Mirror CRITICAL / HIGH events onto the matching SAPNode so the
    # "View Findings" panel + the engagement report carry them without
    # the operator having to hunt through the bell-icon log.  Runs
    # outside the lock so a slow state mutation doesn't stall further
    # emits.
    # persist_node=False lets a callsite that appends its OWN (richer) node
    # Finding opt out of the auto-mirror, so one detection does not land twice
    # on the node (issue #151).  Default True keeps every emit-only callsite's
    # node finding.
    if persist_node:
        try:
            _persist_to_node(record)
        except Exception:
            pass

    # 1. Visible to operators running the CLI scanner directly.
    emoji = {"CRITICAL": "!!!", "HIGH": "!!", "MEDIUM": "!", "INFO": "*"}[sev]
    try:
        print(f"[{emoji}FINDING {sev}{emoji}] {node}: {msg}"
              + (f"  ({cve})" if cve else ""))
    except Exception:
        pass

    # 2. GUI listeners — banner, drawer, console highlight.
    for fn in list(_listeners):
        try:
            fn(dict(record))
        except Exception:
            pass

    return record


def get_since(cursor_id: int) -> Dict:
    """Return {'findings': [...], 'cursor': <last id>} for polling APIs."""
    with _lock:
        newer = [dict(r) for r in _findings if r["id"] > cursor_id]
        last_id = _findings[-1]["id"] if _findings else cursor_id
    return {"findings": newer, "cursor": last_id}


def clear() -> None:
    """Wipe the findings buffer (called when a new scan begins)."""
    with _lock:
        _findings.clear()


def snapshot() -> List[Dict]:
    """Return a JSON-safe copy of the full findings buffer.

    Used by state save/load so a reopened .sapmap session still has the
    banner/drawer/bell history from the run that produced it.
    """
    with _lock:
        return [dict(r) for r in _findings]


def _sanitize_loaded_record(r: Dict) -> Optional[Dict]:
    """Coerce one loaded finding record to a safe, well-typed shape.

    A ``.sapmap`` is attacker-controllable, and its ``_findings`` records
    flow straight into the GUI (``sapmap_html.renderFindings``).  The
    client escapes the string sinks at render time (issue #268), but we
    also harden the trust boundary here:

    * ``id`` -> int.  It is interpolated UNQUOTED into an inline handler
      (``onclick="dismissFinding(${id})"``), so a non-int string would be
      a script-injection sink that the render-side string escaping does
      not cover.
    * ``severity`` -> one of the known labels (else ``INFO``); it drives a
      CSS class and the banner filter.
    * remaining string fields coerced + length-capped; list / dict fields
      type-checked.  Unknown keys are preserved untouched (harmless; not
      rendered into a dangerous context).
    """
    if not isinstance(r, dict):
        return None

    def _s(v):
        return "" if v is None else str(v)

    out = dict(r)
    try:
        out["id"] = int(r.get("id", 0))
    except (ValueError, TypeError):
        out["id"] = 0
    sev = _s(r.get("severity", "INFO")).upper()
    out["severity"] = sev if sev in SEVERITIES else "INFO"
    try:
        out["ts"] = float(r.get("ts", 0) or 0)
    except (ValueError, TypeError):
        out["ts"] = 0.0
    out["node"] = _s(r.get("node"))[:128]
    out["msg"] = _s(r.get("msg"))[:4000]
    out["cve"] = _s(r.get("cve"))[:64]
    out["ref"] = _s(r.get("ref"))[:256]
    out["attack_capability"] = _s(r.get("attack_capability"))[:128]
    at = r.get("attack_techniques")
    out["attack_techniques"] = (
        [str(t)[:32] for t in at][:64] if isinstance(at, list) else [])
    ct = r.get("compliance_tags")
    out["compliance_tags"] = (
        [str(t)[:64] for t in ct][:64] if isinstance(ct, list) else [])
    out["meta"] = r.get("meta") if isinstance(r.get("meta"), dict) else {}
    out["remediation"] = (
        r.get("remediation") if isinstance(r.get("remediation"), dict) else {})
    return out


def load_snapshot(records: List[Dict]) -> None:
    """Replace the buffer from a previous snapshot().

    Re-anchors the id counter past the loaded max so new findings from
    subsequent actions stay strictly increasing (cursor-based polling
    depends on monotonic ids).  Does NOT re-fire listeners — the caller
    is loading historical data, not reporting new events.

    Every record is passed through :func:`_sanitize_loaded_record` first
    (issue #268): a ``.sapmap`` is untrusted input and its findings feed
    the GUI, so ids are coerced to int and fields are type-normalised at
    this trust boundary.
    """
    global _next_id
    with _lock:
        _findings.clear()
        if not records:
            return
        clean = [rec for rec in (_sanitize_loaded_record(r) for r in records)
                 if rec is not None]
        _findings.extend(clean)
        if not clean:
            return
        try:
            _next_id = max(int(r.get("id", 0)) for r in clean) + 1
        except (ValueError, TypeError):
            _next_id = len(clean) + 1
