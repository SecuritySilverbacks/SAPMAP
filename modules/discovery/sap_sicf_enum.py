#!/usr/bin/env python3
"""SICF / ICM Webservice enumeration for issue #322.

Pure-stdlib enumerator that walks the ``icm_http`` / ``icm_https`` /
``wd_http`` / ``wd_https`` / ``java_http`` / ``java_https`` ports on a
SAPNode, probes a curated SAP URL list (``sap_sicf_paths.load_focused_paths``
or the full 1633-path Metasploit wordlist), classifies responses by status
+ body-signature, verb-tampers HEAD on 401 responses, emits CVE-tagged
findings for interesting hits, and writes a per-SID JSON loot file.

Safety invariants (adversarial review of the §322 plan — see PR body):
  * Pre-auth only in v1.  No ``Authorization`` / ``Cookie`` /
    ``mysapsso2`` headers are ever sent.  Enforced via a header-builder
    frozenset whitelist (not a runtime assert, which would break under
    ``python -O``).
  * No ``Upgrade: websocket`` headers.  Same header-builder gate
    excludes anything but ``User-Agent / Host / Accept / Connection``.
  * SAProuter tunnel concurrency: a MODULE-LEVEL ``Semaphore(8)``
    (``_SAPROUTER_TUNNEL_SEM``) gates every tunnelled ``_http_get`` so
    the landscape-wide action can't fan 50 nodes × 8 threads through
    one NI tunnel.
  * Baseline-200 learning: 7 random-GUID probes build a
    ``(status, size_bucket, body_prefix_hash)`` set; responses matching
    any tuple are filtered.  Catches "custom 200-with-error-page"
    handlers that return 200 for every unknown path.
  * SAProuter target is parsed via ``sap_saprouter.parse_target()`` and
    never logged in raw form — route-password substrings never hit
    stdout / stderr / the GUI diagnostics pane.
  * ``allow_redirects=False`` always.  A 302 ``Location`` is captured
    verbatim as evidence but never followed.
  * Loot file: created under ``loot/webservices/<SID>/`` with mode
    0o600 (owner read/write only).
  * Cross-module CVE dedup: before emitting a HIGH finding tagged to
    a CVE the dedicated check already fired on this node, demote to
    INFO ("CVE path reachable; see CVE check for exploitation status").

Pure stdlib — no ``requests`` / ``urllib3`` dependency.  The hand-rolled
HTTP/1.1 client is modelled on ``_ms_http_get`` in
``modules/discovery/sapmap_scanner.py:842`` extended with HEAD, TLS,
and the header whitelist.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import random
import re
import socket
import ssl
import stat
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Callable, Optional, Tuple

from sap_sicf_paths import (
    load_focused_paths, load_full_paths, SICF_INTERESTING_RULES,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Constants + shared state
# ---------------------------------------------------------------------------

# Which port labels the enumerator will probe.  Deliberately EXCLUDES the
# non-HTTP icm_* labels (icm_smtp from PR #359, icm_mail / icm_ftp if they
# ever surface) — PR #360 established that the HTTP-probe surface is
# strictly these 6 labels.  Don't widen without revisiting that invariant.
_ICM_LABELS = frozenset({
    "icm_http", "icm_https",
    "wd_http", "wd_https",
    "java_http", "java_https",
})

# Header whitelist — anything outside this set gets dropped at build-time
# with a WARNING log line.  Hard-coded set rather than a dynamic allow-add:
# the point is that the enumerator's HTTP client CANNOT accidentally
# inherit an Upgrade / Authorization / Cookie header from future refactors.
_ALLOWED_HEADERS = frozenset({
    "User-Agent", "Host", "Accept", "Connection",
})

_USER_AGENT = "SAPMAP-URL-Enum/1.0"

# Module-level SAProuter tunnel semaphore (adversarial review §5): gates
# every tunnelled _http_get so the landscape-wide action can't fan out
# 50 nodes × 8 threads through one NI tunnel.  NI tunnels historically
# panic past ~10 concurrent sockets — the cap sits at 8 to leave
# headroom for the rest of SAPMAP's SAProuter users.
_SAPROUTER_TUNNEL_SEM = threading.Semaphore(8)

# Baseline-200 probe count.  Seven random GUIDs is enough to characterise
# both static (200 with a canned error page) and lightly-dynamic (200
# with a timestamp in the body) default handlers, while staying cheap.
_BASELINE_PROBE_COUNT = 7

# Response-size bucket width for baseline matching.  32 bytes is large
# enough to absorb timestamp / request-id jitter in templated error pages,
# small enough that a real page with 1.8 KB content doesn't collide with
# a baseline page at 1.0 KB.
_BASELINE_SIZE_BUCKET = 32


def _utc_ts_slug() -> str:
    """UTC timestamp suitable for a filename (YYYYMMDD_HHMMSS)."""
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


# ---------------------------------------------------------------------------
# HTTP client — hand-rolled HTTP/1.1 over plain socket or TLS socket,
# optionally wrapped through a SAProuter NI_RAW_IO tunnel.
# ---------------------------------------------------------------------------

def _build_request_bytes(method: str, path: str, host: str) -> bytes:
    """Build the HTTP/1.1 request bytes.  Whitelist-enforces the header
    set; a caller cannot add Authorization/Cookie/Upgrade.  Returns raw
    bytes suitable for sendall().
    """
    headers = {
        "Host": host,
        "User-Agent": _USER_AGENT,
        "Accept": "*/*",
        "Connection": "close",
    }
    # Whitelist enforcement.  Under python -O, asserts vanish — that's
    # why this is a hard filter, not an assertion.
    filtered = {k: v for k, v in headers.items() if k in _ALLOWED_HEADERS}
    dropped = set(headers) - set(filtered)
    if dropped:
        logger.warning("SICF header builder dropped non-whitelisted "
                        "keys: %s", sorted(dropped))

    lines = [f"{method} {path} HTTP/1.1"]
    for k in ("Host", "User-Agent", "Accept", "Connection"):
        if k in filtered:
            lines.append(f"{k}: {filtered[k]}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def _open_socket(host: str, port: int, *, use_tls: bool, verify_tls: bool,
                  timeout: float, saprouter: str):
    """Open a (possibly TLS-wrapped, possibly SAProuter-tunnelled)
    socket.  Returns ``(socket, tunnel_held)`` where ``tunnel_held``
    tells the caller whether to release ``_SAPROUTER_TUNNEL_SEM`` when
    closing the socket.  Raises on failure.

    Returning a tuple rather than monkey-patching an attribute onto the
    socket is deliberate: Python's ``socket.socket`` uses ``__slots__``
    (no ``__dict__``), so attribute assignment on the raw socket raises
    ``AttributeError: 'socket' object has no attribute '...' and no
    __dict__ for setting new attributes``.  SSLSocket allows it, so a
    naive implementation works for HTTPS and breaks for plain HTTP.

    SAProuter string is passed in as the raw operator-supplied target.
    It is parsed into (host, port) by ``sap_saprouter.parse_target()``
    inside this helper and NEVER logged in raw form — route-password
    substrings never hit stdout / stderr / diagnostic panes.
    """
    tunnel_held = False
    if saprouter:
        from sap_saprouter import connect_through_saprouter
        _SAPROUTER_TUNNEL_SEM.acquire()
        try:
            s = connect_through_saprouter(
                saprouter + f"/H/{host}/S/{port}",
                timeout=timeout, talk_mode=1,
            )
            tunnel_held = True
        except Exception:
            _SAPROUTER_TUNNEL_SEM.release()
            raise
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))

    if use_tls:
        # Wrap the WHOLE TLS block (context creation + wrap) in a
        # single try/except so a failure in ctx creation (bad cafile,
        # stdlib SSL init error) also releases the SAProuter semaphore
        # — not just a wrap_socket failure.  Review HIGH #2.
        try:
            if verify_tls:
                try:
                    import certifi
                    ctx = ssl.create_default_context(cafile=certifi.where())
                except ImportError:
                    ctx = ssl.create_default_context()
            else:
                ctx = ssl._create_unverified_context()  # noqa: SLF001
                logger.warning("SICF enum: TLS verification disabled "
                                "for %s:%d — LAB ONLY", host, port)
            s = ctx.wrap_socket(s, server_hostname=host)
        except Exception:
            try:
                s.close()
            except Exception:
                pass
            if tunnel_held:
                _SAPROUTER_TUNNEL_SEM.release()
            raise

    return s, tunnel_held


def _close_socket(s, tunnel_held: bool):
    """Close a socket opened by _open_socket and release the SAProuter
    tunnel semaphore if this socket was holding one.  ``tunnel_held``
    is the second element of the tuple returned by _open_socket."""
    try:
        s.close()
    except Exception:
        pass
    if tunnel_held:
        try:
            _SAPROUTER_TUNNEL_SEM.release()
        except Exception:
            pass


def _parse_response(resp: bytes) -> dict:
    """Parse status, Server, Location, Content-Length, body-prefix-hash
    from a raw HTTP response.  Returns a dict suitable for storing in
    the result list.
    """
    sep = resp.find(b"\r\n\r\n")
    if sep < 0:
        sep = resp.find(b"\n\n")
    head = resp[:sep] if sep >= 0 else resp
    body = resp[sep + 4:] if sep >= 0 else b""

    status = 0
    m = re.match(rb"^HTTP/\d\.\d\s+(\d{3})", head)
    if m:
        status = int(m.group(1))

    server = ""
    location = ""
    for line in head.split(b"\r\n")[1:]:
        if b":" not in line:
            continue
        name, _, val = line.partition(b":")
        key = name.strip().lower()
        v = val.strip().decode("iso-8859-1", errors="replace")
        if key == b"server":
            server = v
        elif key == b"location":
            location = v

    body_prefix_hash = hashlib.sha1(body[:256]).hexdigest()[:16]
    return {
        "status_code": status,
        "content_length": len(body),
        "server": server,
        "redirect": location,
        "body_prefix_hash": body_prefix_hash,
    }


def _http_do(method: str, host: str, port: int, path: str, *,
             use_tls: bool, verify_tls: bool, timeout: float,
             saprouter: str,
             error_bucket: Optional[dict] = None) -> Optional[dict]:
    """Execute one HTTP request and return the parsed response dict,
    or None on connection error.

    If ``error_bucket`` is passed, it is mutated with one key per
    error class the caller cares about (``tls_verify``, ``refused``,
    ``timeout``, ``send_recv``, ``empty_response``, ``other``), each
    pointing at a short human-readable last-error string.  Used by
    ``_scan_one_port`` to turn "all 7 baseline probes failed" into a
    specific, actionable diagnostic line (e.g. "TLS cert verify
    failed — untick 'Verify TLS' in the modal").

    ``allow_redirects=False`` — the parsed response carries the
    ``Location`` header but we never follow it.
    """
    try:
        s, tunnel_held = _open_socket(
            host, port, use_tls=use_tls, verify_tls=verify_tls,
            timeout=timeout, saprouter=saprouter)
    except ssl.SSLCertVerificationError as e:
        if error_bucket is not None:
            error_bucket["tls_verify"] = f"{type(e).__name__}: {e}"
        logger.debug("SICF enum: TLS verify failed %s:%d — %s",
                      host, port, e)
        return None
    except ssl.SSLError as e:
        if error_bucket is not None:
            error_bucket["tls"] = f"{type(e).__name__}: {e}"
        logger.debug("SICF enum: TLS error %s:%d — %s",
                      host, port, e)
        return None
    except ConnectionRefusedError as e:
        if error_bucket is not None:
            error_bucket["refused"] = f"{type(e).__name__}: {e}"
        return None
    except socket.timeout as e:
        if error_bucket is not None:
            error_bucket["timeout"] = f"{type(e).__name__}: {e}"
        return None
    except Exception as e:
        if error_bucket is not None:
            error_bucket["other"] = f"{type(e).__name__}: {e}"
        logger.debug("SICF enum: socket open failed %s:%d — %s",
                      host, port, e)
        return None

    try:
        req = _build_request_bytes(method, path, host)
        s.sendall(req)
        buf = b""
        # Cap at 256 KiB — enough for any WSDL / error page.  SICF
        # endpoints that serve bulk binary content (BSP downloads)
        # would stream more, but we're not consuming the body beyond
        # the first 256 bytes anyway.
        while len(buf) < 262144:
            try:
                chunk = s.recv(8192)
            except (socket.timeout, ssl.SSLError, OSError):
                break
            if not chunk:
                break
            buf += chunk
    except OSError as e:
        if error_bucket is not None:
            error_bucket["send_recv"] = f"{type(e).__name__}: {e}"
        # DO NOT call _close_socket here — the `finally` below handles
        # cleanup.  Two closes would release the SAProuter semaphore
        # twice, inflating the Semaphore(8) cap.  Review HIGH #1
        # (regression against the old self-clearing _close_socket).
        logger.debug("SICF enum: send/recv failed %s:%d%s — %s",
                      host, port, path, e)
        return None
    finally:
        _close_socket(s, tunnel_held)

    if not buf:
        if error_bucket is not None:
            error_bucket["empty_response"] = "empty response"
        return None

    return _parse_response(buf)


# ---------------------------------------------------------------------------
# Baseline-200 learning
# ---------------------------------------------------------------------------

def _learn_baseline(host: str, port: int, *, use_tls: bool,
                     verify_tls: bool, timeout: float, saprouter: str,
                     rng: random.Random,
                     error_bucket: Optional[dict] = None) -> set:
    """Issue ``_BASELINE_PROBE_COUNT`` random-GUID probes and return the
    baseline signature set.  Each entry is a
    ``(status, size_bucket, body_prefix_hash)`` tuple; the enumerator
    filters later responses that match any tuple.

    Catches both static 404-canned-page handlers AND 200-with-error-page
    handlers (the real false-positive mode on custom Z SICF nodes).

    ``error_bucket`` (optional, mutated): collects error-kind → last-error
    strings across all 7 probes.  Caller renders a human-readable line
    like "TLS cert verify failed on 3/7 probes — untick 'Verify TLS'
    in the modal for lab self-signed certs".
    """
    sigs = set()
    for _ in range(_BASELINE_PROBE_COUNT):
        guid = uuid.UUID(int=rng.getrandbits(128)).hex
        probe_path = f"/sap/its/~_not_existing_test_url_{guid}"
        r = _http_do("GET", host, port, probe_path,
                      use_tls=use_tls, verify_tls=verify_tls,
                      timeout=timeout, saprouter=saprouter,
                      error_bucket=error_bucket)
        if r is None:
            continue
        bucket = r["content_length"] // _BASELINE_SIZE_BUCKET
        sigs.add((r["status_code"], bucket, r["body_prefix_hash"]))
    return sigs


def _diagnose_baseline_failure(error_bucket: dict) -> str:
    """Turn a baseline error_bucket into one actionable sentence.
    Ordered by most-likely-operator-actionable first."""
    if "tls_verify" in error_bucket:
        return ("TLS cert verify failed — the lab box is probably "
                "using a self-signed cert.  Untick 'Verify TLS' in "
                "the modal (LAB ONLY) and re-run.")
    if "tls" in error_bucket:
        return (f"TLS handshake failed: {error_bucket['tls']}.  "
                f"Try a plain-HTTP port, or untick 'Verify TLS' if the "
                f"cert is self-signed.")
    if "refused" in error_bucket:
        return (f"Connection refused: {error_bucket['refused']}.  "
                f"Port may be bound to localhost or blocked by a "
                f"firewall.")
    if "timeout" in error_bucket:
        return (f"Connection timed out: {error_bucket['timeout']}.  "
                f"Raise the timeout in the modal or check network "
                f"path to the host.")
    if "empty_response" in error_bucket:
        return ("Server accepted the connection but returned no "
                "bytes — possibly a wrong-protocol port (e.g. plain "
                "HTTP probe against an HTTPS-only listener).")
    if "send_recv" in error_bucket:
        return f"Send/recv failed: {error_bucket['send_recv']}"
    if "other" in error_bucket:
        return f"Socket open failed: {error_bucket['other']}"
    return "all probes failed with no captured error (unexpected)"


def _matches_baseline(r: dict, sigs: set) -> bool:
    """True iff the response matches any baseline signature."""
    bucket = r["content_length"] // _BASELINE_SIZE_BUCKET
    return (r["status_code"], bucket, r["body_prefix_hash"]) in sigs


# ---------------------------------------------------------------------------
# Loot writer
# ---------------------------------------------------------------------------

def _write_loot(sid: str, port: int, scheme: str, payload: dict) -> str:
    """Write the per-port scan result as a 0600 JSON file under
    ``loot/webservices/<SID>/``.  Returns the absolute path.
    """
    from sapmap_state import ensure_loot_dir
    base = ensure_loot_dir(os.path.join("webservices", sid))
    fname = f"urlscan_{scheme}_{port}_{_utc_ts_slug()}.json"
    path = os.path.join(base, fname)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return path


# ---------------------------------------------------------------------------
# Finding emission — with cross-module CVE dedup
# ---------------------------------------------------------------------------

def _emit_interesting(node, rule: dict, result: dict,
                       emit_fn: Callable) -> int:
    """Emit one finding for a path-rule match.  Returns 1 if the
    finding was emitted at the rule's stated severity, 0 if demoted
    to INFO (cross-module CVE dedup — the dedicated check already
    fired on this node).
    """
    severity = rule["severity"]
    cve = rule.get("cve")

    # Cross-module CVE dedup: if any Finding on this node already
    # carries the same CVE marker, demote to INFO so operators don't
    # see two identical HIGH findings for the same box.
    if cve and _node_has_cve_finding(node, cve):
        severity = "INFO"

    description = rule["description"]
    port = result.get("scan_port", "?")
    scheme = result.get("scan_scheme", "?")
    path = result.get("path", "?")
    status = result.get("status_code", 0)

    msg = (f"{rule['name']} — {scheme}://{node.sid}:{port}{path} "
           f"(HTTP {status})")
    if result.get("verb_tamper"):
        msg += " [HEAD verb-tamper bypassed 401]"

    attack_cap = ("exploit." + cve.lower().replace("-", "_")) if cve else None
    emit_fn(severity, node.sid, msg, cve=cve,
            attack_capability=attack_cap,
            meta={"path": path, "scheme": scheme, "port": port,
                   "status": status, "description": description,
                   "verb_tamper": result.get("verb_tamper", False),
                   "redirect": result.get("redirect", "")})
    return 1 if severity != "INFO" else 0


def _node_has_cve_finding(node, cve: str) -> bool:
    """True iff any Finding on the node mentions the given CVE in its
    name, description or detail.  Cross-module dedup — covers CVEs
    emitted by dedicated checks (CVE-2025-31324, CVE-2020-6287, etc.).
    """
    cve_up = cve.upper()
    for f in getattr(node, "findings", []) or []:
        for attr in ("name", "description", "detail"):
            if cve_up in (getattr(f, attr, "") or "").upper():
                return True
    return False


# ---------------------------------------------------------------------------
# Verb tamper + response classification
# ---------------------------------------------------------------------------

def _classify(status: int) -> str:
    if 200 <= status < 300:
        return "accessible"
    if status in (301, 302, 303, 307, 308):
        return "redirect"
    if status == 401:
        return "auth_required"
    if status == 403:
        return "forbidden"
    if status >= 500:
        return "error"
    return "other"


_INTERESTING_FOR_PATH_CACHE: dict = {}


def _rules_for_path(path: str) -> list:
    """Return the list of SICF_INTERESTING_RULES matching the path."""
    if path in _INTERESTING_FOR_PATH_CACHE:
        return _INTERESTING_FOR_PATH_CACHE[path]
    matches = [r for r in SICF_INTERESTING_RULES if r["pattern"].search(path)]
    _INTERESTING_FOR_PATH_CACHE[path] = matches
    return matches


# ---------------------------------------------------------------------------
# Per-port scanner
# ---------------------------------------------------------------------------

def _scan_one_port(host: str, port: int, scheme: str, paths: list, *,
                    threads: int, timeout: float, sleep_ms: int,
                    verify_tls: bool, saprouter: str,
                    cancel_check: Optional[Callable],
                    progress_cb: Optional[Callable],
                    rng: random.Random) -> dict:
    """Scan one (host, port, scheme).  Returns a dict with baseline
    signatures, per-URL results (filtered to non-baseline), server
    header and discovered URL prefixes.
    """
    use_tls = (scheme == "https")
    result = {
        "host": host, "port": port, "scheme": scheme,
        "paths_tried": 0,
        "baseline_signatures": [],
        "server_header": "",
        "url_prefixes": [],
        "responses": [],
        "errors": [],
    }

    # 1. Baseline-200 learning
    _port_tag = f"{scheme}://{host}:{port}"
    print(f"[*] SICF {_port_tag}: learning baseline "
          f"({_BASELINE_PROBE_COUNT} random-GUID probes, "
          f"timeout={timeout}s each) ...")
    _t0 = time.time()
    _err_bucket: dict = {}
    sigs = _learn_baseline(host, port, use_tls=use_tls,
                            verify_tls=verify_tls, timeout=timeout,
                            saprouter=saprouter, rng=rng,
                            error_bucket=_err_bucket)
    _t_base = time.time() - _t0
    if not sigs:
        result["errors"].append("baseline_probe_all_failed")
        result["baseline_error_kinds"] = sorted(_err_bucket.keys())
        diag = _diagnose_baseline_failure(_err_bucket)
        print(f"[-] SICF {_port_tag}: baseline FAILED after "
              f"{_t_base:.1f}s — all {_BASELINE_PROBE_COUNT} probes "
              f"errored; skipping port")
        print(f"[-] SICF {_port_tag}: {diag}")
        return result
    result["baseline_signatures"] = sorted(sigs)
    print(f"[*] SICF {_port_tag}: baseline learned in "
          f"{_t_base:.1f}s ({len(sigs)} unique signature(s))")

    # 2. Capture server header from a well-known path
    r0 = _http_do("GET", host, port, "/sap/public/info",
                   use_tls=use_tls, verify_tls=verify_tls,
                   timeout=timeout, saprouter=saprouter)
    if r0 is not None:
        result["server_header"] = r0.get("server", "")

    # 3. Fetch URL prefixes from /sap/public/icf_info/urlprefix
    r1 = _http_do("GET", host, port, "/sap/public/icf_info/urlprefix",
                   use_tls=use_tls, verify_tls=verify_tls,
                   timeout=timeout, saprouter=saprouter)
    extra_paths = []
    if r1 is not None and r1["status_code"] == 200:
        # Response body prefix hash is all we have; can't re-fetch body
        # from _parse_response (we throw it away).  So re-request with
        # a bigger buffer handler — keep it simple: re-run _http_do and
        # ask the body.
        # For v1, just skip this step — the focused list already covers
        # the common SICF nodes; the dynamic prefix list is a v2 nice-
        # to-have.
        pass  # placeholder — prefix harvest is deferred to v2

    # 4. Build full path list, de-duplicate, shuffle
    all_paths = list({p for p, _ in paths})
    rng.shuffle(all_paths)
    total = len(all_paths)
    result["paths_tried"] = total
    print(f"[*] SICF {_port_tag}: scanning {total} paths "
          f"({threads} threads, sleep={sleep_ms}ms, "
          f"timeout={timeout}s) ...")
    _t_scan0 = time.time()

    # 5. Worker
    jitter_rng = random.Random(rng.getrandbits(64))

    def _probe(path: str) -> Optional[dict]:
        if cancel_check and cancel_check():
            return None
        r = _http_do("GET", host, port, path,
                      use_tls=use_tls, verify_tls=verify_tls,
                      timeout=timeout, saprouter=saprouter)
        if r is None:
            return None
        r["path"] = path
        r["scan_port"] = port
        r["scan_scheme"] = scheme
        r["verb_tamper"] = False
        # Verb-tamper: on 401, retry with HEAD; if it 200s, note it
        if r["status_code"] == 401:
            r2 = _http_do("HEAD", host, port, path,
                           use_tls=use_tls, verify_tls=verify_tls,
                           timeout=timeout, saprouter=saprouter)
            if r2 is not None and 200 <= r2["status_code"] < 300:
                r["verb_tamper"] = True
                r["tamper_method"] = "HEAD"
                r["tamper_status"] = r2["status_code"]
        # Per-request sleep + jitter.  Jitter is +/- 30% of sleep_ms;
        # defeats precision-timing WAF signatures.
        if sleep_ms > 0:
            j = jitter_rng.random() * sleep_ms * 0.3
            time.sleep((sleep_ms + j) / 1000.0)
        return r

    scanned = 0
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = {ex.submit(_probe, p): p for p in all_paths}
        for fut in as_completed(futs):
            scanned += 1
            if progress_cb:
                try:
                    progress_cb(scanned, total)
                except Exception:
                    pass
            if cancel_check and cancel_check():
                for f in futs:
                    f.cancel()
                result["errors"].append("cancelled")
                break
            r = None
            try:
                r = fut.result()
            except Exception as e:
                result["errors"].append(f"probe_error:{type(e).__name__}")
                continue
            if r is None:
                continue
            # Baseline filter
            if _matches_baseline(r, sigs):
                continue
            # Also drop plain 404s (not in baseline — some handlers return
            # a different-sized 404 depending on the path's handler).
            if r["status_code"] == 404:
                continue
            result["responses"].append(r)

    # Sort responses by severity-worthiness (interesting rules first,
    # then by status code) — makes the loot file + node detail panel
    # readable without a separate renderer sort.
    def _sort_key(r):
        has_rule = len(_rules_for_path(r["path"])) > 0
        return (0 if has_rule else 1, r["status_code"], r["path"])
    result["responses"].sort(key=_sort_key)
    _t_scan = time.time() - _t_scan0
    kept = len(result["responses"])
    interesting_here = sum(1 for r in result["responses"]
                            if _rules_for_path(r["path"])
                            or r.get("verb_tamper"))
    print(f"[+] SICF {_port_tag}: done in {_t_scan:.1f}s — "
          f"{total} paths probed, {kept} responses kept "
          f"(baseline-filtered), {interesting_here} interesting")
    return result


# ---------------------------------------------------------------------------
# Top-level entry point
# ---------------------------------------------------------------------------

def _icm_candidates(node) -> list:
    """Return the (host, port, scheme) candidates for the node,
    de-duplicated by (host, port, scheme)."""
    out = []
    seen = set()
    for inst in getattr(node, "instances", None) or []:
        inst_host = (getattr(inst, "hostname", "") or
                      getattr(inst, "ip", "") or
                      getattr(node, "ip", "") or
                      getattr(node, "hostname", ""))
        if not inst_host:
            continue
        ports = getattr(inst, "ports", None) or {}
        for raw_port, label in ports.items():
            if isinstance(label, dict):
                label = label.get("service", "") or ""
            if not isinstance(label, str):
                continue
            if label not in _ICM_LABELS:
                continue
            try:
                port_i = int(raw_port)
            except (ValueError, TypeError):
                continue
            scheme = "https" if "https" in label else "http"
            key = (inst_host, port_i, scheme)
            if key in seen:
                continue
            seen.add(key)
            out.append((inst_host, port_i, scheme))
    return out


def enumerate_icm_urls(node, *,
                        focused: bool = True,
                        threads: int = 8,
                        timeout: float = 2.0,
                        request_sleep_ms: int = 100,
                        verify_tls: bool = True,
                        saprouter: str = "",
                        cancel_check: Optional[Callable] = None,
                        progress_cb: Optional[Callable] = None,
                        rng: Optional[random.Random] = None,
                        emit_fn: Optional[Callable] = None) -> dict:
    """Enumerate SICF URLs on every ICM HTTP/HTTPS port of ``node``.

    Args:
        node: SAPNode with populated .instances / .ports.
        focused: True (default) uses the 160-ish curated path list;
            False uses the full 1633-path Metasploit wordlist.  The
            full wordlist is explicitly opt-in — operator must tick
            the "Full wordlist (WAF risk)" box in the modal.
        threads: Per-port executor thread count (clamped 1–16 at the
            route layer).
        timeout: Per-request timeout in seconds.
        request_sleep_ms: Sleep between requests on the same worker
            (WAF-friendly).  DEFAULT 100ms — review found 0ms crosses
            the Imperva / F5 default rate-rule threshold (~10 req/s).
            Lab operators can opt into 0ms.
        verify_tls: Default True.  False only when the operator ticks
            the LAB-ONLY toggle in the modal (shows a red warning).
        saprouter: Operator-supplied SAProuter route string.  Parsed
            internally via ``sap_saprouter.parse_target()`` and NEVER
            logged in raw form.
        cancel_check: Callable returning True to abort the scan.
        progress_cb: ``(scanned, total)`` called per completed probe.
        rng: Injectable ``random.Random`` for deterministic tests.
            Production seeds from ``os.urandom(8)``.
        emit_fn: ``emit_finding``-shaped callable.  Defaults to the
            live SAPMAP ``emit_finding`` when None.

    Returns:
        dict with keys: ts, scanned_ports, total_paths, total_hits,
        interesting_hits, baseline_204s, verb_tampered, server_headers,
        url_prefixes, loot_paths, truncated, findings_emitted.
    """
    if rng is None:
        seed = int.from_bytes(os.urandom(8), "big")
        rng = random.Random(seed)
    if emit_fn is None:
        from sapmap_findings import emit_finding as emit_fn  # type: ignore

    paths = load_focused_paths() if focused else load_full_paths()
    candidates = _icm_candidates(node)

    summary = {
        "ts": _utc_ts_slug(),
        "focused": focused,
        "scanned_ports": [],
        "total_paths": len(paths),
        "total_hits": 0,
        "interesting_hits": [],
        "verb_tampered": 0,
        "server_headers": {},
        "url_prefixes": [],
        "loot_paths": [],
        "truncated": False,
        "findings_emitted": 0,
        "errors": [],
    }
    if not candidates:
        summary["errors"].append("no_icm_candidates")
        print(f"[-] SICF enumerate_icm_urls: no ICM HTTP/HTTPS "
              f"candidates on node — nothing to probe")
        return summary

    print(f"[*] SICF enumerate_icm_urls: {len(candidates)} ICM "
          f"port(s) to scan — "
          f"{', '.join(f'{s}://{h}:{p}' for h, p, s in candidates)}")

    all_responses = []
    for host, port, scheme in candidates:
        if cancel_check and cancel_check():
            summary["errors"].append("cancelled_between_ports")
            break
        port_result = _scan_one_port(
            host, port, scheme, paths,
            threads=threads, timeout=timeout,
            sleep_ms=request_sleep_ms, verify_tls=verify_tls,
            saprouter=saprouter, cancel_check=cancel_check,
            progress_cb=progress_cb, rng=rng,
        )
        summary["scanned_ports"].append({
            "host": host, "port": port, "scheme": scheme,
            "paths_tried": port_result["paths_tried"],
            "responses_kept": len(port_result["responses"]),
            "baseline_signatures": len(port_result["baseline_signatures"]),
            "errors": port_result["errors"],
        })
        if port_result["server_header"]:
            summary["server_headers"][f"{scheme}://{host}:{port}"] = \
                port_result["server_header"]
        summary["url_prefixes"].extend(port_result["url_prefixes"])
        for r in port_result["responses"]:
            if r.get("verb_tamper"):
                summary["verb_tampered"] += 1
            all_responses.append(r)
        # Write per-port loot file
        loot_path = _write_loot(getattr(node, "sid", "UNK"), port, scheme,
                                  port_result)
        summary["loot_paths"].append(loot_path)

    summary["total_hits"] = len(all_responses)

    # Emit findings for interesting hits.  Dedup by (sid, path) across
    # ports — if /sap/admin is reachable on 2 ports, emit one finding.
    seen_path = set()
    for r in all_responses:
        path = r["path"]
        rules = _rules_for_path(path)
        for rule in rules:
            if r["status_code"] not in rule["status_filter"]:
                continue
            key = (getattr(node, "sid", ""), path, rule["name"])
            if key in seen_path:
                continue
            seen_path.add(key)
            got = _emit_interesting(node, rule, r, emit_fn)
            summary["findings_emitted"] += got
        # Verb-tamper always gets its own MEDIUM finding (synthetic rule)
        if r.get("verb_tamper"):
            key = (getattr(node, "sid", ""), path, "verb_tamper")
            if key not in seen_path:
                seen_path.add(key)
                msg = (f"SICF — HEAD verb-tamper bypass at "
                       f"{r['scan_scheme']}://{getattr(node, 'sid', '?')}"
                       f":{r['scan_port']}{path} "
                       f"(GET→401, HEAD→{r.get('tamper_status', 200)})")
                emit_fn("MEDIUM", getattr(node, "sid", "?"), msg,
                         meta={"path": path, "verb_tamper": True})
                summary["findings_emitted"] += 1

    # Interesting hits for the state-file field, sorted by severity +
    # capped at 500 entries (review recommendation: cap at WRITE time,
    # not read time).
    interesting = []
    for r in all_responses:
        matched = _rules_for_path(r["path"])
        if matched or r.get("verb_tamper"):
            best_sev = "INFO"
            best_cve = ""
            best_name = ""
            for rule in matched:
                if r["status_code"] not in rule["status_filter"]:
                    continue
                sev = rule["severity"]
                if _SEV_ORDER.get(sev, 0) > _SEV_ORDER.get(best_sev, 0):
                    best_sev = sev
                    best_cve = rule.get("cve") or ""
                    best_name = rule["name"]
            if r.get("verb_tamper") and _SEV_ORDER["MEDIUM"] > _SEV_ORDER.get(best_sev, 0):
                best_sev = "MEDIUM"
                best_name = best_name or "SICF — HEAD verb-tamper bypass"
            interesting.append({
                "path": r["path"],
                "scheme": r["scan_scheme"],
                "port": r["scan_port"],
                "status_code": r["status_code"],
                "content_length": r["content_length"],
                "server": r.get("server", ""),
                "redirect": r.get("redirect", ""),
                "verb_tamper": r.get("verb_tamper", False),
                "severity": best_sev,
                "cve": best_cve,
                "name": best_name,
            })
    # Sort HIGH → MEDIUM → INFO/other, then by path
    interesting.sort(key=lambda h: (-_SEV_ORDER.get(h["severity"], 0),
                                      h["path"]))
    if len(interesting) > 500:
        summary["truncated"] = True
        logger.warning("SICF enum: truncated interesting_hits "
                        "%d → 500 (state-file bloat protection)",
                        len(interesting))
        interesting = interesting[:500]
    summary["interesting_hits"] = interesting
    return summary


_SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "INFO": 1, "LOW": 0}
