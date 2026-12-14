"""Pre-authentication WebSocket-RFC endpoint fingerprint (issue #305).

A SAP system that supports **RFC over WebSocket** (SAP's term: "WebSocket
Remote Function Call", SM59 destination type ``W``) exposes a WebSocket
service on its ICM.  The canonical path on NetWeaver >= 7.54 is
``/sap/bc/rfc`` — live-verified against S/4HANA 1909+ (SAP_BASIS 754 SP0 +
SAP_KERNEL 777 PL0, per SAP KBA 3333728).

Detection is a single ``GET /sap/bc/rfc HTTP/1.1`` with the RFC-6455
WebSocket upgrade headers.  The ICM responds with ``HTTP/1.1 101 Switching
Protocols`` and a ``Sec-WebSocket-Accept`` whose value is
``base64(sha1(Sec-WebSocket-Key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))``.
That valid accept is the whole positive signature; ABAP authentication
happens inside the WebSocket stream, so the 101 arrives **without** a
``WWW-Authenticate`` challenge and **without** a ``server: SAP…`` header
on the upgrade response — do not try to key on either.

**No new TCP port family** — WebSocket RFC rides the ICM HTTPS port
(443NN on canonical deployments, 443 behind a reverse proxy / BTP) or
the ICM HTTP port (80NN on dev systems).  A single operator-deployed
ICM may serve TLS on a non-canonical port (e.g. lab box 192.168.2.209
serves wsRFC over TLS on 8000), so the probe TLS-autodetects per port:
try TLS first; fall back to plain on ``WRONG_VERSION_NUMBER``.

Standard-library only (``socket`` + ``ssl`` + ``hashlib`` + ``base64``).
No new third-party dependency.  Authenticated wsRFC calls delegate to
``saprfclib`` via ``modules/protocols/sap_rfc_pure.py`` — see the
``_wsrfc_params_for`` helper in ``modules/discovery/sapmap_rfc.py`` (added
in PR 2 of the issue-#305 stack).
"""
from __future__ import annotations

import base64
import hashlib
import os
import socket
import ssl
import time
from typing import Any, Optional

# Default SICF service node for WebSocket RFC.  Lab-verified on NW 7.54.
# A non-standard reverse proxy MAY rewrite this (``/proxy/rfc``, etc.);
# operators override per-node via ``SAPNode.wsrfc_override``.
WSRFC_DEFAULT_PATH = "/sap/bc/rfc"

# Fixed GUID from RFC 6455 § 1.3, used to compute ``Sec-WebSocket-Accept``
# from the client-side ``Sec-WebSocket-Key``.
_WS_HANDSHAKE_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# Headers we keep from the 101 / 4xx response for downstream reporting.
# Lower-case, since HTTP header names are case-insensitive and we normalise
# on parse.
_HEADERS_OF_INTEREST = frozenset({
    "server", "upgrade", "connection",
    "sec-websocket-accept", "sec-websocket-protocol",
    "www-authenticate",
    "content-type",
    "sap-system", "sap-sysid",
    "x-sap-icm-err-id", "x-sap-icm-err-category", "x-sap-icm-err-text",
})

# Classification strings — kept as public API; callers pattern-match them.
CLASS_CONFIRMED = "confirmed_wsrfc"            # 101 + valid Sec-WebSocket-Accept
CLASS_INVALID_ACCEPT = "upgrade_invalid_accept"  # 101 but accept hash wrong — impostor
CLASS_ENDPOINT_DISABLED = "endpoint_disabled"   # 404 + x-sap-icm-err-id
CLASS_UPGRADE_DENIED = "upgrade_denied"         # 400/426 (icm/HTTP/support_websocket_upgrade=FALSE)
CLASS_NON_SAP = "non_sap"                       # any other response, no SAP identity
CLASS_ERROR = "error"                           # network / TLS failure


def _expected_accept(key_b64: str) -> str:
    """Compute the canonical ``Sec-WebSocket-Accept`` for a given key."""
    return base64.b64encode(
        hashlib.sha1(key_b64.encode("ascii") + _WS_HANDSHAKE_GUID).digest()
    ).decode("ascii")


def _parse_http_response(hdr_bytes: bytes) -> tuple[int, str, dict[str, str]]:
    """Return ``(status_code, reason_phrase, headers_lowercase)``.

    Headers are returned with lower-case names so callers can look them up
    without worrying about SAP's mixed-case spellings.  Status is -1 on a
    malformed response, which the classifier treats as ``CLASS_ERROR``.
    """
    try:
        hdr = hdr_bytes.decode("iso-8859-1")
    except Exception:
        return -1, "", {}
    lines = hdr.split("\r\n")
    status, reason = -1, ""
    if lines:
        parts = lines[0].split(" ", 2)
        if len(parts) >= 2:
            try:
                status = int(parts[1])
            except ValueError:
                status = -1
            reason = parts[2] if len(parts) >= 3 else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
    return status, reason, headers


def _classify(status: int, headers: dict[str, str], expected_accept: str) -> str:
    """Map (status, headers) to one of the ``CLASS_*`` constants."""
    if status == 101:
        got = headers.get("sec-websocket-accept", "")
        return CLASS_CONFIRMED if got == expected_accept else CLASS_INVALID_ACCEPT
    if status == 404 and "x-sap-icm-err-id" in headers:
        return CLASS_ENDPOINT_DISABLED
    if status in (400, 426) and (
            "upgrade" in headers or "sec-websocket-version" in headers):
        return CLASS_UPGRADE_DENIED
    if status in (400, 404, 500):
        # Generic ICM failure without a SAP marker — the sibling
        # ``/sap/bc/soap/rfc`` or ``/sap/public/info`` probe is what
        # confirms SAP identity; we do not re-prove it here.
        return CLASS_NON_SAP
    return CLASS_NON_SAP


def _open_raw_socket(host: str, port: int, timeout: float,
                     saprouter: str = "") -> socket.socket:
    """Open a direct TCP socket, or a transparent SAProuter tunnel.

    Keeps the SAProuter detail out of the probe body so the retry /
    TLS-fallback logic stays readable.  ``talk_mode=1`` (NI_RAW_IO) is
    required because HTTP-over-WS is not SAP's NI protocol.
    """
    if saprouter:
        # Lazy import — keeps the module stdlib-only for the direct path,
        # mirroring the project convention (CLAUDE.md "Lazy imports").
        from sap_saprouter import build_route_for_port, connect_through_saprouter
        route = build_route_for_port(saprouter, host, port)
        return connect_through_saprouter(route, timeout=timeout, talk_mode=1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((host, port))
    return sock


def _wrap_tls(sock: socket.socket, host: str, verify: bool) -> ssl.SSLSocket:
    """Wrap ``sock`` in TLS.  ``verify=False`` is lab-only."""
    if verify:
        ctx = ssl.create_default_context()
        return ctx.wrap_socket(sock, server_hostname=host)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(sock, server_hostname=host)


def _tls_facts(s: ssl.SSLSocket) -> dict[str, str]:
    """Record TLS identity on a successful handshake, for the report."""
    out: dict[str, str] = {}
    try:
        out["version"] = s.version() or ""
    except Exception:
        pass
    try:
        cipher = s.cipher()
        out["cipher"] = cipher[0] if cipher else ""
    except Exception:
        pass
    try:
        der = s.getpeercert(binary_form=True)
        if der:
            out["cert_sha256_fp"] = hashlib.sha256(der).hexdigest()
    except Exception:
        pass
    try:
        cert = s.getpeercert(binary_form=False) or {}
        for row in cert.get("subject", ()):
            for k, v in row:
                if k == "commonName":
                    out["cert_subject_cn"] = v
                    break
    except Exception:
        pass
    return out


def _build_upgrade_request(host: str, port: int, path: str,
                           key_b64: str) -> bytes:
    """Compose the ``GET <path> HTTP/1.1`` WS upgrade request.

    No ``Sec-WebSocket-Protocol`` — lab-verified that NetWeaver 7.54 does
    not echo any subprotocol, so sending one buys no tightening on the
    scanner signature.
    """
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "User-Agent: SAPMAP-wsrfc-probe/1.0 (research)",
        "Accept: */*",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key_b64}",
        "Sec-WebSocket-Version: 13",
        "",
        "",
    ]
    return ("\r\n".join(lines)).encode("ascii")


def _read_response_headers(sock: socket.socket, timeout: float,
                            max_bytes: int = 32768) -> bytes:
    """Read until end-of-headers (``\\r\\n\\r\\n``) or deadline."""
    data = b""
    deadline = time.monotonic() + timeout
    while b"\r\n\r\n" not in data and len(data) < max_bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            sock.settimeout(min(remaining, 2.0))
            chunk = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            break
        if not chunk:
            break
        data += chunk
    end = data.find(b"\r\n\r\n")
    return data if end < 0 else data[:end]


def _one_attempt(host: str, port: int, path: str, *,
                 tls: bool, verify: bool, timeout: float,
                 saprouter: str) -> dict[str, Any]:
    """Single probe attempt at a given (scheme, verify) combination.

    Returns the public result shape — see ``fingerprint_wsrfc`` for the
    key set.  On network / TLS failure returns ``classification=CLASS_ERROR``
    with ``error`` populated so the caller can decide whether to retry.
    """
    key_b64 = base64.b64encode(os.urandom(16)).decode("ascii")
    expected = _expected_accept(key_b64)
    t0 = time.monotonic()
    sock: Optional[socket.socket] = None
    try:
        sock = _open_raw_socket(host, port, timeout, saprouter=saprouter)
        transport: socket.socket | ssl.SSLSocket = sock
        tls_facts: dict[str, str] = {}
        if tls:
            transport = _wrap_tls(sock, host, verify=verify)
            tls_facts = _tls_facts(transport)
        transport.sendall(_build_upgrade_request(host, port, path, key_b64))
        hdr_bytes = _read_response_headers(transport, timeout=timeout)
        status, reason, headers = _parse_http_response(hdr_bytes)
        classification = _classify(status, headers, expected)
        scheme = "wss" if tls else "ws"
        return {
            "classification": classification,
            "scheme": scheme,
            "host": host,
            "port": port,
            "path": path,
            "endpoint_url": f"{scheme}://{host}:{port}{path}"
                            if classification == CLASS_CONFIRMED else "",
            "status": status,
            "reason": reason,
            "headers": {k: v for k, v in headers.items()
                        if k in _HEADERS_OF_INTEREST},
            "tls": tls_facts,
            "verify": verify if tls else None,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "error": "",
        }
    except ssl.SSLError as e:
        return {
            "classification": CLASS_ERROR,
            "scheme": "wss" if tls else "ws",
            "host": host, "port": port, "path": path,
            "endpoint_url": "",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "error": f"ssl.SSLError: {e}",
            "ssl_error_reason": getattr(e, "reason", ""),
        }
    except (socket.timeout, TimeoutError) as e:
        return {
            "classification": CLASS_ERROR,
            "scheme": "wss" if tls else "ws",
            "host": host, "port": port, "path": path,
            "endpoint_url": "",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "error": f"timeout: {e}",
        }
    except (ConnectionError, OSError) as e:
        return {
            "classification": CLASS_ERROR,
            "scheme": "wss" if tls else "ws",
            "host": host, "port": port, "path": path,
            "endpoint_url": "",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "error": f"{type(e).__name__}: {e}",
        }
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass


def _is_plain_http_signal(result: dict[str, Any]) -> bool:
    """Return True if a TLS attempt failed in the specific way that says
    'this port speaks plain HTTP, not TLS' — so the caller should retry
    without TLS.  Other TLS errors (cert chain, protocol mismatch) do NOT
    get a retry; those are real failures.
    """
    err = result.get("error", "") or ""
    reason = (result.get("ssl_error_reason") or "").upper()
    if "WRONG_VERSION_NUMBER" in err or reason == "WRONG_VERSION_NUMBER":
        return True
    # OpenSSL on Darwin sometimes reports UNEXPECTED_EOF for a plain-HTTP
    # port that closed mid-ClientHello.
    if "UNEXPECTED_EOF_WHILE_READING" in err:
        return True
    return False


def fingerprint_wsrfc(host: str, port: int, *,
                      path: str = WSRFC_DEFAULT_PATH,
                      timeout: float = 5.0,
                      saprouter: str = "",
                      tls_verify: bool = False,
                      ) -> dict[str, Any]:
    """Probe ``host:port`` for a WebSocket-RFC endpoint.

    Scheme autodetect: attempt TLS first; on an ``SSLError`` whose reason
    says the server spoke HTTP instead of TLS (``WRONG_VERSION_NUMBER``),
    retry over plain ``ws://``.  All other failures (cert chain,
    connection refused, timeout) are returned as-is.

    ``tls_verify`` defaults to ``False`` because SAPMAP operates against
    research / lab targets where self-signed ICM certs are common.
    Production callers can pass ``True`` to require a trusted chain — the
    recommended SAPMAP posture (per project memory ``btp_tls_certifi_238``)
    is "default to verify, opt in to skip".  This probe inverts that
    default because *detection* is read-only and never carries a secret;
    authenticated callers downstream (the ``saprfclib``-based path in PR 2)
    inherit the SAPNode's ``wsrfc_tls_verify`` setting instead.

    Returns::

        {
          "classification": "confirmed_wsrfc" | "endpoint_disabled"
                           | "upgrade_denied" | "upgrade_invalid_accept"
                           | "non_sap" | "error",
          "scheme":         "wss" | "ws" | "",
          "host":           "<host>",
          "port":           <int>,
          "path":           "<path>",
          "endpoint_url":   "wss://host:port/path" | "",
          "status":         <HTTP status, -1 on malformed>,
          "reason":         "<HTTP reason phrase>",
          "headers":        {<selected lower-case header>: <value>},
          "tls":            {"version": ..., "cipher": ..., "cert_sha256_fp": ...},
          "verify":         True | False | None,
          "elapsed_ms":     <int>,
          "error":          "<when classification=error>",
          "attempts":       [<per-attempt record>, ...],
        }

    See ``LAB_FINDINGS.md`` (issue #305) for the empirical signatures that
    shaped the classifier.
    """
    # Attempt 1 — TLS.
    r_tls = _one_attempt(host, port, path,
                          tls=True, verify=tls_verify,
                          timeout=timeout, saprouter=saprouter)
    # If TLS succeeded (any classification other than CLASS_ERROR) OR the
    # TLS failure is not a plain-HTTP signal, return it.
    if r_tls["classification"] != CLASS_ERROR or not _is_plain_http_signal(r_tls):
        r_tls["attempts"] = [{"scheme": "wss",
                               "classification": r_tls["classification"],
                               "error": r_tls.get("error", "")}]
        return r_tls
    # Attempt 2 — plain HTTP.
    r_plain = _one_attempt(host, port, path,
                            tls=False, verify=False,
                            timeout=timeout, saprouter=saprouter)
    r_plain["attempts"] = [
        {"scheme": "wss",
         "classification": r_tls["classification"],
         "error": r_tls.get("error", "")},
        {"scheme": "ws",
         "classification": r_plain["classification"],
         "error": r_plain.get("error", "")},
    ]
    return r_plain


__all__ = (
    "WSRFC_DEFAULT_PATH",
    "CLASS_CONFIRMED", "CLASS_INVALID_ACCEPT", "CLASS_ENDPOINT_DISABLED",
    "CLASS_UPGRADE_DENIED", "CLASS_NON_SAP", "CLASS_ERROR",
    "fingerprint_wsrfc",
)
