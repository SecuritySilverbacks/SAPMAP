"""Pre-authentication TLS 1.3 + post-quantum (ML-KEM hybrid) posture probe (issue #381).

Reads two things no existing SAPMAP code records, on any SAP TLS endpoint,
without authentication:

  1. the server's preferred **key-exchange group** (and whether it is a
     post-quantum ML-KEM hybrid), and
  2. the **certificate** public-key curve + signature algorithm.

Why it matters — the NSA PQC advisory (1 Dec 2026, EO 14412) drives a move
to TLS 1.3 **with** a post-quantum key exchange to defend against
*harvest-now-decrypt-later* (HNDL): recorded SAP traffic carrying long-lived
secrets is decryptable once a CRQC exists unless the session key was agreed
with a PQ key exchange — and a PQ key exchange exists only in TLS 1.3.

Mechanism — a hand-crafted TLS 1.3 **ClientHello + HelloRetryRequest (HRR)
oracle**.  The stdlib ``ssl`` module never exposes the negotiated TLS 1.3
group, and ML-KEM groups need OpenSSL 3.5+ even to negotiate, so a real
handshake on a typical build silently cannot see them.  Instead we send a
ClientHello that advertises the groups of interest (hybrids first) with an
**empty** ``key_share`` — a TLS 1.3 server with no usable key_share must
answer HRR naming its single most-preferred group.  We parse that codepoint
ourselves, so ML-KEM preference is detectable on any local OpenSSL, with no
real X25519/ML-KEM key generation.

The certificate cannot be read from the HRR exchange (TLS 1.3 encrypts it and
the handshake never completes), so a **second**, ordinary ``ssl.wrap_socket``
handshake captures the peer cert DER (``getpeercert(binary_form=True)`` works
under ``CERT_NONE``, unlike the dict form).  Curve + signature algorithm come
from a minimal OID match on the DER (stdlib floor), optionally refined by
``cryptography`` when importable.

Both connections go direct or through a SAProuter ``talk_mode=1`` tunnel, the
same raw-socket pattern as the wsRFC / SICF probes.  Standard-library only;
``cryptography`` is an optional lazy enrichment.  The probe never raises — all
socket/ssl/OS errors are caught and carried in ``error`` with
``reachable=False``.

SAP tension worth knowing: CommonCryptoLib's only PQ-hybrid group is
``EC_X25519MLKEM768``, built on X25519 — a 256-bit curve the same advisory
flags for retirement.  So on SAP today an endpoint cannot be both
"PQ-hybrid" and "no 256-bit curves".
"""
from __future__ import annotations

import hashlib
import os
import select
import socket
import ssl
import stat
import struct
import time
from datetime import datetime, timezone
from typing import Optional

# --- IANA TLS Supported Groups (RFC 8446 + draft-ietf-tls-hybrid-design) ---
# Hybrids first so an HRR reveals whether the server *prefers* a PQ group when
# offered the choice — the core PQ-readiness signal.
GROUP_NAMES: dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x0768: "X25519Kyber768Draft00",   # pre-standard, still seen in the wild
    0x001D: "x25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
}

# Groups we advertise, hybrids first then the near-universal classical curves
# (so a non-PQ server still answers an informative HRR instead of aborting).
_OFFERED_GROUPS = [0x11EC, 0x11EB, 0x11ED, 0x001D, 0x0017, 0x0018, 0x0019]

# TLS 1.3 cipher suites (RFC 8446 §B.4).
_CIPHER_SUITES = [0x1301, 0x1302, 0x1303]

# A broad signature_algorithms set so the server does not reject the hello.
_SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
             0x0401, 0x0501, 0x0601, 0x0203]

# HelloRetryRequest sentinel: a ServerHello whose random equals this fixed
# value IS an HRR (RFC 8446 §4.1.3).
_HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

# NSA-flagged 256-bit curves to retire for ECDH (P-384 / P-521 are approved).
_WEAK_KEX_CURVES = {"x25519", "secp256r1"}

# Certificate OID content bytes (the value after the 0x06/len TLV header).
_CURVE_OIDS = {
    bytes.fromhex("2a8648ce3d030107"): "secp256r1",   # prime256v1 / P-256
    bytes.fromhex("2b81040022"):       "secp384r1",   # P-384
    bytes.fromhex("2b81040023"):       "secp521r1",   # P-521
}
_SIG_OIDS = {
    bytes.fromhex("2a8648ce3d040302"): "ecdsa-with-SHA256",
    bytes.fromhex("2a8648ce3d040303"): "ecdsa-with-SHA384",
    bytes.fromhex("2a8648ce3d040304"): "ecdsa-with-SHA512",
    bytes.fromhex("2a8648ce3d040301"): "ecdsa-with-SHA1",
    bytes.fromhex("2a864886f70d01010b"): "sha256WithRSAEncryption",
    bytes.fromhex("2a864886f70d01010c"): "sha384WithRSAEncryption",
    bytes.fromhex("2a864886f70d01010d"): "sha512WithRSAEncryption",
    bytes.fromhex("2a864886f70d010105"): "sha1WithRSAEncryption",
    bytes.fromhex("2b6570"): "Ed25519",
    bytes.fromhex("2b6571"): "Ed448",
}

# Public classification constants (callers pattern-match these in PR2).
CLASS_PQ_HYBRID = "pq_hybrid"          # negotiated an ML-KEM hybrid group
CLASS_CLASSICAL = "classical"          # TLS 1.3, classical-only group
CLASS_TLS12_ONLY = "tls12_only"        # no TLS 1.3 → cannot carry a PQ KEX
CLASS_LEGACY = "legacy_tls"            # TLS 1.0 / 1.1
CLASS_UNREACHABLE = "unreachable"      # no TLS answer


def _utc_ts_slug() -> str:
    """UTC timestamp suitable for a filename (YYYYMMDD_HHMMSS)."""
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def group_name(code: int) -> str:
    """Resolve a NamedGroup codepoint to its name, or ``0xNNNN`` if unknown."""
    return GROUP_NAMES.get(code, f"0x{code:04X}")


def is_pq_hybrid(name: str) -> bool:
    """True when a group name denotes a post-quantum (hybrid or pure) KEM."""
    up = (name or "").upper()
    return "MLKEM" in up or "KYBER" in up or "SNTRUP" in up


def cert_curve_is_weak(curve: str) -> bool:
    """True when a certificate leaf public-key curve is a 256-bit curve the
    NSA PQC advisory flags to retire (P-256 / prime256v1)."""
    return (curve or "").lower() in ("secp256r1", "prime256v1")


def _is_ip_literal(host: str) -> bool:
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, host)
            return True
        except OSError:
            continue
    return False


def _open_raw_socket(host: str, port: int, timeout: float,
                     saprouter: str = "") -> socket.socket:
    """Open a direct TCP socket, or a transparent SAProuter tunnel.

    ``talk_mode=1`` (NI_RAW_IO) is required because a raw ClientHello is not
    SAP's NI protocol.  Mirrors ``sap_wsrfc_probe._open_raw_socket``.
    """
    if saprouter:
        from sap_saprouter import build_route_for_port, connect_through_saprouter
        route = build_route_for_port(saprouter, host, port)
        return connect_through_saprouter(route, timeout=timeout, talk_mode=1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
    except Exception:
        try:
            sock.close()   # don't orphan the fd on a failed connect
        except Exception:
            pass
        raise
    return sock


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack(">HH", ext_type, len(body)) + body


def build_client_hello(host: str, groups: Optional[list] = None) -> bytes:
    """Build a TLS 1.3 ClientHello record with an EMPTY key_share.

    An empty key_share forces a TLS 1.3 server to answer HelloRetryRequest
    naming its single most-preferred group among ``groups`` — the oracle.
    """
    groups = groups or _OFFERED_GROUPS
    client_random = os.urandom(32)
    session_id = os.urandom(32)   # non-empty for TLS 1.3 middlebox compat

    exts = b""
    # server_name (0x0000) — omit for IP literals (SNI must be a hostname).
    if host and not _is_ip_literal(host):
        hb = host.encode("idna") if any(ord(c) > 127 for c in host) else host.encode("ascii")
        name_entry = struct.pack(">BH", 0x00, len(hb)) + hb
        exts += _ext(0x0000, struct.pack(">H", len(name_entry)) + name_entry)
    # supported_groups (0x000a)
    gl = b"".join(struct.pack(">H", g) for g in groups)
    exts += _ext(0x000A, struct.pack(">H", len(gl)) + gl)
    # signature_algorithms (0x000d)
    sl = b"".join(struct.pack(">H", s) for s in _SIG_ALGS)
    exts += _ext(0x000D, struct.pack(">H", len(sl)) + sl)
    # supported_versions (0x002b) — ClientHello form uses a 1-byte list length
    exts += _ext(0x002B, struct.pack(">B", 2) + struct.pack(">H", 0x0304))
    # key_share (0x0033) — EMPTY client_shares vector (2-byte length 0)
    exts += _ext(0x0033, struct.pack(">H", 0))

    cs = b"".join(struct.pack(">H", c) for c in _CIPHER_SUITES)
    body = (
        struct.pack(">H", 0x0303)                       # legacy_version
        + client_random
        + struct.pack(">B", len(session_id)) + session_id
        + struct.pack(">H", len(cs)) + cs               # cipher_suites
        + struct.pack(">BB", 1, 0)                      # 1 compression: null
        + struct.pack(">H", len(exts)) + exts
    )
    hs = struct.pack(">B", 0x01) + struct.pack(">I", len(body))[1:] + body  # handshake, 3-byte len
    return struct.pack(">BHH", 0x16, 0x0301, len(hs)) + hs                  # TLS record


def _read_handshake_response(sock: socket.socket, timeout: float,
                             max_bytes: int = 16384) -> bytes:
    """Read the server's first flight (ServerHello/HRR or an alert)."""
    data = b""
    deadline = time.monotonic() + timeout
    while len(data) < max_bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            sock.settimeout(min(remaining, 2.0))
            chunk = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            break
        except OSError:
            break
        if not chunk:
            break
        data += chunk
        # One TLS record carrying a full ServerHello/HRR is enough.
        if len(data) >= 5:
            rec_len = struct.unpack(">H", data[3:5])[0]
            if len(data) >= 5 + rec_len:
                break
    return data


def parse_server_response(data: bytes) -> dict:
    """Parse the server's first TLS record(s).

    Returns a dict with: ``tls_version`` (str), ``selected_version`` (int or
    0), ``negotiated_group`` (int, -1 if none), ``hrr`` (bool), ``alert``
    (int or None), ``is_serverhello`` (bool).  Never raises — a malformed
    buffer yields the best partial read.
    """
    out = {
        "tls_version": "", "selected_version": 0, "negotiated_group": -1,
        "hrr": False, "alert": None, "is_serverhello": False,
        "legacy_version": 0,
    }
    if not data or len(data) < 5:
        return out
    try:
        rec_type = data[0]
        rec_len = struct.unpack(">H", data[3:5])[0]
        payload = data[5:5 + rec_len]
    except Exception:
        return out

    if rec_type == 0x15:   # alert
        if len(payload) >= 2:
            out["alert"] = payload[1]
        return out
    if rec_type != 0x16:   # not a handshake
        return out

    try:
        if not payload or payload[0] != 0x02:   # ServerHello
            return out
        out["is_serverhello"] = True
        hs_len = int.from_bytes(payload[1:4], "big")
        body = payload[4:4 + hs_len]
        # legacy_version(2) random(32) session_id_len(1)+sid cipher(2) comp(1)
        if len(body) >= 2:
            out["legacy_version"] = struct.unpack(">H", body[0:2])[0]
        random = body[2:34]
        out["hrr"] = (random == _HRR_RANDOM)
        i = 34
        sid_len = body[i]; i += 1 + sid_len
        i += 2   # cipher_suite
        i += 1   # legacy_compression_method
        ext_total = struct.unpack(">H", body[i:i + 2])[0]; i += 2
        end = i + ext_total
        while i + 4 <= end:
            etype = struct.unpack(">H", body[i:i + 2])[0]
            elen = struct.unpack(">H", body[i + 2:i + 4])[0]
            edata = body[i + 4:i + 4 + elen]
            i += 4 + elen
            if etype == 0x002B and len(edata) >= 2:       # supported_versions
                out["selected_version"] = struct.unpack(">H", edata[:2])[0]
            elif etype == 0x0033 and len(edata) >= 2:     # key_share
                # HRR: bare selected_group(2); ServerHello: KeyShareEntry group(2)
                out["negotiated_group"] = struct.unpack(">H", edata[:2])[0]
    except Exception:
        return out

    sv = out["selected_version"]
    if sv == 0x0304:
        out["tls_version"] = "TLSv1.3"
    elif sv == 0x0303:
        out["tls_version"] = "TLSv1.2"
    elif out["is_serverhello"]:
        # No supported_versions extension → a pre-1.3 server that negotiated
        # down; the chosen version is the ServerHello legacy_version field.
        # This is what makes a genuine TLS 1.0/1.1 endpoint classifiable as
        # CLASS_LEGACY instead of silently bucketing as "no TLS 1.3".
        out["tls_version"] = {
            0x0300: "SSLv3", 0x0301: "TLSv1",
            0x0302: "TLSv1.1", 0x0303: "TLSv1.2",
        }.get(out["legacy_version"], out["tls_version"])
    return out


# --- certificate curve / signature algorithm ------------------------------

def _oid_scan(der: bytes, table: dict) -> str:
    """Return the first table name whose OID TLV occurs in the DER."""
    for content, name in table.items():
        tlv = b"\x06" + bytes([len(content)]) + content
        if tlv in der:
            return name
    return ""


def parse_cert_der(der: bytes) -> dict:
    """Extract ``cert_curve`` + ``cert_sig_alg`` from a certificate DER.

    Prefers ``cryptography`` when importable (accurate), else falls back to a
    minimal OID substring match (stdlib floor).  Never raises.
    """
    out = {"cert_curve": "", "cert_sig_alg": "", "cert_sha256": ""}
    if not der:
        return out
    try:
        out["cert_sha256"] = hashlib.sha256(der).hexdigest()
    except Exception:
        pass
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec
        cert = x509.load_der_x509_certificate(der)
        try:
            out["cert_sig_alg"] = cert.signature_algorithm_oid._name or ""
        except Exception:
            pass
        try:
            pk = cert.public_key()
            if isinstance(pk, ec.EllipticCurvePublicKey):
                out["cert_curve"] = pk.curve.name
        except Exception:
            pass
        if out["cert_curve"] or out["cert_sig_alg"]:
            return out
    except Exception:
        pass
    # stdlib OID fallback
    out["cert_curve"] = _oid_scan(der, _CURVE_OIDS)
    out["cert_sig_alg"] = _oid_scan(der, _SIG_OIDS)
    return out


def _cert_handshake(host: str, port: int, timeout: float, saprouter: str,
                    tls_verify: bool) -> dict:
    """Second connection: an ordinary TLS handshake to capture version,
    cipher and the peer certificate DER (the HRR exchange can't carry it)."""
    out = {"cert_curve": "", "cert_sig_alg": "", "cert_sha256": "",
           "cipher": "", "handshake_version": ""}
    sock = None
    ssock = None
    try:
        sock = _open_raw_socket(host, port, timeout, saprouter)
        ctx = ssl.create_default_context()
        if not tls_verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        server_hostname = host if host and not _is_ip_literal(host) else None
        ssock = ctx.wrap_socket(sock, server_hostname=server_hostname,
                                do_handshake_on_connect=False)
        # Drive the handshake against a TOTAL monotonic deadline.  settimeout
        # bounds each individual recv, not the whole handshake, so a hostile
        # target that dribbles handshake bytes just under the per-recv timeout
        # could otherwise keep ctx.wrap_socket running indefinitely and stall
        # the node's sequential posture scan.  Mirrors _read_handshake_response.
        ssock.setblocking(False)
        _deadline = time.monotonic() + timeout
        while True:
            try:
                ssock.do_handshake()
                break
            except ssl.SSLWantReadError:
                _rem = _deadline - time.monotonic()
                if _rem <= 0:
                    raise socket.timeout("tls handshake deadline exceeded")
                select.select([ssock], [], [], _rem)
            except ssl.SSLWantWriteError:
                _rem = _deadline - time.monotonic()
                if _rem <= 0:
                    raise socket.timeout("tls handshake deadline exceeded")
                select.select([], [ssock], [], _rem)
        try:
            out["handshake_version"] = ssock.version() or ""
        except Exception:
            pass
        try:
            c = ssock.cipher()
            out["cipher"] = c[0] if c else ""
        except Exception:
            pass
        try:
            der = ssock.getpeercert(binary_form=True)
            out.update(parse_cert_der(der))
        except Exception:
            pass
    except Exception:
        pass
    finally:
        for s in (ssock, sock):
            try:
                if s is not None:
                    s.close()
            except Exception:
                pass
    return out


def probe_tls_pq(host: str, port: int, *, saprouter: str = "",
                 timeout: float = 4.0, tls_verify: bool = False) -> dict:
    """Probe a single TLS endpoint for its key-exchange group + cert curve.

    Returns a flat, JSON-serialisable posture dict.  Never raises.
    """
    t0 = time.monotonic()
    out = {
        "reachable": False,
        "tls_version": "",
        "tls13_capable": False,
        "serverhello": False,
        "tls13_proven_absent": False,
        "negotiated_group": -1,
        "group_name": "",
        "pq_hybrid": False,
        "weak_kex_curve": False,
        "offered": [group_name(g) for g in _OFFERED_GROUPS],
        "hrr": False,
        "alert": None,
        "cipher": "",
        "cert_curve": "",
        "cert_sig_alg": "",
        "cert_sha256": "",
        "cert_weak_curve": False,
        "classification": CLASS_UNREACHABLE,
        "error": "",
        "elapsed_ms": 0,
        "ts": _utc_ts_slug(),
    }
    if not host:
        out["error"] = "no host"
        return out

    # Connection (a): raw ClientHello + HRR oracle → preferred group.
    sock = None
    try:
        sock = _open_raw_socket(host, port, timeout, saprouter)
        sock.sendall(build_client_hello(host))
        resp = _read_handshake_response(sock, timeout)
        if resp:
            out["reachable"] = True
            parsed = parse_server_response(resp)
            out["hrr"] = parsed["hrr"]
            out["alert"] = parsed["alert"]
            if parsed["tls_version"]:
                out["tls_version"] = parsed["tls_version"]
            out["tls13_capable"] = (parsed["selected_version"] == 0x0304)
            out["serverhello"] = parsed["is_serverhello"]
            grp = parsed["negotiated_group"]
            if grp >= 0:
                out["negotiated_group"] = grp
                name = group_name(grp)
                out["group_name"] = name
                out["pq_hybrid"] = is_pq_hybrid(name)
                out["weak_kex_curve"] = name in _WEAK_KEX_CURVES
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass

    # Connection (b): ordinary handshake → version, cipher, certificate.
    cert = _cert_handshake(host, port, timeout, saprouter, tls_verify)
    if cert.get("cipher") or cert.get("cert_sha256"):
        out["reachable"] = True
    out["cipher"] = cert.get("cipher", "")
    out["cert_curve"] = cert.get("cert_curve", "")
    out["cert_sig_alg"] = cert.get("cert_sig_alg", "")
    out["cert_sha256"] = cert.get("cert_sha256", "")
    # The ordinary handshake's negotiated version is a FLOOR; only use it to
    # fill a blank, never to override the 1.3-capability proof from (a).
    if not out["tls_version"] and cert.get("handshake_version"):
        out["tls_version"] = cert["handshake_version"]
    # A COMPLETED TLS 1.3 handshake (connection b) is itself authoritative
    # proof of 1.3 capability — honour it when the HRR oracle (a) was dropped
    # or filtered (e.g. a middlebox / WebDispatcher that rejects the
    # nonstandard empty-key_share ClientHello).  Without this the flag/report/
    # GUI, which gate on tls13_capable, would print the self-contradictory
    # "does not support TLS 1.3 (negotiated TLSv1.3)".
    if cert.get("handshake_version") == "TLSv1.3":
        out["tls13_capable"] = True
    # "No TLS 1.3" is PROVEN only when connection (a) actively answered our
    # TLS-1.3-only ClientHello without negotiating 1.3 (a lower ServerHello or
    # an alert).  If (a) was merely dropped/filtered and (b) floored below 1.3,
    # 1.3 is UNCONFIRMED, not absent — the floor-not-ceiling invariant.
    out["tls13_proven_absent"] = bool(
        (out["serverhello"] or out["alert"] is not None)
        and not out["tls13_capable"])
    # A P-256 leaf public key is in NSA scope regardless of who signed it:
    # gate on the leaf key's own curve, NOT the CA's signature algorithm (a
    # P-256 EC leaf signed by an RSA CA — e.g. google.com — is still a
    # 256-bit key to retire; Chrome 2027-03-15 distrusts ECDSA P-256 CA keys).
    out["cert_weak_curve"] = cert_curve_is_weak(out["cert_curve"])

    out["classification"] = _classify(out)
    out["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
    return out


def _classify(out: dict) -> str:
    """Summarise the posture into one CLASS_* bucket (pure function)."""
    if not out.get("reachable"):
        return CLASS_UNREACHABLE
    v = out.get("tls_version", "")
    if v in ("TLSv1", "TLSv1.1"):
        return CLASS_LEGACY
    if out.get("pq_hybrid"):
        return CLASS_PQ_HYBRID
    if out.get("tls13_capable") or v == "TLSv1.3":
        return CLASS_CLASSICAL
    if v == "TLSv1.2":
        return CLASS_TLS12_ONLY
    return CLASS_CLASSICAL


def _safe_host(host: str) -> str:
    """Filesystem-safe token for a host in a loot filename (IPv6 colons,
    SAProuter-prefixed names, etc. collapse to '_')."""
    return "".join(c if (c.isalnum() or c in ".-") else "_"
                   for c in (host or "")) or "nohost"


def write_loot(sid: str, port: int, payload: dict, host: str = "") -> str:
    """Persist a per-(host,port) posture result as 0600 JSON under
    ``loot/tls_pqc/<SID>/``.  The filename carries the host so an HA pair
    exposing the SAME TLS port on different hosts (#255/#246) does not
    collide.  Returns the absolute path (or '' on failure)."""
    try:
        from sapmap_state import ensure_loot_dir
        base = ensure_loot_dir(os.path.join("tls_pqc", sid))
        import json
        fname = (f"tlsscan_{_safe_host(host)}_{port}_{_utc_ts_slug()}.json"
                 if host else f"tlsscan_{port}_{_utc_ts_slug()}.json")
        path = os.path.join(base, fname)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, sort_keys=True)
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        return path
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Integration + findings (issue #381 PR2)
# ---------------------------------------------------------------------------
#
# These operate on an already-discovered node's TLS ports.  The trigger is
# on-demand (the GUI route / script verb / MCP tool in PR3-PR4), matching the
# opt-in convention of the sibling active probes (check_wsrfc,
# enum_webservices) rather than auto-running on every base scan.

# TLS-capable SAP service labels (from sap_port_scheme.py) the probe targets.
_TLS_SERVICE_LABELS = frozenset({
    "icm_https", "wd_https", "j2ee_https", "sapstartsrv_s", "saphost_https",
})
# Host Agent HTTPS: the Host Agent does NOT support TLS 1.3 at all, so a
# TLS-1.2-only posture there is EXPECTED, not a misconfiguration.
_HOSTAGENT_LABELS = frozenset({"saphost_http", "saphost_https"})

_ATTACK_CAPABILITY = "discovery.tls_pq_posture"


def _node_tls_ports(node) -> list:
    """Return sorted ``[(host, port_int, service_label), ...]`` for the
    node's TLS-capable ports, de-duplicated by **(host, port)**.

    Keying by (host, port) — not the bare port — preserves the
    host-travels-with-port invariant (#255/#246): a distributed node whose
    instances expose the SAME TLS port on DIFFERENT hosts (e.g. an HA
    app-server pair both on instance 00 → icm_https 44300 on two boxes)
    yields BOTH endpoints, so both get probed instead of the second being
    collapsed into the first.  The per-instance host is resolved inline
    (hostname → ip → node.ip → node.hostname), mirroring
    ``sap_sicf_enum._icm_candidates``."""
    seen: dict = {}
    for inst in getattr(node, "instances", None) or []:
        inst_host = (getattr(inst, "hostname", "") or getattr(inst, "ip", "")
                     or getattr(node, "ip", "") or getattr(node, "hostname", ""))
        for p, label in (getattr(inst, "ports", None) or {}).items():
            # The scanner stores some port labels as dicts (e.g. a restored
            # gateway: {"service": "gateway", "instance_nr": "00"}); coerce to
            # the service string before the frozenset membership test, which
            # would otherwise raise TypeError on an unhashable dict and skip
            # every TLS port on the node.  Mirrors _icm_candidates.
            if isinstance(label, dict):
                label = label.get("service", "") or ""
            if not isinstance(label, str):
                continue
            if label in _TLS_SERVICE_LABELS:
                try:
                    seen.setdefault((inst_host, int(p)), label)
                except (TypeError, ValueError):
                    continue
    return [(h, p, lbl) for (h, p), lbl in sorted(seen.items())]


def posture_entry_port(key, entry) -> int:
    """Port of a ``node.tls_posture`` entry.  New entries carry ``port`` in
    the value dict (#381 PR6); a pre-PR6 state file keyed the dict by the bare
    int port with no ``host`` — so fall back to the key (int, or the tail of a
    ``host:port`` composite) when the value lacks it."""
    if isinstance(entry, dict) and entry.get("port") is not None:
        try:
            return int(entry["port"])
        except (TypeError, ValueError):
            pass
    try:
        return int(key)
    except (TypeError, ValueError):
        tail = str(key).rsplit(":", 1)[-1]
        return int(tail) if tail.isdigit() else 0


def posture_entry_host(key, entry) -> str:
    """Host of a ``node.tls_posture`` entry (value ``host`` first, then the
    head of a ``host:port`` composite key); '' for a pre-PR6 bare-int key."""
    if isinstance(entry, dict) and entry.get("host"):
        return entry["host"]
    s = str(key)
    return s.rsplit(":", 1)[0] if ":" in s else ""


def integrate_tls_pq_posture(node, state=None, *, probe=None, saprouter=None,
                             timeout: float = 4.0) -> dict:
    """Probe every TLS-capable (host, port) on ``node``, stamp
    ``node.tls_posture`` and emit posture findings.  ``probe`` is injectable
    for tests.  Returns the ``{"host:port": posture}`` map just resolved —
    keyed by (host, port) so an HA pair sharing a TLS port across two hosts
    (#255/#246) keeps BOTH postures instead of the second overwriting the
    first.  Never raises."""
    sid = getattr(node, "sid", "?")
    probe = probe or probe_tls_pq
    sr = saprouter if saprouter is not None else (getattr(node, "saprouter", "") or "")
    results: dict = {}
    for host, port, label in _node_tls_ports(node):
        try:
            r = probe(host, port, saprouter=sr, timeout=timeout)
        except Exception as e:   # defence in depth — probe itself never raises
            r = {"reachable": False, "error": f"{type(e).__name__}: {e}",
                 "classification": CLASS_UNREACHABLE}
        r["service"] = label
        r["port"] = port
        r["host"] = host
        results[f"{host}:{port}" if host else str(port)] = r
        try:
            write_loot(sid, port, r, host=host)
        except Exception:
            pass
    try:
        # Merge, but drop any prior entry for a port we just re-probed: a
        # pre-#381-PR6 state file keyed posture by the bare int port, so
        # without this a re-probe would leave a stale int-keyed duplicate
        # (and mixed int/str keys) beside the new "host:port" entry.
        new_ports = {r.get("port") for r in results.values()}
        merged = {k: v for k, v in (getattr(node, "tls_posture", None) or {}).items()
                  if posture_entry_port(k, v) not in new_ports}
        merged.update(results)
        node.tls_posture = merged
    except Exception:
        pass
    print(f"[+] {sid}: TLS/PQC posture — probed {len(results)} TLS endpoint(s)")
    try:
        flag_tls_pq_posture(node, state)
    except Exception as e:
        print(f"[!] {sid}: TLS/PQC finding emit failed — {type(e).__name__}: {e}")
    return results


def flag_tls_pq_posture(node, state=None) -> list:
    """Emit posture findings from ``node.tls_posture``.  One version/KEX
    finding per reachable port, plus optional weak-curve / cert notes.
    Returns the list of emitted records.  Never raises."""
    sid = getattr(node, "sid", "?")
    try:
        from sapmap_findings import emit_finding
    except Exception:
        return []

    emitted = []
    items = sorted(
        (getattr(node, "tls_posture", None) or {}).items(),
        key=lambda kv: (posture_entry_port(kv[0], kv[1]),
                        posture_entry_host(kv[0], kv[1])))
    for key, p in items:
        if not isinstance(p, dict) or not p.get("reachable"):
            continue
        port = posture_entry_port(key, p)
        host = posture_entry_host(key, p)
        label = p.get("service", "")
        is_hostagent = label in _HOSTAGENT_LABELS
        ver = p.get("tls_version", "") or "?"
        grp = p.get("group_name", "") or "?"
        loc = f"{host}:{port}" if host else f":{port}"
        where = f"{loc} ({label or 'tls'})"

        # --- primary version / key-exchange posture ---
        if p.get("classification") == CLASS_LEGACY:
            rec = emit_finding(
                "HIGH", sid,
                f"Legacy TLS ({ver}) negotiated on {where} — TLS 1.0/1.1 is "
                f"deprecated and offers no harvest-now-decrypt-later (HNDL) "
                f"protection.  Disable 1.0/1.1; require TLS 1.2+ (AEAD/PFS) "
                f"and TLS 1.3 where the kernel supports it.",
                ref="tls.legacy_version", attack_capability=_ATTACK_CAPABILITY,
                meta={"port": port, "host": host, "service": label, "tls_version": ver})
        elif p.get("pq_hybrid"):
            rec = emit_finding(
                "INFO", sid,
                f"Post-quantum hybrid key exchange ({grp}) negotiated on "
                f"{where} — this endpoint IS protected against harvest-now-"
                f"decrypt-later.",
                ref="tls.pq_ready", attack_capability=_ATTACK_CAPABILITY,
                meta={"port": port, "host": host, "service": label, "group": grp,
                      "tls_version": ver})
        elif is_hostagent and not p.get("tls13_capable"):
            # EXPECTED: the SAP Host Agent does not support TLS 1.3 at all.
            rec = emit_finding(
                "INFO", sid,
                f"SAP Host Agent on {where} negotiated {ver} with no TLS 1.3 "
                f"/ post-quantum key exchange — this is EXPECTED (the Host "
                f"Agent does not support TLS 1.3).  Mitigate at the network "
                f"layer (restrict/relay 1128-1129) rather than treating it as "
                f"a server misconfiguration.",
                ref="tls.hostagent_tls12_expected",
                attack_capability=_ATTACK_CAPABILITY,
                meta={"port": port, "host": host, "service": label, "tls_version": ver,
                      "expected": True})
        elif p.get("tls13_capable"):
            rec = emit_finding(
                "MEDIUM", sid,
                f"TLS 1.3 endpoint on {where} negotiated a classical-only "
                f"key exchange ({grp}) — no post-quantum hybrid, so recorded "
                f"traffic is exposed to harvest-now-decrypt-later.  Enable a "
                f"PQ-hybrid group (CommonCryptoLib EC_X25519MLKEM768, 8.6.x, "
                f"engages automatically on TLS 1.3 when both ends support it).",
                ref="tls.no_pq_hybrid", attack_capability=_ATTACK_CAPABILITY,
                meta={"port": port, "host": host, "service": label, "group": grp,
                      "tls_version": ver, "tls13": True})
        elif p.get("tls13_proven_absent"):
            # Connection (a) actively answered our TLS-1.3-only ClientHello
            # without negotiating 1.3 (a lower ServerHello or an alert) — proof,
            # not a floor observation → no PQ key exchange is possible.
            rec = emit_finding(
                "MEDIUM", sid,
                f"Endpoint on {where} did not establish TLS 1.3 (observed "
                f"{ver}) when offered a TLS-1.3-only handshake — TLS 1.2 "
                f"cannot carry a post-quantum key exchange, so recorded "
                f"traffic has zero harvest-now-decrypt-later protection.  "
                f"Upgrade to a kernel/CommonCryptoLib that does TLS 1.3 (AS "
                f"ABAP: ABAP Platform 2023 / Kernel 7.93 PL84+ / CCL 8.5.55+).",
                ref="tls.no_pq_hybrid", attack_capability=_ATTACK_CAPABILITY,
                meta={"port": port, "host": host, "service": label, "tls_version": ver,
                      "tls13": False})
        else:
            # Connection (a) gave no usable answer and the fallback handshake
            # floored below 1.3.  We canNOT prove the endpoint lacks TLS 1.3
            # (a middlebox may have dropped our empty-key_share ClientHello, or
            # the local OpenSSL lacks 1.3) — floor-not-ceiling: report it as
            # unconfirmed rather than asserting "no HNDL protection".
            rec = emit_finding(
                "INFO", sid,
                f"TLS 1.3 support on {where} could not be confirmed — the "
                f"TLS-1.3-only probe got no usable answer and a fallback "
                f"handshake negotiated {ver}.  Re-probe directly, or check a "
                f"middlebox / SAP Web Dispatcher in front; if the endpoint is "
                f"genuinely TLS 1.2-only it has no harvest-now-decrypt-later "
                f"protection.",
                ref="tls.tls13_unconfirmed",
                attack_capability=_ATTACK_CAPABILITY,
                meta={"port": port, "host": host, "service": label, "tls_version": ver,
                      "tls13": False, "indeterminate": True})
        if rec:
            emitted.append(rec)

        # --- weak negotiated curve (only when NOT a hybrid; the X25519 base
        #     of EC_X25519MLKEM768 is the hybrid, do not double-flag it) ---
        if p.get("weak_kex_curve") and not p.get("pq_hybrid"):
            rec = emit_finding(
                "INFO", sid,
                f"Endpoint on {where} negotiated a 256-bit curve ({grp}) for "
                f"key exchange — the NSA PQC advisory flags curves other than "
                f"P-384/P-521.  SAP tension: X25519 is also the base of the "
                f"only PQ-hybrid group (EC_X25519MLKEM768), so on SAP today an "
                f"endpoint cannot be both PQ-hybrid and free of 256-bit curves.",
                ref="tls.weak_curve_negotiated",
                attack_capability=_ATTACK_CAPABILITY,
                meta={"port": port, "host": host, "service": label, "group": grp})
            if rec:
                emitted.append(rec)

        # --- weak certificate curve (dated external deadline) ---
        if p.get("cert_weak_curve"):
            rec = emit_finding(
                "INFO", sid,
                f"Leaf certificate on {where} uses a 256-bit P-256 public "
                f"key (cert curve {p.get('cert_curve', '')}, CA signature "
                f"{p.get('cert_sig_alg', '') or '?'}) — in scope for the NSA "
                f"P-384/P-521 direction, and Chrome distrusts ECDSA P-256 CA "
                f"keys from 2027-03-15.  Plan a P-384/P-521 (or RSA-3K) "
                f"re-issue.",
                ref="tls.cert_weak_curve", attack_capability=_ATTACK_CAPABILITY,
                meta={"port": port, "host": host, "service": label,
                      "cert_curve": p.get("cert_curve", ""),
                      "cert_sig_alg": p.get("cert_sig_alg", "")})
            if rec:
                emitted.append(rec)

    return emitted


def sweep_tls_pq_posture(state, *, cancel_event=None, saprouter=None,
                         max_workers: int = 8, timeout: float = 4.0,
                         probe=None) -> dict:
    """End-of-scan TLS 1.3 / post-quantum posture sweep (issue #381).

    Probes every **confirmed-open** TLS port on every discovered SAP node — the
    ports already live in each node's ``instances[].ports`` because the scan
    found them open, so no closed/filtered port is ever touched and there are
    no timeout stalls.  Reuses :func:`integrate_tls_pq_posture` per node (stamps
    ``node.tls_posture``, emits findings, writes 0600 loot) and runs those
    **in parallel across systems**, honouring ``cancel_event``.  Default-on in
    a scan; the operator opts out via the scan option ``tls_pqc_sweep=False`` /
    the CLI ``--no-tls-pqc``.  Never raises.  Returns a summary dict.

    ``state`` may be a SAPMAPState (its ``.nodes`` are swept) or an iterable of
    nodes.  ``probe`` is injectable for tests.
    """
    try:
        if hasattr(state, "nodes"):
            nodes = list((getattr(state, "nodes", None) or {}).values())
        else:
            nodes = list(state or [])
    except Exception:
        return {"systems": 0, "ports": 0, "pq_ready": 0, "weak": 0, "reachable": 0}

    targets = [(n, _node_tls_ports(n)) for n in nodes]
    targets = [(n, ports) for n, ports in targets if ports]
    if not targets:
        return {"systems": 0, "ports": 0, "pq_ready": 0, "weak": 0, "reachable": 0}

    total_ports = sum(len(ports) for _, ports in targets)
    t0 = time.monotonic()
    print(f"[*] TLS/PQC sweep: probing {total_ports} TLS endpoint(s) across "
          f"{len(targets)} system(s) in parallel (max {max_workers}) ...")

    from concurrent.futures import ThreadPoolExecutor, as_completed

    def _one(node):
        if cancel_event is not None and cancel_event.is_set():
            return node, 0
        try:
            res = integrate_tls_pq_posture(node, state if hasattr(state, "nodes") else None,
                                           probe=probe, saprouter=saprouter,
                                           timeout=timeout)
            return node, len(res or {})
        except Exception as e:   # defence in depth — integrate never raises
            print(f"[!] TLS/PQC sweep: {getattr(node, 'sid', '?')} — "
                  f"{type(e).__name__}: {e}")
            return node, 0

    done_sys = done_ports = 0
    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(targets)))) as ex:
        futs = [ex.submit(_one, n) for n, _ in targets]
        for fut in as_completed(futs):
            if cancel_event is not None and cancel_event.is_set():
                print("[#] TLS/PQC sweep cancelled by operator.")
                break
            try:
                _node, k = fut.result()
            except Exception:
                continue
            done_sys += 1
            done_ports += k
            print(f"[*] TLS/PQC sweep progress — {done_sys}/{len(targets)} "
                  f"system(s), {done_ports}/{total_ports} endpoint(s) probed")

    pq = weak = reach = 0
    for n, _ in targets:
        for key, p in (getattr(n, "tls_posture", None) or {}).items():
            if not isinstance(p, dict) or not p.get("reachable"):
                continue
            reach += 1
            if p.get("pq_hybrid"):
                pq += 1
            elif (p.get("tls13_capable") or p.get("tls13_proven_absent")
                  or p.get("classification") in (CLASS_LEGACY, CLASS_TLS12_ONLY,
                                                  CLASS_CLASSICAL)):
                weak += 1
    dt = time.monotonic() - t0
    print(f"[+] TLS/PQC sweep done — {total_ports} endpoint(s) across "
          f"{len(targets)} system(s) in {dt:.1f}s; {pq} PQ-ready, "
          f"{weak} weak / no-PQ, {reach} reachable; loot → loot/tls_pqc/")
    return {"systems": len(targets), "ports": total_ports,
            "pq_ready": pq, "weak": weak, "reachable": reach}
