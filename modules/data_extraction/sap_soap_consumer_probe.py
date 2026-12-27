"""Issue #21 PR 4 — SAP SOA Manager consumer-proxy credentials.

RSECTAB entries under ``/SOAP RUNTIME/<proxy>/<logical_port>`` /
``/WSP_<...>`` / ``/SRT/<...>`` hold the HTTP basic-auth
passwords (or tokens / client-cert refs) that the ABAP kernel uses
to call OUT to external WS endpoints from SOAMANAGER-registered
consumer proxies.  Pre-issue-21-PR-4 they were decrypted but
categorised as 'other' with no downstream consumer.

This module:

  1. Parses the ident shape into (proxy_name, logical_port).
  2. Resolves each ident → endpoint URL + runtime user via
     ``RFC_READ_TABLE`` on ``LCRT_WS_PROP`` + ``SRT_LPORT_TAB``.
  3. Fires an OPT-IN outbound reachability + auth-confirm probe:
       - GET <url>?wsdl                  (always safe — WSDL is
                                           public metadata by SAP
                                           design)
       - GET <url> with Basic creds      (single auth-confirm
                                           probe — only fired when
                                           the first GET returned
                                           401 WWW-Authenticate:
                                           Basic, so we don't
                                           blind-spray creds)

Hard scope invariants pinned by tests:

  * NEVER POSTs ``<soap:Envelope>`` — SOAP operations trigger
    real business transactions (PO, payment, CRM write).  The
    probe is a reachability + auth-confirm check only.

  * Pre-socket blocklist: skip localhost / 127.0.0.1 / ::1 /
    0.0.0.0 / the SAPMAP node's own ip/hostname.  SOA Manager
    routinely stores loopback debug endpoints; we must not
    probe ourselves + we must not probe through SAPMAP's own
    tunnel.

  * Default-OFF — the probe only fires when the operator
    explicitly flips ``enable_probe=True`` via the GUI ctx-menu
    action or the opt-in integrate_soap_consumers_from_secstore
    kwarg.  The categoriser + resolver always run; the socket
    opens never happen without consent.
"""
from __future__ import annotations

import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


# ---------------------------------------------------------------------------
# Ident parsing
# ---------------------------------------------------------------------------

# Three ident shapes observed across SOA Manager versions.  All start
# anchored.  "SOAP RUNTIME" is the modern canonical; /WSP_ and /SRT/
# are legacy / sibling namespaces.
_RE_SOAP_RUNTIME = re.compile(
    r"^(?:/SOAP RUNTIME/|/WSP_|/SRT/)(?P<proxy>[^/]+)"
    r"(?:/(?P<lp>[^/]+))?"
)


def parse_soap_runtime_ident(ident: str) -> dict:
    """Parse a /SOAP RUNTIME/... ident into its proxy_name + logical_port.

    Returns ``{proxy_name, logical_port}`` — both strings, logical_port
    may be empty when the ident names a proxy-wide default.  Returns
    both as ``''`` on malformed input (helper never raises).
    """
    if not ident:
        return {"proxy_name": "", "logical_port": ""}
    m = _RE_SOAP_RUNTIME.match(ident)
    if not m:
        return {"proxy_name": "", "logical_port": ""}
    return {
        "proxy_name":   m.group("proxy") or "",
        "logical_port": m.group("lp") or "",
    }


# ---------------------------------------------------------------------------
# Self / localhost blocklist
# ---------------------------------------------------------------------------

_LOOPBACK_HOSTS = frozenset({
    "localhost", "127.0.0.1", "::1", "0.0.0.0", "",
})


def _is_self_or_localhost(url: str, node) -> bool:
    """True iff ``url``'s hostname is a loopback or the SAPMAP
    node's own IP / hostname.  Must be checked BEFORE opening a
    socket — the probe never contacts the system it decrypted
    from (self-DoS risk + noise) nor a loopback endpoint (debug-
    only, no engagement value).
    """
    try:
        host = urllib.parse.urlparse(url).hostname or ""
    except ValueError:
        return True   # malformed URL — don't probe
    host = host.lower()
    if host in _LOOPBACK_HOSTS:
        return True
    node_hosts = {(getattr(node, "ip", "") or "").lower(),
                  (getattr(node, "hostname", "") or "").lower()}
    node_hosts.discard("")
    return host in node_hosts


# ---------------------------------------------------------------------------
# Probe — WSDL GET + optional Basic auth-confirm
# ---------------------------------------------------------------------------

def _basic_auth_header(user: str, password: str) -> str:
    import base64 as _b64
    raw = f"{user}:{password}".encode("latin-1", errors="replace")
    return "Basic " + _b64.b64encode(raw).decode("ascii")


def probe_endpoint(url: str, user: str = "", password: str = "",
                   *, timeout: float = 10.0,
                   fetch_wsdl: bool = True) -> dict:
    """Probe a SOAP consumer endpoint for reachability + auth validity.

    Protocol:
      1. If ``fetch_wsdl``, GET ``<url>?wsdl`` — classifies into
         ``reachable_200_wsdl`` / ``reachable_401`` / other.
      2. On ``401 WWW-Authenticate: Basic``, retry GET ``<url>``
         with the supplied Basic creds.  200 vs 401 on this
         retry is the auth-confirm signal.

    NEVER POSTs a SOAP envelope.  See the module docstring for
    the rationale.

    Returns:
      {
        'url':           str,
        'probe_result':  'reachable_200_wsdl' | 'reachable_401' |
                         'cred_valid' | 'cred_invalid' |
                         'reachable_other' | 'cert_pinned' |
                         'dns_fail' | 'timeout' | 'error',
        'http_status':   int,
        'wsdl_bytes':    int,
        'auth_scheme':   'basic' | 'ntlm' | 'bearer' | '',
        'error':         str,
      }
    """
    result: dict = {
        "url": url, "probe_result": "error", "http_status": 0,
        "wsdl_bytes": 0, "auth_scheme": "", "error": "",
    }

    # Pick a TLS context that verifies — reuse the certifi-grafted
    # one from sap_btp when available, fall back to stdlib default.
    try:
        from sap_btp import btp_ssl_context
        ctx = btp_ssl_context(insecure=False)
    except Exception:
        ctx = ssl.create_default_context()

    wsdl_url = (url + ("&" if "?" in url else "?") + "wsdl"
                if fetch_wsdl else url)
    req = urllib.request.Request(
        wsdl_url,
        headers={"User-Agent": "Mozilla/5.0",
                 "Accept": "application/wsdl+xml, text/xml, */*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout,
                                    context=ctx) as resp:
            result["http_status"] = resp.status
            body = resp.read(4096)
            result["wsdl_bytes"] = len(body)
            # A 200 with "<definitions" or "<wsdl" is the happy path.
            if b"<definitions" in body or b"<wsdl:" in body:
                result["probe_result"] = "reachable_200_wsdl"
            else:
                result["probe_result"] = "reachable_other"
            return result
    except urllib.error.HTTPError as e:
        result["http_status"] = e.code
        if e.code == 401:
            auth_hdr = e.headers.get("WWW-Authenticate", "").lower()
            if "basic" in auth_hdr:
                result["auth_scheme"] = "basic"
            elif "bearer" in auth_hdr:
                result["auth_scheme"] = "bearer"
            elif "ntlm" in auth_hdr:
                result["auth_scheme"] = "ntlm"
            result["probe_result"] = "reachable_401"
            # Retry with Basic creds iff basic challenge AND creds supplied.
            if result["auth_scheme"] == "basic" and user and password:
                return _probe_basic_confirm(
                    url, user, password, ctx, timeout, result)
            return result
        result["probe_result"] = "reachable_other"
        return result
    except ssl.SSLCertVerificationError as e:
        result["probe_result"] = "cert_pinned"
        result["error"] = f"TLS verify: {e}"
    except socket.gaierror as e:
        result["probe_result"] = "dns_fail"
        result["error"] = str(e)
    except (socket.timeout, TimeoutError) as e:
        result["probe_result"] = "timeout"
        result["error"] = str(e)
    except (urllib.error.URLError, ssl.SSLError) as e:
        if isinstance(getattr(e, "reason", None), socket.timeout):
            result["probe_result"] = "timeout"
        else:
            result["probe_result"] = "error"
        result["error"] = str(e)
    except Exception as e:
        result["probe_result"] = "error"
        result["error"] = f"{type(e).__name__}: {e}"
    return result


def _probe_basic_confirm(url, user, password, ctx, timeout, result):
    """Follow-up Basic-auth GET on the base URL after a 401 probe."""
    req = urllib.request.Request(
        url, headers={
            "User-Agent": "Mozilla/5.0",
            "Authorization": _basic_auth_header(user, password),
            "Accept": "application/xml, text/xml, */*",
        })
    try:
        with urllib.request.urlopen(req, timeout=timeout,
                                    context=ctx) as resp:
            result["http_status"] = resp.status
            # Any 200/204/302 after Basic is credential validity signal.
            # We intentionally don't inspect the body — a WSDL endpoint
            # that 200s on a BASE URL instead of the WSDL path may be
            # firing an inadvertent op invocation; log the fact + stop.
            result["probe_result"] = "cred_valid"
    except urllib.error.HTTPError as e:
        result["http_status"] = e.code
        if e.code == 401:
            result["probe_result"] = "cred_invalid"
        else:
            result["probe_result"] = "reachable_other"
    except Exception as e:
        result["error"] = f"basic-confirm: {type(e).__name__}: {e}"
    return result


# ---------------------------------------------------------------------------
# Live consumer-binding endpoint resolution (issue #376)
# ---------------------------------------------------------------------------
#
# The RSECTAB /SRT/CONFIG/<GUID> credentials recovered by the categoriser
# do NOT key-join to the live SOA Manager config on every kernel (lab:
# the GUID is neither a BINDING_KEY nor a CONFIG_KEY, and the logical
# SRT_CFG_BNDG / SRT_CFG_DATA tables can be empty).  So instead of trying
# to resolve a URL *per recovered credential*, this resolves the live
# consumer-proxy bindings directly from the runtime config table
# SRT_CFG_CLI_ASGN and returns their real outbound endpoints.  These are
# high-value recon on their own (they name the external hosts the target
# calls out to) and they give the operator concrete URLs to point the
# opt-in probe at.
#
# The endpoint columns HOST / URL / URL_SUFFIX on SRT_CFG_CLI_ASGN are
# ABAP STRING-typed, which plain RFC_READ_TABLE silently drops; they are
# only readable via USE_ET_DATA_4_RETURN (sapmap_rfc.read_table
# long_strings=True).

# Fields: CHAR/short (always readable) + STRING (need long_strings).
_CLI_ASGN_FIELDS = [
    "CLIENT", "BINDING_KEY", "LP_NAME", "PROXY_CLASS",
    "PROTOCOL", "PORT", "DESTINATION",
    "HOST", "URL", "URL_SUFFIX",
]
_SRV_ASGN_FIELDS = ["CLIENT", "BINDING_KEY", "SD_NAME"]


def _assemble_endpoint_url(protocol: str, host: str, port: str,
                           url_path: str, url_suffix: str) -> str:
    """Build a probeable URL from the SRT_CFG_CLI_ASGN endpoint columns.

    Returns '' when there is no HOST (the binding rides an SM59
    DESTINATION instead of a direct URL — the caller resolves that leg
    via RFCDES, out of scope here).
    """
    host = (host or "").strip()
    if not host:
        return ""
    proto = (protocol or "http").strip().lower() or "http"
    port = (port or "").strip()
    path = (url_path or "").strip()
    if path and not path.startswith("/"):
        path = "/" + path
    suffix = (url_suffix or "").strip()
    if ":" in host:
        netloc = f"[{host}]:{port}" if port else f"[{host}]"
    else:
        netloc = f"{host}:{port}" if port else host
    return f"{proto}://{netloc}{path}{suffix}"


def resolve_consumer_bindings(node, creds=None, *, read_table=None,
                              stats=None):
    """Resolve the live SOAP consumer-proxy endpoints from SOA Manager
    runtime config.

    Reads SRT_CFG_CLI_ASGN (client/outbound bindings) and, for recon
    context, SRT_CFG_SRV_ASGN (provider/inbound bindings) over
    authenticated RFC.  The STRING endpoint columns are read via
    ``read_table(..., long_strings=True)``.

    ``read_table`` is injectable so tests can supply a stub; by default
    the real ``sapmap_rfc.read_table`` is imported lazily (avoids a hard
    import cycle + keeps the module importable without the RFC backend).

    ``stats`` — optional dict the caller passes in to learn whether each
    table read SUCCEEDED (vs raised).  Populated with ``cli_read_ok`` /
    ``srv_read_ok`` booleans.  The issue #375 orphan signal needs this to
    distinguish a genuinely-empty live-binding set (safe to reason about)
    from a failed read (must NOT be read as "no live bindings").

    Returns ``list[dict]`` — one entry per live binding::

        {'binding_key', 'client', 'lp_name', 'proxy_class', 'protocol',
         'host', 'port', 'url_path', 'url_suffix', 'destination',
         'endpoint_url', 'side'}

    ``side`` is 'consumer' or 'provider'.  ``endpoint_url`` is '' for a
    DESTINATION-backed or provider binding.
    """
    if read_table is None:
        from sapmap_rfc import read_table as _rt
        read_table = _rt
    if stats is None:
        stats = {}
    stats.setdefault("cli_read_ok", False)
    stats.setdefault("srv_read_ok", False)

    bindings = []

    # --- Consumer (outbound) bindings — the ones that carry a URL ---
    try:
        cli_rows = read_table(node, "SRT_CFG_CLI_ASGN",
                              fields=_CLI_ASGN_FIELDS, creds=creds,
                              long_strings=True, max_rows=2000) or []
        stats["cli_read_ok"] = True
    except Exception as e:
        print(f"[!] {getattr(node, 'sid', '?')}: SRT_CFG_CLI_ASGN read "
              f"failed — {type(e).__name__}: {e}")
        cli_rows = []

    for r in cli_rows:
        endpoint = _assemble_endpoint_url(
            r.get("PROTOCOL", ""), r.get("HOST", ""), r.get("PORT", ""),
            r.get("URL", ""), r.get("URL_SUFFIX", ""))
        bindings.append({
            "binding_key":  (r.get("BINDING_KEY", "") or "").strip(),
            "client":       (r.get("CLIENT", "") or "").strip(),
            "lp_name":      (r.get("LP_NAME", "") or "").strip(),
            "proxy_class":  (r.get("PROXY_CLASS", "") or "").strip(),
            "protocol":     (r.get("PROTOCOL", "") or "").strip().lower(),
            "host":         (r.get("HOST", "") or "").strip(),
            "port":         (r.get("PORT", "") or "").strip(),
            "url_path":     (r.get("URL", "") or "").strip(),
            "url_suffix":   (r.get("URL_SUFFIX", "") or "").strip(),
            "destination":  (r.get("DESTINATION", "") or "").strip(),
            "endpoint_url": endpoint,
            "side":         "consumer",
        })

    # --- Provider (inbound) bindings — recon context, no outbound URL ---
    try:
        srv_rows = read_table(node, "SRT_CFG_SRV_ASGN",
                              fields=_SRV_ASGN_FIELDS, creds=creds,
                              long_strings=False, max_rows=2000) or []
        stats["srv_read_ok"] = True
    except Exception as e:
        print(f"[!] {getattr(node, 'sid', '?')}: SRT_CFG_SRV_ASGN read "
              f"failed — {type(e).__name__}: {e}")
        srv_rows = []

    for r in srv_rows:
        bindings.append({
            "binding_key":  (r.get("BINDING_KEY", "") or "").strip(),
            "client":       (r.get("CLIENT", "") or "").strip(),
            "lp_name":      (r.get("SD_NAME", "") or "").strip(),
            "proxy_class":  "",
            "protocol":     "", "host": "", "port": "",
            "url_path":     "", "url_suffix": "", "destination": "",
            "endpoint_url": "",
            "side":         "provider",
        })

    return bindings


def integrate_soap_bindings(node, state=None, creds=None, *, read_table=None):
    """Resolve live SOAP consumer/provider bindings, stamp them on
    ``node.soap_consumer_bindings`` and emit one INFO finding naming the
    external hosts the target calls out to.

    Returns the resolved binding list.  Safe to call repeatedly — it
    replaces the stamped list and re-emits (the findings-bus dedup window
    collapses repeats).
    """
    sid = getattr(node, "sid", "?")
    stats = {}
    bindings = resolve_consumer_bindings(node, creds=creds,
                                         read_table=read_table, stats=stats)

    consumers = [b for b in bindings if b["side"] == "consumer"]
    providers = [b for b in bindings if b["side"] == "provider"]
    with_url = [b for b in consumers if b["endpoint_url"]]
    via_dest = [b for b in consumers if not b["endpoint_url"]
                and b["destination"]]

    try:
        node.soap_consumer_bindings = bindings
    except Exception:
        pass

    if consumers or providers:
        try:
            from sapmap_findings import emit_finding
            hosts = sorted({b["host"] for b in with_url if b["host"]})
            msg = (
                f"Resolved {len(consumers)} live SOAP consumer-proxy "
                f"binding(s) ({len(with_url)} with a direct outbound URL, "
                f"{len(via_dest)} via an SM59 destination) and "
                f"{len(providers)} provider binding(s) from SOA Manager "
                f"runtime config (SRT_CFG_CLI_ASGN / SRT_CFG_SRV_ASGN).  "
                f"Outbound target host(s): "
                f"{', '.join(hosts[:8]) if hosts else '(none with a direct URL)'}"
                f"{' + ' + str(len(hosts) - 8) + ' more' if len(hosts) > 8 else ''}.  "
                f"These are the external endpoints the ABAP kernel calls "
                f"OUT to — point the opt-in 'Probe SOAP consumer "
                f"endpoints' action at them.")
            emit_finding(
                "INFO", sid, msg,
                ref="soap_consumer.bindings_resolved",
                attack_capability="discovery.soap_url_resolve",
                meta={"n_consumer": len(consumers),
                      "n_provider": len(providers),
                      "n_with_url": len(with_url),
                      "outbound_hosts": hosts})
        except Exception as e:
            print(f"[!] {sid}: soap bindings finding emit failed — "
                  f"{type(e).__name__}: {e}")

    print(f"[+] {sid}: SOAP binding resolution done — "
          f"{len(consumers)} consumer ({len(with_url)} with URL), "
          f"{len(providers)} provider binding(s)")

    # Issue #375 — candidate-orphan hygiene signal (depends on the live
    # binding read above).  Only safe to reason about when the consumer-
    # binding table was actually readable.
    try:
        flag_candidate_orphan_soap_creds(
            node, state, consumer_bindings=consumers,
            binding_read_ok=bool(stats.get("cli_read_ok")))
    except Exception as e:
        print(f"[!] {sid}: candidate-orphan soap flag failed — "
              f"{type(e).__name__}: {e}")

    return bindings


def flag_candidate_orphan_soap_creds(node, state=None, *,
                                     consumer_bindings=None,
                                     binding_read_ok=False):
    """Issue #375 (re-scoped) — conservative 'candidate orphaned SOAP
    credential' hygiene signal.

    Context: the recovered ``/SRT/CONFIG/<GUID>`` SecStore credentials do
    NOT key-join to the live SOA Manager bindings on every kernel (the
    GUID is neither a BINDING_KEY nor a CONFIG_KEY; the logical
    SRT_CFG_BNDG/DATA tables can be empty).  So SAPMAP deliberately does
    NOT claim a specific credential is dead.  Instead, when the live
    consumer-binding table was read successfully, it compares COUNTS: a
    surplus of recovered SOAP credentials over live consumer bindings is
    a candidate pool of stale secrets (credentials for deleted or
    re-activated proxies) — which still matter because a stale credential
    may remain valid on the remote endpoint, and because leftover secrets
    in RSECTAB are a hygiene concern.

    Emits one INFO ``soap_consumer.candidate_orphaned`` finding, and ONLY
    when:
      * ``binding_read_ok`` (we must not read a failed RFC call as "no
        live bindings"), AND
      * there are recovered soap_consumer credentials, AND
      * recovered-cred count > live-consumer-binding count (a surplus).

    Never fires a per-credential verdict.  Returns the emitted record (or
    None).
    """
    sid = getattr(node, "sid", "?")
    if not binding_read_ok:
        return None

    recovered = [e for e in (getattr(node, "secstore_entries", None) or [])
                 if e.get("category") == "soap_consumer" and e.get("password")]
    if not recovered:
        return None

    if consumer_bindings is None:
        consumer_bindings = [b for b in
                             (getattr(node, "soap_consumer_bindings", None) or [])
                             if b.get("side") == "consumer"]
    n_rec = len(recovered)
    n_live = len(consumer_bindings)
    surplus = n_rec - n_live
    if surplus <= 0:
        return None

    try:
        from sapmap_findings import emit_finding
    except Exception:
        return None

    msg = (
        f"{n_rec} recovered SOAP consumer-proxy credential(s) in ABAP "
        f"SecStore, but only {n_live} live consumer binding(s) resolved "
        f"from SOA Manager config — up to {surplus} may be stale / "
        f"orphaned (credentials for deleted or re-activated proxies).  "
        f"NOTE: SAPMAP cannot attribute individual credentials to live "
        f"bindings on this kernel (the /SRT/CONFIG/<GUID> SecStore key "
        f"does not reliably key-join to SRT_CFG_CLI_ASGN.BINDING_KEY), so "
        f"this is a candidate hygiene signal, not a per-credential "
        f"verdict.  A stale credential may still be valid on the remote "
        f"endpoint (test with the opt-in probe) and leftover secrets in "
        f"RSECTAB are a clean-up concern.")
    return emit_finding(
        "INFO", sid, msg,
        ref="soap_consumer.candidate_orphaned",
        attack_capability="creds.soap_consumer",
        meta={"n_recovered": n_rec,
              "n_live_consumer_bindings": n_live,
              "n_candidate_orphans": surplus})
