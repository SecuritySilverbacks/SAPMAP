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
