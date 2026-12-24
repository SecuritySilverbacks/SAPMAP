"""Issue #21 PR 3 — SAP Graph OAuth2 token consumer.

Parses ``/GRAPH/<tenant>[/<client>]`` RSECTAB entries into their
``access_token`` / ``refresh_token`` / ``tenant`` fields and offers
a single read-only ``/me`` validator so operators can confirm
whether a recovered bearer still works, without ever exchanging the
refresh token (exchange rotates the token server-side and breaks
the legitimate SAP integration's next Graph call — see memory
`codex_security_review_2026_11` for the broader "never widen blast
radius" rule).

**Explicitly out of scope** for issue #21 close-out (filed as
follow-up material when operators surface specific needs):
  * Graph API deeper exploration (``/me/messages``, ``/me/calendar``,
    ``/users``, ``/sites``, OneDrive) — out of scope for a probe
  * Refresh-token exchange via ``login.microsoftonline.com`` — Entra
    audit-log trigger + rotation side-effect

The /me validator uses pure-stdlib ``urllib.request`` + the certifi-
grafted ``btp_ssl_context()`` helper (issue #238) so the Graph HTTPS
call is verified against a known-good CA bundle, and never falls
back to ``verify=False``.
"""
from __future__ import annotations

import base64
import json
import re
import ssl
import urllib.error
import urllib.request
from typing import Any


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

# A JWT bearer starts with the base64url-encoded JOSE header
# ``{"alg":"RS256","typ":"JWT",...}`` whose first chars are always
# ``eyJ`` after urlsafe-b64.  This regex surfaces a bearer token
# embedded in an otherwise unknown blob (operator-written wrapper,
# per-customer serialisation shape).  The minimum run-length of
# 10 chars after ``eyJ`` is enough to match the smallest realistic
# JOSE headers (shortest one in the wild is 18 chars total) while
# rejecting the bare ``eyJ`` prefix that could appear in unrelated
# base64 data.
_JWT_PATTERN = re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")

# Tenant GUID (8-4-4-4-12 hex) — the canonical Entra tenant id.
_TENANT_GUID_PATTERN = re.compile(
    rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    rb"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)


def parse_graph_blob(blob: bytes | str) -> dict:
    """Parse a decrypted /GRAPH/ RSECTAB entry into structured fields.

    Tries JSON first (the most common shape produced by SAP's
    Microsoft 365 integration adapters) then falls back to a
    regex-based eyJ-prefix + tenant-GUID sweep for custom
    serialisations.

    Returns a dict with the keys present in the blob:
      {'access_token', 'refresh_token', 'tenant', 'expires_at',
       'parse_warning'}

    ``parse_warning: True`` is set when the blob could not be
    parsed definitively (empty access_token, malformed JSON, etc.).
    On total failure returns ``{'parse_warning': True}`` without
    raising — the operator can still reveal-on-click the raw blob
    in the GUI panel.
    """
    if isinstance(blob, str):
        try:
            blob = blob.encode("latin-1")
        except Exception:
            return {"parse_warning": True}
    if not blob:
        return {"parse_warning": True}

    out: dict = {}

    # Path 1 — JSON
    try:
        data = json.loads(blob.decode("utf-8", errors="replace"))
        if isinstance(data, dict):
            for src, dst in (
                    ("access_token",  "access_token"),
                    ("refresh_token", "refresh_token"),
                    ("tenant",        "tenant"),
                    ("tenant_id",     "tenant"),
                    ("expires_at",    "expires_at"),
                    ("expires_on",    "expires_at"),
                    ("resource",      "resource"),
                    ("scope",         "scope")):
                if src in data and data[src] is not None:
                    out[dst] = data[src]
            if out:
                return out
    except (UnicodeDecodeError, json.JSONDecodeError):
        pass

    # Path 2 — regex-sweep fallback
    m = _JWT_PATTERN.search(blob)
    if m:
        out["access_token"] = m.group(0).decode("ascii", errors="replace")
    tm = _TENANT_GUID_PATTERN.search(blob)
    if tm:
        out["tenant"] = tm.group(0).decode("ascii", errors="replace")

    if not out:
        return {"parse_warning": True}

    out["parse_warning"] = False
    return out


# ---------------------------------------------------------------------------
# /me validator — single read-only Graph call
# ---------------------------------------------------------------------------

_ME_URL = "https://graph.microsoft.com/v1.0/me"


def verify_graph_token(access_token: str, *, timeout: float = 10.0) -> dict:
    """GET ``graph.microsoft.com/v1.0/me`` with ``Authorization:
    Bearer <access_token>``.  Returns a redacted result dict.

    The caller must have operator consent (GUI confirmation modal
    or MCP ``confirm=True``) because the HTTP call shows up in the
    tenant's Entra sign-in / audit log with the operator's source
    IP and the compromised principal.

    Returns:
      {
        'valid':       bool,
        'status':      int,                # HTTP status (0 on error)
        'principal':   {upn, display_name, id} | {},
        'error':       str,
      }

    The access token is NEVER echoed back.  The response body's
    ``displayName`` / ``userPrincipalName`` / ``id`` fields are
    returned so the operator can confirm which account they now
    hold — everything else is dropped.
    """
    result: dict = {
        "valid": False,
        "status": 0,
        "principal": {},
        "error": "",
    }
    if not access_token or not isinstance(access_token, str):
        result["error"] = "missing access_token"
        return result

    # Lazy import of the BTP TLS helper so the module loads on a
    # stripped build (no sap_btp).  Falls back to stdlib default
    # context — which still verifies certs, just without the
    # certifi graft that issue #238 added for python.org framework
    # builds with an empty default store.
    try:
        from sap_btp import btp_ssl_context
        ctx = btp_ssl_context(insecure=False)
    except Exception:
        ctx = ssl.create_default_context()

    req = urllib.request.Request(
        _ME_URL,
        headers={
            "Authorization": f"Bearer {access_token}",
            "Accept":        "application/json",
            # Generic user-agent — never include SAPMAP operator id
            # or the compromised node's SID (would leak to MS logs).
            "User-Agent":    "Mozilla/5.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) \
                as resp:
            result["status"] = resp.status
            body = resp.read(65536)
            try:
                data = json.loads(body.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                data = {}
            # Pick only non-sensitive identity markers.
            result["principal"] = {
                "upn":          data.get("userPrincipalName") or "",
                "display_name": data.get("displayName") or "",
                "id":           data.get("id") or "",
            }
            result["valid"] = bool(result["principal"]["upn"]
                                   or result["principal"]["id"])
            if not result["valid"]:
                result["error"] = "200 but no principal fields"
    except urllib.error.HTTPError as e:
        result["status"] = e.code
        if e.code == 401:
            result["error"] = "401 Unauthorized — bearer rejected / expired"
        elif e.code == 403:
            result["error"] = "403 Forbidden — token lacks /me scope"
        else:
            result["error"] = f"HTTP {e.code}"
    except urllib.error.URLError as e:
        result["error"] = f"network error: {e.reason}"
    except Exception as e:
        result["error"] = f"{type(e).__name__}: {e}"

    return result
