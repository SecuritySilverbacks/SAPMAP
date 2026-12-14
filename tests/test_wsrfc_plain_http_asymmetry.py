"""wsRFC + plain-HTTP asymmetry fix (issue #305 PR 5d).

PR 1's scanner probes BOTH TLS and plain HTTP (the WebSocket Upgrade
handshake is identical over ws:// and wss://; the scanner correctly
tags ``wsrfc_info["scheme"]`` with the detected transport), but
``saprfclib.connect_ws`` is TLS-only — it unconditionally calls
``ssl.wrap_socket`` on the raw socket, with no ws:// code path.  A
direct authenticated dial against a ``scheme=ws`` endpoint fails at
the TLS handshake with ``SSLError: WRONG_VERSION_NUMBER`` (lab-verified
on 192.168.2.209:8080).

PR 5d closes the asymmetry by adding a new route constant
``WSRFC_ROUTE_CPIC_FALLBACK_PLAIN_HTTP`` — a direct parallel of the
PR 5a ``cpic_fallback_via_router`` route, with the same shape:

* ``scheme=ws`` + no override  → CPIC_FALLBACK_PLAIN_HTTP
* ``scheme=ws`` + wsrfc_override → WSRFC (operator vouches; typically
  points at a ``wss://`` URL on an alternate ICM port)
* ``scheme=ws`` + prefer="wsrfc" → ERROR with an actionable message
  (the operator asked for wsRFC on an endpoint saprfclib can't dial;
  surface it before call time rather than after)
* ``scheme=ws`` + prefer="snc"  → SNC_OVERRIDE (SNC wins, as in PR 5b)
* ``scheme=wss`` (control)      → WSRFC
* ``scheme=""`` (back-compat)   → WSRFC (saved states pre-PR-1 and
  hand-authored fixtures predate the scheme tag; defaulting to WSRFC
  keeps the TLS-first posture)

The GUI dispatcher mirror ``find_wsrfc_route_for_node`` carries the
SAME guard — so the dispatch-ladder falls through to CPIC+SOAP-RFC+SXPG
on a plain-HTTP-only node instead of silently claiming a wsRFC route
it cannot complete (the exact pattern PR 5 fixed for SAProuter).

Follows memory ``flaky_test_patterns_clock_and_tls`` (no real sockets)
and ``wsrfc_305_detection`` (module-object monkeypatch form).
"""
from __future__ import annotations
import io
import os
import sys
from contextlib import redirect_stdout

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modules  # noqa: F401

import sapmap_rfc
from sapmap_models import SAPNode, Credentials, InstanceInfo


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mk_node(sid: str = "S4H",
             *,
             scheme: str = "ws",
             wsrfc_available: bool = True,
             via_saprouter: bool = False,
             saprouter_prefix: str = "",
             node_saprouter: str = "",
             wsrfc_override: str = "",
             snc_partnername: str = "") -> SAPNode:
    """Return a SAPNode carrying a scanner verdict with the requested scheme.

    ``scheme=""`` models a pre-PR-1 saved state / hand-authored fixture
    (no scheme tag was persisted) — important for the back-compat test.
    """
    n = SAPNode(sid=sid, ip="10.0.0.1")
    n.instances = [InstanceInfo(instance_nr="00", hostname="10.0.0.1")]
    n.wsrfc_available = wsrfc_available
    if wsrfc_available:
        n.wsrfc_info = {
            "host": "10.0.0.1",
            "port": 8080 if scheme == "ws" else 44300,
            "path": "/sap/bc/rfc",
            "scheme": scheme,
            "via_saprouter": via_saprouter,
            "saprouter_prefix": saprouter_prefix,
            "endpoint_url": (
                f"{scheme}://10.0.0.1:"
                f"{8080 if scheme == 'ws' else 44300}/sap/bc/rfc"
                if scheme else ""),
        }
    else:
        n.wsrfc_info = {}
    n.wsrfc_override = wsrfc_override
    n.saprouter = node_saprouter
    n.snc_partnername = snc_partnername
    # PR 5g — wsRFC is now opt-in; these tests exercise the wsRFC route,
    # so enable it here.  Tests that cover the opt-in gate specifically
    # override this.
    n.wsrfc_opt_in = True
    return n


class _CapturingFakeRFCConn:
    """Captures the kwargs the backend was constructed with so tests can
    assert the SEMANTIC outcome (what reached the backend) and not only
    the operator-visible log text."""
    last_kwargs: dict = {}

    def __init__(self, *_, **kwargs):
        type(self).last_kwargs = dict(kwargs)

    def open(self):
        return True

    def close(self):
        return None

    def ping(self):
        return True

    def call(self, *_a, **_kw):
        return {}

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False


# ---------------------------------------------------------------------------
# _wsrfc_resolve_route — unit coverage of the plain-HTTP guard
# ---------------------------------------------------------------------------

def test_known_constant_exported():
    """The route constant is a public symbol so sibling callers (ticket
    replay, future dispatchers) grep for it the same way they do the
    via-router one."""
    assert hasattr(sapmap_rfc, "WSRFC_ROUTE_CPIC_FALLBACK_PLAIN_HTTP")
    assert (sapmap_rfc.WSRFC_ROUTE_CPIC_FALLBACK_PLAIN_HTTP
            == "cpic_fallback_plain_http")


def test_resolve_route_plain_http_falls_back_to_cpic():
    """scheme=ws, no override → CPIC_FALLBACK_PLAIN_HTTP (the core bug)."""
    n = _mk_node(scheme="ws")
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_CPIC_FALLBACK_PLAIN_HTTP
    assert payload == {}


def test_resolve_route_wss_still_takes_wsrfc():
    """Control: scheme=wss → WSRFC with saprfclib kwargs."""
    n = _mk_node(scheme="wss")
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_WSRFC
    assert payload["wshost"] == "10.0.0.1"
    assert payload["wsport"] == 44300


def test_resolve_route_empty_scheme_defaults_to_wsrfc():
    """Back-compat: a saved state predating PR 1's scheme tag (or a
    hand-authored fixture) has no scheme on wsrfc_info.  Default must
    be WSRFC (TLS-first posture), NOT the plain-HTTP fallback — the
    scanner's job is to tag scheme=ws explicitly, and in its absence
    we assume the endpoint is reachable via TLS."""
    n = _mk_node(scheme="")
    # Scanner-verdict without scheme still looks reachable; the scheme
    # guard must trigger ONLY on explicit scheme=ws.
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_WSRFC


def test_resolve_route_plain_http_with_override_takes_wsrfc():
    """Operator wsrfc_override (typically a wss:// URL on an alternate
    ICM port) overrides the plain-HTTP guard — operator vouches for a
    different endpoint."""
    n = _mk_node(scheme="ws",
                 wsrfc_override="wss://10.0.0.1:44300/sap/bc/rfc")
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_WSRFC
    assert payload["wshost"] == "10.0.0.1"
    assert payload["wsport"] == 44300
    assert payload["ws_path"] == "/sap/bc/rfc"


def test_resolve_route_plain_http_with_bare_path_override_takes_wsrfc():
    """Bare-path override + scheme=ws — the guard trips off ``has_override``
    the same way it does for via_router, regardless of override shape.
    The bare path fills from node.ip + wsrfc_info.port, so the dial still
    targets the plain-HTTP port — but the operator pinned it, so we honour
    the opt-out.  Documents the shape, not the wisdom, of the override."""
    n = _mk_node(scheme="ws", wsrfc_override="/custom/rfc")
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_WSRFC
    assert payload["ws_path"] == "/custom/rfc"


def test_resolve_route_plain_http_with_prefer_wsrfc_errors_actionably():
    """prefer="wsrfc" on a plain-HTTP endpoint WITHOUT an override
    fails-closed with a message naming all THREE remediations: set
    wsrfc_override to wss://, drop prefer="wsrfc" to fall back to CPIC,
    or wait for saprfclib to grow a ws:// path.  Surfaced at
    resolve-time rather than letting the operator discover
    WRONG_VERSION_NUMBER at dial time."""
    n = _mk_node(scheme="ws")
    route, reason = sapmap_rfc._wsrfc_resolve_route(n, prefer="wsrfc")
    assert route == sapmap_rfc.WSRFC_ROUTE_ERROR
    low = reason.lower()
    assert "plain" in low or "ws://" in low or "scheme='ws'" in low
    # Remediation 1: wsrfc_override to wss://
    assert "wsrfc_override" in reason
    assert "wss://" in reason
    # Remediation 2: drop prefer='wsrfc'
    assert "drop prefer='wsrfc'" in reason or "drop prefer=\"wsrfc\"" in reason
    # Remediation 3: upstream fix
    assert "saprfclib" in reason


def test_resolve_route_plain_http_with_override_and_prefer_wsrfc_composable():
    """PR 5d review finding (correctness/backcompat): the two opt-outs
    must COMPOSE — just like the via_router guard, EITHER wsrfc_override
    OR dropping prefer='wsrfc' is sufficient to bypass the plain-HTTP
    guard.  An earlier shape of the guard emitted a circular ERROR
    telling the operator to set wsrfc_override to a wss:// URL even when
    they had already done so.  This test pins the composable semantic."""
    n = _mk_node(scheme="ws",
                 wsrfc_override="wss://10.0.0.1:44300/sap/bc/rfc")
    route, payload = sapmap_rfc._wsrfc_resolve_route(n, prefer="wsrfc")
    # Override-supplied endpoint drives the dial — operator vouched for
    # it.  Must NOT ERROR with the "set wsrfc_override" circular message.
    assert route == sapmap_rfc.WSRFC_ROUTE_WSRFC
    assert payload["wshost"] == "10.0.0.1"
    assert payload["wsport"] == 44300


def test_resolve_route_plain_http_with_ws_override_still_wsrfc():
    """The documented design (sapmap_rfc.py plain-HTTP guard): any
    non-empty wsrfc_override bypasses the guard, regardless of the
    override's OWN scheme.  Operator supplies ws://alt-host:port/path,
    we return WSRFC — if that fails at the saprfclib TLS handshake it's
    on the operator (they explicitly vouched for a plain-HTTP endpoint).
    Defensive test: a future refactor that re-applies the guard based
    on the override's own scheme would silently flip this to
    CPIC_FALLBACK — this test fails and catches it."""
    n = _mk_node(scheme="ws",
                 wsrfc_override="ws://alt.example:8080/sap/bc/rfc")
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_WSRFC
    assert payload["wshost"] == "alt.example"
    assert payload["wsport"] == 8080


def test_resolve_route_plain_http_prefer_snc_still_snc_override():
    """prefer="snc" wins over the plain-HTTP guard (as it does over the
    via-router guard in PR 5b) — the SNC check runs FIRST in the
    resolver, so a plain-HTTP endpoint never breaks the SNC fast-path."""
    n = _mk_node(scheme="ws")
    route, payload = sapmap_rfc._wsrfc_resolve_route(n, prefer="snc")
    assert route == sapmap_rfc.WSRFC_ROUTE_SNC_OVERRIDE
    assert payload == {}


def test_resolve_route_plain_http_whitespace_scheme_tolerated():
    """A legacy state with ``'  WS  '`` (padded / uppercase) still trips
    the plain-HTTP guard — the comparison strips and lowercases."""
    n = _mk_node(scheme="ws")
    n.wsrfc_info["scheme"] = "  WS  "
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_CPIC_FALLBACK_PLAIN_HTTP


def test_resolve_route_via_router_takes_precedence_over_plain_http():
    """When BOTH guards would fire (tunnel-scanned plain-HTTP endpoint
    with a node saprouter), via_router wins — the fallback semantics
    are the same (CPIC) and the via-router message is more informative
    for the operator about WHY the direct dial would fail."""
    n = _mk_node(scheme="ws",
                 via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="/H/router/S/3299/H/")
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_CPIC_FALLBACK_VIA_ROUTER


def test_resolve_route_scheme_none_falls_back_to_wsrfc_default():
    """``wsrfc_info["scheme"]`` explicitly set to None (not absent) is
    the same back-compat posture as an empty string — the key is
    present in some legacy shapes but not in others."""
    n = _mk_node(scheme="ws")
    n.wsrfc_info["scheme"] = None
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_WSRFC


# ---------------------------------------------------------------------------
# _get_connection — route handler semantics (NOT just the log text)
# ---------------------------------------------------------------------------

def test_get_connection_plain_http_strips_wsrfc_kwargs(monkeypatch):
    """CPIC_FALLBACK_PLAIN_HTTP: the backend must receive classic CPIC
    kwargs (ashost/sysnr/client/user) WITHOUT any wshost/wsport/ws_path/
    ws_tls_verify.  Captured kwargs, not log text."""
    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    n = _mk_node(scheme="ws")
    c = Credentials(username="DEVELOPER", password="x", client="001",
                    instance_nr="00")
    buf = io.StringIO()
    with redirect_stdout(buf):
        sapmap_rfc._get_connection(n, c)

    kw = _CapturingFakeRFCConn.last_kwargs
    assert kw["ashost"] == "10.0.0.1"
    assert kw["sysnr"] == "00"
    assert kw["user"] == "DEVELOPER"
    # No wsRFC payload must reach the backend.
    for k in ("wshost", "wsport", "ws_path", "ws_tls_verify"):
        assert k not in kw, f"PR 5d leaked wsRFC kwarg {k!r} into CPIC fallback"


def test_get_connection_plain_http_logs_actionable_message(monkeypatch):
    """Operator-visible log must name WHY the fallback fired (plain
    HTTP) AND the remediation (set wsrfc_override to wss://)."""
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    n = _mk_node(scheme="ws")
    c = Credentials(username="DEVELOPER", password="x", client="001",
                    instance_nr="00")
    buf = io.StringIO()
    with redirect_stdout(buf):
        sapmap_rfc._get_connection(n, c)
    out = buf.getvalue()
    assert "plain HTTP" in out
    assert "wsrfc_override" in out
    assert "wss://" in out
    # The endpoint URL from wsrfc_info must appear so the operator sees
    # exactly WHICH endpoint caused the fallback.
    assert "ws://10.0.0.1:8080/sap/bc/rfc" in out


def test_get_connection_plain_http_preserves_saprouter(monkeypatch):
    """CPIC_FALLBACK_PLAIN_HTTP keeps the saprouter kwarg — the fallback
    goes through the router like any other CPIC call.  This tests the
    inverse of the wsRFC strip: wsRFC drops saprouter, plain-HTTP fallback
    keeps it (we're back on classic CPIC where the SDK handles routing)."""
    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    n = _mk_node(scheme="ws", node_saprouter="/H/router/S/3299/H/")
    # Clear via_saprouter so the via-router guard doesn't pre-empt the
    # plain-HTTP one (that path is tested elsewhere).
    n.wsrfc_info["via_saprouter"] = False

    c = Credentials(username="DEVELOPER", password="x", client="001",
                    instance_nr="00")
    buf = io.StringIO()
    with redirect_stdout(buf):
        sapmap_rfc._get_connection(n, c)

    kw = _CapturingFakeRFCConn.last_kwargs
    assert kw.get("saprouter") == "/H/router/S/3299/H/"


def test_get_connection_prefer_wsrfc_on_plain_http_raises_runtime(monkeypatch):
    """prefer='wsrfc' + plain-HTTP endpoint → RuntimeError before any
    backend construction happens.  Message must be actionable."""
    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    n = _mk_node(scheme="ws")
    c = Credentials(username="DEVELOPER", password="x", client="001",
                    instance_nr="00")
    with pytest.raises(RuntimeError) as exc_info:
        sapmap_rfc._get_connection(n, c, prefer="wsrfc")
    msg = str(exc_info.value)
    assert "wsrfc_override" in msg or "wss://" in msg
    # The backend must NOT have been constructed.
    assert _CapturingFakeRFCConn.last_kwargs == {}


# ---------------------------------------------------------------------------
# find_wsrfc_route_for_node — GUI dispatcher mirror
# ---------------------------------------------------------------------------

def _mk_state_with_node(node, add_verified_cred: bool = True):
    """Minimal state shape find_wsrfc_route_for_node reads from."""
    class _State:
        nodes = {}
    s = _State()
    if add_verified_cred:
        c = Credentials(username="SAPMAP00", password="Andinyougo123!",
                        client="001", instance_nr="00")
        c.verified = True
        node.credentials = [c]
    s.nodes[node.sid] = node
    return s


def test_find_wsrfc_route_plain_http_returns_none():
    """GUI mirror: scheme=ws + no override → None, so the dispatch-ladder
    falls through to CPIC+SOAP-RFC+SXPG.  Parallels the via_router mirror
    in PR 5a."""
    from sapmap_gui import find_wsrfc_route_for_node
    n = _mk_node(scheme="ws")
    s = _mk_state_with_node(n)
    assert find_wsrfc_route_for_node(s, n) is None


def test_find_wsrfc_route_plain_http_with_override_returns_route():
    """GUI mirror opt-out: operator-pinned wsrfc_override to a wss://
    URL — dispatcher gets a real route and the ladder stays on wsRFC."""
    from sapmap_gui import find_wsrfc_route_for_node
    n = _mk_node(scheme="ws",
                 wsrfc_override="wss://10.0.0.1:44300/sap/bc/rfc")
    s = _mk_state_with_node(n)
    r = find_wsrfc_route_for_node(s, n)
    assert r is not None
    assert r["host"] == "10.0.0.1"
    assert r["port"] == 44300
    assert r["via_destination"] == "wsrfc"


def test_find_wsrfc_route_wss_still_returns_route():
    """Control: scheme=wss → real route (unchanged behaviour)."""
    from sapmap_gui import find_wsrfc_route_for_node
    n = _mk_node(scheme="wss")
    s = _mk_state_with_node(n)
    r = find_wsrfc_route_for_node(s, n)
    assert r is not None
    assert r["host"] == "10.0.0.1"


def test_find_wsrfc_route_plain_http_with_prefer_wsrfc_at_seam():
    """The GUI mirror returns None on scheme=ws (without override), but
    an upstream caller that explicitly dispatches prefer='wsrfc' at the
    seam still gets the actionable ERROR route — NOT a silent None.
    Pins the contract: the GUI mirror is a convenience guard; the seam
    is the authoritative gate."""
    n = _mk_node(scheme="ws")
    route, _ = sapmap_rfc._wsrfc_resolve_route(n, prefer="wsrfc")
    assert route == sapmap_rfc.WSRFC_ROUTE_ERROR


# ---------------------------------------------------------------------------
# Surface fixes (PR 5d review: Integration dimension)
# ---------------------------------------------------------------------------

def test_mcp_wsrfc_docstring_names_plain_http_limitation():
    """MCP exec_command docstring must name the PR 5d caveat so an LLM
    driving SAPMAP via MCP understands when the wsrfc method is viable.
    Without this, an agent reading wsrfc_available=True would promise
    the end user the method works, then surface the GUI handler error."""
    import inspect
    from sapmap_mcp_server import exec_command
    ds = inspect.getdoc(exec_command) or ""
    # Mentions the TLS-only limitation AND the wss:// override remedy.
    assert "ws://" in ds or "plain-HTTP" in ds or "plain HTTP" in ds
    assert "wss://" in ds
    assert "saprfclib" in ds or "TLS-only" in ds


def test_gui_exec_command_handler_plain_http_message_is_actionable(monkeypatch):
    """GUI /api/node/<sid>/exec_command handler must emit an actionable
    error on a plain-HTTP node — PR 5d review finding Integration #0.
    The previous 'No WebSocket-RFC route — needs wsrfc_available OR
    wsrfc_override + verified cred' was misleading because wsrfc_available
    IS True on a plain-HTTP node; the operator reads both preconditions
    as already satisfied and concludes SAPMAP is broken."""
    import json as _json
    # Read the source rather than driving the whole Bottle app — the
    # handler mixes in Bottle request parsing, state locking etc. that
    # would need a 50-line scaffold.  The PR 5d message's SEMANTIC
    # contract is a pure code property we can verify textually.
    import os as _os
    guicode = open(_os.path.join(
        _os.path.dirname(__file__), "..",
        "modules", "core", "sapmap_gui.py")).read()
    # The plain-HTTP branch must exist and name the key operator-visible
    # terms the review called out.
    anchor = guicode.find('method == "wsrfc"')
    assert anchor > 0, "wsrfc method branch not found in exec_command handler"
    # Grab a 2 KB window after the anchor to assert the new branch sits
    # inside the handler (not somewhere else in the file).
    window = guicode[anchor:anchor + 2500]
    assert "plain HTTP" in window
    assert "saprfclib.connect_ws is TLS-only" in window
    assert "wss://" in window
    assert "issue #305 PR 5d" in window


def test_gui_dropdown_label_plain_http_names_remedy():
    """GUI exec-command method dropdown must disable the wsRFC option
    on plain-HTTP nodes AND show the plain-HTTP-specific reason label.
    PR 5d review finding Integration #1.  Source-level assertion since
    the dropdown is rendered client-side JS; a regression that drops
    the specific label would fail the assertion."""
    import os as _os
    htmlcode = open(_os.path.join(
        _os.path.dirname(__file__), "..",
        "modules", "core", "sapmap_html.py")).read()
    # The guard predicate exists:
    assert "_wsIsPlainHttp" in htmlcode
    # The specific disabled-reason label exists:
    assert "plain-HTTP endpoint" in htmlcode
    # And it's gated into hasWsrfcRoute so selecting wsrfc is disabled:
    assert "hasWsrfcRoute = isAbapT && hasWsrfc && !_wsIsPlainHttp" in htmlcode


def test_sap_ticket_propagate_comment_lists_plain_http_route():
    """PR 5d review finding Integration #2: the fall-through-by-omission
    comment at propagate_via_forged_ticket's route dispatch was stale
    (listed ERROR / LEGACY / SNC_OVERRIDE only).  The new
    CPIC_FALLBACK_PLAIN_HTTP route ALSO falls through, and the comment
    must now name it — else the next route added could silently miss
    the dispatch."""
    import os as _os
    src = open(_os.path.join(
        _os.path.dirname(__file__), "..",
        "modules", "exploitation", "sap_ticket_propagate.py")).read()
    assert "WSRFC_ROUTE_CPIC_FALLBACK_PLAIN_HTTP" in src
