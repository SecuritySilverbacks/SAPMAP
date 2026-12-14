"""wsRFC + SAProuter asymmetry fix (issue #305 PR 5).

PR 1's scanner tunnels the WS Upgrade probe over SAProuter ``NI_RAW_IO
talk_mode=1`` fine — the probe tags a target as ``confirmed_wsrfc``
when reached that way.  But ``saprfclib`` can't tunnel authenticated
wsRFC through SAProuter (it wants HTTP CONNECT proxying, not
NI_ROUTE), so PR 2's authed seam silently stripped ``saprouter`` and
attempted a direct wsRFC dial — which fails on SAProuter-fronted lab
networks.

PR 5 closes the asymmetry by tagging the scanner verdict
(``wsrfc_info["via_saprouter"]``) and dispatching the authed call
through a new ``_wsrfc_resolve_route`` helper that falls back to
classic CPIC + SAProuter when the tag is set, with two operator
opt-outs:

* ``node.wsrfc_override`` — operator vouches for a public endpoint
  reachable without the router.
* ``prefer="wsrfc"`` — dispatch-ladder opt-in (PR 5b wires through
  the authed seam; PR 5a honours the kwarg at the helper level).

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
             wsrfc_available: bool = True,
             via_saprouter: bool = False,
             saprouter_prefix: str = "",
             node_saprouter: str = "",
             wsrfc_override: str = "") -> SAPNode:
    n = SAPNode(sid=sid, ip="10.0.0.1")
    n.instances = [InstanceInfo(instance_nr="00", hostname="10.0.0.1")]
    n.wsrfc_available = wsrfc_available
    if wsrfc_available:
        n.wsrfc_info = {
            "host": "10.0.0.1",
            "port": 8000,
            "path": "/sap/bc/rfc",
            "scheme": "wss",
            "via_saprouter": via_saprouter,
            "saprouter_prefix": saprouter_prefix,
        }
    else:
        n.wsrfc_info = {}
    n.wsrfc_override = wsrfc_override
    n.saprouter = node_saprouter
    # PR 5g — wsRFC is now opt-in; auto-enable here so these tests still
    # exercise the wsRFC route (the ones that test the opt-out code path
    # already override this).
    n.wsrfc_opt_in = True
    return n


class _CapturingFakeRFCConn:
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
# _wsrfc_resolve_route — unit coverage of all five routes
# ---------------------------------------------------------------------------

def test_resolve_route_legacy_when_no_wsrfc():
    """Node without any wsRFC configuration returns LEGACY, {}."""
    n = _mk_node(wsrfc_available=False)
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_LEGACY
    assert payload == {}


def test_resolve_route_wsrfc_when_available_and_not_via_router():
    """Direct-scanned wsRFC endpoint returns WSRFC + saprfclib kwargs."""
    n = _mk_node(via_saprouter=False)
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_WSRFC
    assert payload["wshost"] == "10.0.0.1"
    assert payload["ws_path"] == "/sap/bc/rfc"


def test_resolve_route_cpic_fallback_when_via_router_and_node_has_saprouter():
    """Tunnel-scanned wsRFC + node has saprouter → fall back to CPIC."""
    n = _mk_node(via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="/H/router/S/3299/H/")
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_CPIC_FALLBACK_VIA_ROUTER
    assert payload == {}


def test_resolve_route_error_when_via_router_but_no_node_saprouter():
    """Tunnel-scanned wsRFC but node has no saprouter prefix → error
    (common cause: scan-wide prefix didn't persist on the node)."""
    n = _mk_node(via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="")
    route, reason = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_ERROR
    assert "saprouter" in reason.lower()
    assert "clear wsrfc_info['via_saprouter']" in reason


def test_resolve_route_override_wins_over_via_router():
    """Operator wsrfc_override overrides the via_saprouter guard — the
    operator has vouched for a public endpoint (e.g. public reverse
    proxy) reachable without the router."""
    n = _mk_node(via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="/H/router/S/3299/H/",
                 wsrfc_override="wss://proxy.example:443/sap/bc/rfc")
    route, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_WSRFC
    # Override's host/port take precedence over the scanner's record.
    assert payload["wshost"] == "proxy.example"


def test_resolve_route_prefer_wsrfc_wins_over_via_router():
    """``prefer="wsrfc"`` is the dispatch-ladder opt-in — forces the
    direct wsRFC dial even when the scanner tagged via_saprouter."""
    n = _mk_node(via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="/H/router/S/3299/H/")
    route, payload = sapmap_rfc._wsrfc_resolve_route(n, prefer="wsrfc")
    assert route == sapmap_rfc.WSRFC_ROUTE_WSRFC
    assert payload["wshost"] == "10.0.0.1"


def test_resolve_route_snc_override_skips_wsrfc_branch():
    """``prefer="snc"`` returns the SNC_OVERRIDE route so the caller
    keeps SNC + SAProuter in classic-CPIC params (PR 5b honours the
    operator-facing kwarg at the seam)."""
    n = _mk_node(via_saprouter=False)
    route, payload = sapmap_rfc._wsrfc_resolve_route(n, prefer="snc")
    assert route == sapmap_rfc.WSRFC_ROUTE_SNC_OVERRIDE
    assert payload == {}


def test_resolve_route_error_when_prefer_wsrfc_but_no_endpoint():
    """``prefer="wsrfc"`` + no wsRFC configured → error.  Prevents a
    silent fall-through to CPIC when the operator explicitly asked
    for wsRFC."""
    n = _mk_node(wsrfc_available=False)
    route, reason = sapmap_rfc._wsrfc_resolve_route(n, prefer="wsrfc")
    assert route == sapmap_rfc.WSRFC_ROUTE_ERROR
    assert "wsrfc" in reason.lower()


# ---------------------------------------------------------------------------
# _get_connection — integration: via_saprouter fallback keeps saprouter
# ---------------------------------------------------------------------------

def test_get_connection_falls_back_to_cpic_when_via_saprouter_tagged(monkeypatch):
    """The whole point of PR 5a: a tunnel-scanned wsRFC node with a
    saprouter prefix MUST route via classic CPIC (saprouter intact)
    instead of attempting a direct wsRFC dial that would bypass the
    router."""
    n = _mk_node(via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="/H/router/S/3299/H/")

    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    buf = io.StringIO()
    with redirect_stdout(buf):
        sapmap_rfc._get_connection(n, Credentials(username="x", password="y"))
    out = buf.getvalue()
    assert "WSRFC was discovered via SAProuter tunnel" in out
    assert "falling back to classic CPIC" in out

    captured = _CapturingFakeRFCConn.last_kwargs
    assert captured.get("saprouter") == "/H/router/S/3299/H/"
    # wsRFC kwargs MUST NOT appear — we're on the CPIC branch.
    assert "wshost" not in captured
    assert "ws_path" not in captured
    assert "ws_tls_verify" not in captured


def test_get_connection_fails_closed_when_via_saprouter_but_no_node_saprouter(monkeypatch):
    """Edge case: scanner tagged via_saprouter from a scan-wide prefix
    but the prefix didn't persist on the node.  A silent direct dial
    would fail opaquely; the seam MUST raise."""
    n = _mk_node(via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="")

    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    with pytest.raises(RuntimeError, match="SAProuter tunnel"):
        sapmap_rfc._get_connection(n, Credentials(username="x", password="y"))


def test_get_connection_honors_wsrfc_override_despite_via_saprouter_tag(monkeypatch):
    """Operator wsrfc_override bypasses the via_saprouter guard — a
    public reverse-proxy endpoint is reachable without the router."""
    n = _mk_node(via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="/H/router/S/3299/H/",
                 wsrfc_override="wss://proxy.example:443/sap/bc/rfc")

    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    buf = io.StringIO()
    with redirect_stdout(buf):
        sapmap_rfc._get_connection(n, Credentials(username="x", password="y"))
    out = buf.getvalue()
    # Normal wsRFC log line fires; the via_saprouter fallback does NOT.
    assert "WSRFC transport active" in out
    assert "falling back to classic CPIC" not in out

    captured = _CapturingFakeRFCConn.last_kwargs
    assert captured.get("wshost") == "proxy.example"
    # saprouter stripped on the wsRFC branch (correct existing behaviour).
    assert "saprouter" not in captured


def test_get_connection_normal_wsrfc_path_unchanged(monkeypatch):
    """Back-compat: a direct-scanned wsRFC node (via_saprouter=False)
    takes the wsRFC branch, strips saprouter + snc_*, exactly as PR 2
    shipped."""
    n = _mk_node(via_saprouter=False)

    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    sapmap_rfc._get_connection(n, Credentials(username="x", password="y"))
    captured = _CapturingFakeRFCConn.last_kwargs
    assert captured.get("wshost") == "10.0.0.1"
    assert captured.get("ws_path") == "/sap/bc/rfc"


def test_get_connection_legacy_path_unchanged(monkeypatch):
    """Back-compat: a node without wsRFC takes the LEGACY route — no
    wsRFC kwargs, saprouter + snc_* preserved on classic CPIC."""
    n = _mk_node(wsrfc_available=False, node_saprouter="/H/router/S/3299/H/")

    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    sapmap_rfc._get_connection(n, Credentials(username="x", password="y"))
    captured = _CapturingFakeRFCConn.last_kwargs
    assert captured.get("saprouter") == "/H/router/S/3299/H/"
    assert "wshost" not in captured


# ---------------------------------------------------------------------------
# SAPNode round-trip — new wsrfc_info keys ride the dict
# ---------------------------------------------------------------------------

def test_sapnode_round_trip_preserves_via_saprouter_keys():
    """``wsrfc_info`` is a free-form dict: ``via_saprouter`` and
    ``saprouter_prefix`` survive to_dict/from_dict round-trip."""
    n = _mk_node(via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="/H/router/S/3299/H/")
    d = n.to_dict()
    n2 = SAPNode.from_dict(d)
    assert n2.wsrfc_info.get("via_saprouter") is True
    assert n2.wsrfc_info.get("saprouter_prefix") == "/H/router/S/3299/H/"


def test_sapnode_legacy_sapmap_load_without_via_saprouter():
    """A .sapmap file saved before PR 5 (no via_saprouter key) loads
    through ``SAPNode.from_dict`` without issue AND the gate predicate
    defaults to falsy — this is the actual on-disk regression surface.

    PR 5g — the dispatch result for this legacy node changes from
    ``WSRFC`` to ``LEGACY``: pre-PR-5g the scanner verdict auto-promoted
    the transport, but PR 5g made wsRFC opt-in.  Legacy saves loaded
    into a PR-5g build get classic CPIC until the operator opts in —
    this is the intended behavioural flip and the test pins it here so
    a future regression can't silently re-promote legacy nodes."""
    legacy_dict = {
        "sid": "S4H",
        "ip": "10.0.0.1",
        "wsrfc_available": True,
        "wsrfc_checked": True,
        # Pre-PR-5 wsrfc_info: no via_saprouter / saprouter_prefix keys.
        "wsrfc_info": {
            "host": "10.0.0.1",
            "port": 8000,
            "path": "/sap/bc/rfc",
            "scheme": "wss",
            "classification": "confirmed_wsrfc",
            "endpoint_url": "wss://10.0.0.1:8000/sap/bc/rfc",
        },
    }
    n = SAPNode.from_dict(legacy_dict)
    assert n.wsrfc_info.get("via_saprouter") is None  # not coerced
    assert n.wsrfc_opt_in is False  # not auto-opted-in on load
    route, _ = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_LEGACY  # PR 5g — opt-in required

    # Operator opts in → the scanner verdict now routes via wsRFC
    # (same payload as if the field had been present in the legacy file).
    n.wsrfc_opt_in = True
    route2, payload = sapmap_rfc._wsrfc_resolve_route(n)
    assert route2 == sapmap_rfc.WSRFC_ROUTE_WSRFC
    assert payload["wshost"] == "10.0.0.1"
    assert payload["wsport"] == 8000


# ---------------------------------------------------------------------------
# SNC + via_saprouter fallback — SNC params must survive the fallback
# ---------------------------------------------------------------------------

def test_get_connection_cpic_fallback_preserves_snc_params(monkeypatch):
    """On the via_saprouter → CPIC fallback route, SNC params MUST
    survive (the SNC-strip code lives inside the route=='wsrfc' branch
    specifically because SNC + classic CPIC is a supported combo).
    A regression that lifted the strip out of that branch would
    silently drop SNC and fall back to plain CPIC."""
    n = _mk_node(via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="/H/router/S/3299/H/")
    n.snc_partnername = "p/secude:CN=S4H"

    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_snc_params_for",
                        lambda _n: {"snc_mode": "1", "snc_qop": "9",
                                    "snc_lib": "/opt/cryptolib",
                                    "snc_myname": "p/secude:CN=client",
                                    "snc_partnername": "p/secude:CN=S4H"})

    sapmap_rfc._get_connection(n, Credentials(username="x", password="y"))
    captured = _CapturingFakeRFCConn.last_kwargs
    # SNC + SAProuter + CPIC is the supported combo: all three survive.
    assert captured.get("snc_partnername") == "p/secude:CN=S4H"
    assert captured.get("snc_mode") == "1"
    assert captured.get("saprouter") == "/H/router/S/3299/H/"
    # wsRFC kwargs MUST NOT appear — we're on the CPIC fallback branch.
    assert "wshost" not in captured
    assert "ws_path" not in captured


# ---------------------------------------------------------------------------
# Whitespace-only node.saprouter is as useless as empty — strip-match symmetry
# ---------------------------------------------------------------------------

def test_resolve_route_whitespace_only_saprouter_is_rejected_as_empty():
    """A whitespace-only ``node.saprouter`` is as useless as an empty
    one — the via_router fallback must fail-closed the same way (sibling
    predicate ``has_override`` already strips)."""
    n = _mk_node(via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="   ")
    route, reason = sapmap_rfc._wsrfc_resolve_route(n)
    assert route == sapmap_rfc.WSRFC_ROUTE_ERROR
    assert "saprouter" in reason.lower()


# ---------------------------------------------------------------------------
# Dispatcher half of the asymmetry: find_wsrfc_route_for_node
# ---------------------------------------------------------------------------

def test_find_wsrfc_route_for_node_returns_none_when_via_saprouter(monkeypatch):
    """PR 5a dispatcher-side guard: when the scanner reached wsRFC only
    through a SAProuter tunnel AND the operator didn't pin a public
    endpoint via wsrfc_override, ``find_wsrfc_route_for_node`` returns
    None so the dispatch ladder (execute_os_command) falls through to
    CPIC+SAProuter instead of handing back a route that would silently
    bypass the router via _wsrfc_route_override."""
    import sapmap_gui  # lazy — avoid circular import at module load
    n = _mk_node(via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="/H/router/S/3299/H/")
    # Add a verified credential so the "no viable cred" short-circuit
    # doesn't fire — we want to prove the via_saprouter guard, not the
    # credential check.
    c = Credentials(username="SAPMAP00", password="x", client="001",
                     instance_nr="00")
    c.verified = True
    n.credentials = [c]

    state = type("_S", (), {})()
    route = sapmap_gui.find_wsrfc_route_for_node(state, n)
    assert route is None, (
        "find_wsrfc_route_for_node handed back a wsRFC route for a "
        "tunnel-scanned target — the dispatch ladder will stamp a "
        "transient wsrfc_override, short-circuit the has_override "
        "guard in _wsrfc_resolve_route, and attempt a direct dial "
        "that bypasses SAProuter."
    )


def test_find_wsrfc_route_for_node_returns_route_when_override_present(monkeypatch):
    """Dispatcher-side guard honours wsrfc_override exactly like the
    seam: an operator who vouched for a public endpoint still gets a
    route back from the dispatcher."""
    import sapmap_gui
    n = _mk_node(via_saprouter=True,
                 saprouter_prefix="/H/router/S/3299/H/",
                 node_saprouter="/H/router/S/3299/H/",
                 wsrfc_override="wss://proxy.example:443/sap/bc/rfc")
    c = Credentials(username="SAPMAP00", password="x", client="001",
                     instance_nr="00")
    c.verified = True
    n.credentials = [c]

    state = type("_S", (), {})()
    route = sapmap_gui.find_wsrfc_route_for_node(state, n)
    assert route is not None
    assert route["host"] == "proxy.example"


def test_find_wsrfc_route_for_node_returns_route_on_direct_scan(monkeypatch):
    """Back-compat: a direct-scanned target (via_saprouter=False) gets
    a dispatch-ladder route exactly as PR 3 shipped."""
    import sapmap_gui
    n = _mk_node(via_saprouter=False)
    c = Credentials(username="SAPMAP00", password="x", client="001",
                     instance_nr="00")
    c.verified = True
    n.credentials = [c]

    state = type("_S", (), {})()
    route = sapmap_gui.find_wsrfc_route_for_node(state, n)
    assert route is not None
    assert route["host"] == "10.0.0.1"
    assert route["path"] == "/sap/bc/rfc"


# ---------------------------------------------------------------------------
# Scanner tag — unit tests for the via_saprouter write
# ---------------------------------------------------------------------------

def test_scanner_tags_via_saprouter_on_confirmed_hit(monkeypatch):
    """``check_wsrfc_endpoint(saprouter="/H/.../")`` writes
    ``via_saprouter=True`` + ``saprouter_prefix`` on the confirmed
    verdict."""
    import sapmap_scanner

    def _fake_fingerprint(host, port, *, path, timeout, saprouter):
        return {
            "classification": "confirmed_wsrfc",
            "endpoint_url": f"wss://{host}:{port}{path}",
            "scheme": "wss",
            "host": host, "port": port, "path": path,
            "status": 101,
            "tls": {"version": "TLSv1.2", "cipher": "ECDHE",
                    "cert_sha256_fp": "abc", "cert_subject_cn": "S4H"},
            "headers": {"server": ""},
            "elapsed_ms": 50,
            "error": "",
        }

    monkeypatch.setattr(sapmap_scanner, "logger",
                        type("_L", (), {"warning": lambda *a, **k: None,
                                        "debug": lambda *a, **k: None})())
    # Patch the LAZY import done inside check_wsrfc_endpoint by replacing
    # sap_wsrfc_probe's fingerprint entry — no sockets, no TLS.
    import sap_wsrfc_probe
    monkeypatch.setattr(sap_wsrfc_probe, "fingerprint_wsrfc",
                        _fake_fingerprint)

    n = SAPNode(sid="S4H", ip="10.0.0.1")
    n.instances = [InstanceInfo(instance_nr="00", hostname="10.0.0.1",
                                 ports={8000: "icm_https"})]
    ok = sapmap_scanner.check_wsrfc_endpoint(
        n, saprouter="/H/router/S/3299/H/", timeout=1.0)
    assert ok is True
    assert n.wsrfc_info["via_saprouter"] is True
    assert n.wsrfc_info["saprouter_prefix"] == "/H/router/S/3299/H/"


def test_scanner_tags_via_saprouter_false_on_direct_probe(monkeypatch):
    """Direct scan (no saprouter arg) → ``via_saprouter=False`` +
    empty ``saprouter_prefix``."""
    import sapmap_scanner

    def _fake_fingerprint(host, port, *, path, timeout, saprouter):
        return {
            "classification": "confirmed_wsrfc",
            "endpoint_url": f"wss://{host}:{port}{path}",
            "scheme": "wss",
            "host": host, "port": port, "path": path,
            "status": 101,
            "tls": {"version": "TLSv1.2", "cipher": "ECDHE",
                    "cert_sha256_fp": "abc", "cert_subject_cn": "S4H"},
            "headers": {"server": ""},
            "elapsed_ms": 50,
            "error": "",
        }

    monkeypatch.setattr(sapmap_scanner, "logger",
                        type("_L", (), {"warning": lambda *a, **k: None,
                                        "debug": lambda *a, **k: None})())
    import sap_wsrfc_probe
    monkeypatch.setattr(sap_wsrfc_probe, "fingerprint_wsrfc",
                        _fake_fingerprint)

    n = SAPNode(sid="S4H", ip="10.0.0.1")
    n.instances = [InstanceInfo(instance_nr="00", hostname="10.0.0.1",
                                 ports={8000: "icm_https"})]
    ok = sapmap_scanner.check_wsrfc_endpoint(n, timeout=1.0)
    assert ok is True
    assert n.wsrfc_info["via_saprouter"] is False
    assert n.wsrfc_info["saprouter_prefix"] == ""


def test_scanner_tags_via_saprouter_on_negative_result(monkeypatch):
    """Even on a no-probe-hit verdict, the tag is written so operators
    can distinguish 'tunnel probed, nothing found' from 'direct probed,
    nothing found'."""
    import sapmap_scanner

    def _fake_fingerprint(host, port, *, path, timeout, saprouter):
        return {
            "classification": "upgrade_denied",
            "endpoint_url": "",
            "scheme": "",
            "host": host, "port": port, "path": path,
            "status": 400,
            "tls": {}, "headers": {},
            "elapsed_ms": 10,
            "error": "",
        }

    monkeypatch.setattr(sapmap_scanner, "logger",
                        type("_L", (), {"warning": lambda *a, **k: None,
                                        "debug": lambda *a, **k: None})())
    import sap_wsrfc_probe
    monkeypatch.setattr(sap_wsrfc_probe, "fingerprint_wsrfc",
                        _fake_fingerprint)

    n = SAPNode(sid="S4H", ip="10.0.0.1")
    n.instances = [InstanceInfo(instance_nr="00", hostname="10.0.0.1",
                                 ports={8000: "icm_https"})]
    ok = sapmap_scanner.check_wsrfc_endpoint(
        n, saprouter="/H/router/S/3299/H/", timeout=1.0)
    assert ok is False
    assert n.wsrfc_info["via_saprouter"] is True
    assert n.wsrfc_info["saprouter_prefix"] == "/H/router/S/3299/H/"
