"""MYSAPSSO2 ticket-replay seam integration (issue #305 PR 5c).

Before PR 5c, ``rfc_replay_ticket`` in ``sap_ticket_propagate`` built
its own ``RFCConnection(**conn_params)`` with a ``mysapsso2=`` cookie
directly, bypassing the PR 2 wsRFC seam — an MYSAPSSO2 forgery against
a wsRFC-only target would try a direct CPIC dial that couldn't reach.

PR 5c threads the shared ``_wsrfc_resolve_route`` helper through:

  * ``rfc_replay_ticket(..., wsrfc_params=None)`` — optional
    saprfclib wsRFC kwargs layered alongside the mysapsso2 cookie.
    When set, forces the pure backend (NW RFC SDK < 7.53 can't speak
    wsRFC) and refuses to fall through to pyrfc on failure.
  * ``propagate_via_forged_ticket`` — consults
    ``sapmap_rfc._wsrfc_resolve_route(target_node)`` and dispatches
    based on the returned route (wsrfc / legacy / CPIC-fallback /
    SNC-override / error).
  * Dynamic-scan audit (``test_wsrfc_chain_audit.py``) treats
    ``_wsrfc_resolve_route(`` as an acceptable seam-engagement
    pattern alongside ``_get_connection(``.

Follows memory ``flaky_test_patterns_clock_and_tls`` (no real sockets)
+ ``wsrfc_305_detection`` (module-object monkeypatch form).
"""
from __future__ import annotations
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modules  # noqa: F401


class _FakeTicket:
    cookie_b64 = "FAKE_MYSAPSSO2_B64"
    recipient_client = ""
    client = "001"
    sid = "SRC"
    user_id = "TEST"
    user_id_long = "TEST@TEST.SAP"

    def is_expired(self):
        return False

    def record_use(self, *_a, **_kw):
        return None


class _CapturingRFCConnection:
    """Captures the kwargs ``rfc_replay_ticket`` passes so tests can
    assert on them.  Mirrors the sap_rfc_pure.RFCConnection interface."""

    last_kwargs: dict = {}
    _call_result: dict = None

    def __init__(self, **kwargs):
        type(self).last_kwargs = dict(kwargs)

    def open(self):
        return True

    def close(self):
        return None

    def call(self, *_a, **_kw):
        if type(self)._call_result is not None:
            return type(self)._call_result
        return {}


# ---------------------------------------------------------------------------
# rfc_replay_ticket — wsrfc_params merge behaviour
# ---------------------------------------------------------------------------

def test_rfc_replay_ticket_merges_wsrfc_params(monkeypatch):
    """The wsrfc_params kwarg layers saprfclib wsRFC kwargs alongside
    the mysapsso2 cookie — both land in the backend call."""
    import sap_ticket_propagate as stp

    _CapturingRFCConnection.last_kwargs = {}
    _CapturingRFCConnection._call_result = None
    import sap_rfc_pure
    monkeypatch.setattr(sap_rfc_pure, "RFCConnection",
                        _CapturingRFCConnection)

    ws_params = {"wshost": "10.0.0.1", "wsport": 8000,
                 "ws_path": "/sap/bc/rfc", "ws_tls_verify": True}
    result = stp.rfc_replay_ticket(
        _FakeTicket(), host="10.0.0.1", sysnr="00", client="001",
        wsrfc_params=ws_params)
    captured = _CapturingRFCConnection.last_kwargs
    # Both the mysapsso2 cookie AND the wsRFC kwargs reach the backend.
    assert captured.get("mysapsso2") == "FAKE_MYSAPSSO2_B64"
    assert captured.get("wshost") == "10.0.0.1"
    assert captured.get("ws_path") == "/sap/bc/rfc"
    assert captured.get("ws_tls_verify") is True
    # And the transport attribution is correct.
    assert result["transport"] == "wsrfc"
    assert result["success"] is True


def test_rfc_replay_ticket_no_wsrfc_params_is_cpic(monkeypatch):
    """When wsrfc_params is None (the typical case for pre-PR-5c
    callers), the function dials classic CPIC — back-compat."""
    import sap_ticket_propagate as stp

    _CapturingRFCConnection.last_kwargs = {}
    _CapturingRFCConnection._call_result = None
    import sap_rfc_pure
    monkeypatch.setattr(sap_rfc_pure, "RFCConnection",
                        _CapturingRFCConnection)

    result = stp.rfc_replay_ticket(
        _FakeTicket(), host="10.0.0.1", sysnr="00", client="001")
    captured = _CapturingRFCConnection.last_kwargs
    assert captured.get("mysapsso2") == "FAKE_MYSAPSSO2_B64"
    # No wsRFC kwargs on the CPIC path.
    assert "wshost" not in captured
    assert "ws_path" not in captured
    assert result["transport"] == "cpic"


def test_rfc_replay_ticket_wsrfc_backend_failure_does_not_fall_to_pyrfc(
        monkeypatch):
    """When wsrfc_params is set and the pure backend raises on open,
    the function MUST NOT fall through to pyrfc — pyrfc <7.53 doesn't
    speak wsRFC, and the fall-through would attempt a direct CPIC dial
    that bypasses the whole point of wsrfc_params."""
    import sap_ticket_propagate as stp

    class _FailingBackend:
        def __init__(self, **_kw):
            pass

        def open(self):
            raise RuntimeError("TICKET: forged cookie rejected by target")

    import sap_rfc_pure
    monkeypatch.setattr(sap_rfc_pure, "RFCConnection", _FailingBackend)

    # pyrfc intentionally unavailable — proves we don't try to import it.
    _pyrfc_import_attempted = {"attempted": False}
    import builtins
    orig_import = builtins.__import__

    def _guarded_import(name, *a, **kw):
        if name == "pyrfc":
            _pyrfc_import_attempted["attempted"] = True
        return orig_import(name, *a, **kw)
    monkeypatch.setattr(builtins, "__import__", _guarded_import)

    ws_params = {"wshost": "10.0.0.1", "wsport": 8000,
                 "ws_path": "/sap/bc/rfc", "ws_tls_verify": True}
    result = stp.rfc_replay_ticket(
        _FakeTicket(), host="10.0.0.1", sysnr="00", client="001",
        wsrfc_params=ws_params)
    assert _pyrfc_import_attempted["attempted"] is False, (
        "rfc_replay_ticket fell through to pyrfc on the wsRFC path — "
        "pyrfc <7.53 doesn't speak wsRFC, so the fall-through would "
        "attempt a direct CPIC dial that bypasses the point of "
        "wsrfc_params."
    )
    # And the failure is classified properly.
    assert "TICKET" in (result.get("evidence") or "") + (result.get("error") or "")


# ---------------------------------------------------------------------------
# propagate_via_forged_ticket — route-resolver integration
# ---------------------------------------------------------------------------

def test_propagate_dispatches_wsrfc_route_to_rfc_replay(monkeypatch):
    """PR 5c orchestrator: when _wsrfc_resolve_route returns WSRFC,
    propagate_via_forged_ticket passes wsrfc_params through to
    rfc_replay_ticket."""
    import sap_ticket_propagate as stp
    import sapmap_rfc

    # Target node — wsRFC available, no saprouter asymmetry.
    from sapmap_models import SAPNode, InstanceInfo
    n = SAPNode(sid="TGT", ip="10.0.0.1")
    n.instances = [InstanceInfo(instance_nr="00", hostname="10.0.0.1")]
    n.wsrfc_available = True
    n.wsrfc_opt_in = True  # PR 5g — opt-in required for wsRFC route
    n.wsrfc_info = {"host": "10.0.0.1", "port": 8000,
                    "path": "/sap/bc/rfc", "scheme": "wss"}

    captured = {}
    def _fake_replay(ticket, host, sysnr, client, language="EN",
                      timeout=10, wsrfc_params=None):
        captured["wsrfc_params"] = wsrfc_params
        return {"success": True, "evidence": "ok", "error": "",
                "transport": "wsrfc" if wsrfc_params else "cpic"}
    monkeypatch.setattr(stp, "rfc_replay_ticket", _fake_replay)
    # Stub the ICM discovery + HTTP leg so the test focuses on RFC.
    monkeypatch.setattr(stp, "http_replay_ticket",
                        lambda *a, **kw: {"success": False,
                                           "evidence": "", "error": "stub"})
    monkeypatch.setattr(stp, "_emit_propagation_finding",
                        lambda *a, **kw: None)

    state = SimpleNamespace()
    result = stp.propagate_via_forged_ticket(
        _FakeTicket(), n, state, channels=["rfc"])

    assert captured.get("wsrfc_params") is not None, (
        "propagate_via_forged_ticket did not pass wsrfc_params to "
        "rfc_replay_ticket on a wsRFC-available target."
    )
    assert captured["wsrfc_params"]["wshost"] == "10.0.0.1"
    assert result["success"] is True


def test_propagate_skips_rfc_leg_on_router_asymmetry(monkeypatch):
    """When _wsrfc_resolve_route returns CPIC_FALLBACK_VIA_ROUTER, the
    orchestrator SKIPS the RFC leg (rfc_replay_ticket has no
    saprouter kwarg today — a scope cap the PR 5c commit documents).
    The HTTP leg of the same propagator covers this topology."""
    import sap_ticket_propagate as stp

    from sapmap_models import SAPNode, InstanceInfo
    n = SAPNode(sid="TGT", ip="10.0.0.1")
    n.instances = [InstanceInfo(instance_nr="00", hostname="10.0.0.1")]
    n.wsrfc_available = True
    n.wsrfc_opt_in = True  # PR 5g — opt-in so the via_saprouter guard engages
    n.wsrfc_info = {"host": "10.0.0.1", "port": 8000,
                    "path": "/sap/bc/rfc", "scheme": "wss",
                    "via_saprouter": True,
                    "saprouter_prefix": "/H/router/S/3299/H/"}
    n.saprouter = "/H/router/S/3299/H/"

    _call_counter = {"n": 0}
    def _fake_replay(*_a, **_kw):
        _call_counter["n"] += 1
        return {"success": True, "evidence": "ok", "error": "",
                "transport": "wsrfc"}
    monkeypatch.setattr(stp, "rfc_replay_ticket", _fake_replay)
    monkeypatch.setattr(stp, "http_replay_ticket",
                        lambda *a, **kw: {"success": False,
                                           "evidence": "", "error": "stub"})
    monkeypatch.setattr(stp, "_emit_propagation_finding",
                        lambda *a, **kw: None)

    state = SimpleNamespace()
    result = stp.propagate_via_forged_ticket(
        _FakeTicket(), n, state, channels=["rfc"])

    assert _call_counter["n"] == 0, (
        "propagate_via_forged_ticket dialled rfc_replay_ticket on a "
        "via_saprouter-tagged target — the direct dial would bypass "
        "the router.  Expected skipped_router_asymmetry attribution."
    )
    # The skip is recorded as an attempt with the right attribution so
    # operators see why the RFC leg didn't fire.
    attempts = result.get("attempts", [])
    skip_attempts = [a for a in attempts
                     if a.get("transport") == "skipped_router_asymmetry"]
    assert skip_attempts, (
        "Expected an attempt row with transport='skipped_router_asymmetry' "
        "documenting why the RFC leg was skipped."
    )


def test_propagate_legacy_target_passes_no_wsrfc_params(monkeypatch):
    """Back-compat: target with no wsRFC → wsrfc_params=None (classic
    CPIC dial, same as pre-PR-5c)."""
    import sap_ticket_propagate as stp

    from sapmap_models import SAPNode, InstanceInfo
    n = SAPNode(sid="TGT", ip="10.0.0.1")
    n.instances = [InstanceInfo(instance_nr="00", hostname="10.0.0.1")]
    n.wsrfc_available = False
    n.wsrfc_info = {}

    captured = {}
    def _fake_replay(ticket, host, sysnr, client, language="EN",
                      timeout=10, wsrfc_params=None):
        captured["wsrfc_params"] = wsrfc_params
        return {"success": True, "evidence": "ok", "error": "",
                "transport": "cpic"}
    monkeypatch.setattr(stp, "rfc_replay_ticket", _fake_replay)
    monkeypatch.setattr(stp, "http_replay_ticket",
                        lambda *a, **kw: {"success": False,
                                           "evidence": "", "error": "stub"})
    monkeypatch.setattr(stp, "_emit_propagation_finding",
                        lambda *a, **kw: None)

    state = SimpleNamespace()
    stp.propagate_via_forged_ticket(
        _FakeTicket(), n, state, channels=["rfc"])
    assert captured.get("wsrfc_params") is None


# ---------------------------------------------------------------------------
# Chain-audit: sap_ticket_propagate.py no longer in KNOWN_BYPASS
# ---------------------------------------------------------------------------

def test_chain_audit_sap_ticket_propagate_removed_from_bypass():
    """PR 5c removed ``sap_ticket_propagate.py`` from the
    ``test_wsrfc_chain_audit.KNOWN_BYPASS`` allow-list because
    ``propagate_via_forged_ticket`` now engages the shared
    ``_wsrfc_resolve_route`` helper.  A regression that re-added it
    would hide the invariant tripwire."""
    import importlib
    cab = importlib.import_module("tests.test_wsrfc_chain_audit")
    assert "modules/exploitation/sap_ticket_propagate.py" not in cab.KNOWN_BYPASS
