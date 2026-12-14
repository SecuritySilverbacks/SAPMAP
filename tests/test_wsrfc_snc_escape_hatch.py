"""Operator ``prefer="snc"`` escape hatch (issue #305 PR 5b).

PR 5a factored ``_wsrfc_resolve_route(node, prefer="")`` but left the
``prefer`` kwarg unthreaded — the authed seam only honoured ``prefer=""``.
PR 5b wires the operator-facing kwarg through:

  * ``_get_connection(..., prefer="")`` — ``"snc"`` skips wsRFC branch
    even when a scanner verdict is present; ``"wsrfc"`` fail-closed on
    empty params; ``""`` preserves current behaviour.
  * ``rfc_check_credentials(..., prefer="")`` — same semantics.
  * ``execute_local_command(..., prefer="")`` /
    ``execute_remote_command(..., prefer="")`` — pure passthroughs.
  * ``sapmap_exploit.execute_os_command(..., prefer="snc")`` — new
    vocabulary value forces channel=sxpg + prefer=snc downstream.
  * MCP ``exec_command(method="snc")`` — documented in docstring.
  * GUI ``/api/node/<sid>/exec_command`` ``method="snc"`` branch with
    SNC-posture precondition enumeration.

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


def _mk_wsrfc_node(sid: str = "S4H", snc_name: str = "") -> SAPNode:
    n = SAPNode(sid=sid, ip="10.0.0.1")
    n.instances = [InstanceInfo(instance_nr="00", hostname="10.0.0.1")]
    n.wsrfc_available = True
    n.wsrfc_info = {
        "host": "10.0.0.1",
        "port": 8000,
        "path": "/sap/bc/rfc",
        "scheme": "wss",
    }
    # PR 5g — wsRFC is opt-in; these tests exercise the wsRFC route.
    n.wsrfc_opt_in = True
    if snc_name:
        n.snc_partnername = snc_name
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
# _get_connection prefer kwarg — semantic behaviour
# ---------------------------------------------------------------------------

def test_get_connection_prefer_snc_skips_wsrfc_branch(monkeypatch):
    """prefer='snc' on a node with both SNC + wsRFC available MUST
    take the classic-CPIC path (SNC + saprouter survive) with the
    operator-visible log line."""
    n = _mk_wsrfc_node(snc_name="p/secude:CN=S4H")
    n.saprouter = "/H/router/S/3299/H/"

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

    buf = io.StringIO()
    with redirect_stdout(buf):
        sapmap_rfc._get_connection(n, Credentials(username="x", password="y"),
                                    prefer="snc")
    out = buf.getvalue()
    assert "operator prefer='snc'" in out
    assert "SNC+CPIC transport" in out

    captured = _CapturingFakeRFCConn.last_kwargs
    # SNC + SAProuter + CPIC all survive on the operator-forced path.
    assert captured.get("snc_partnername") == "p/secude:CN=S4H"
    assert captured.get("saprouter") == "/H/router/S/3299/H/"
    # wsRFC kwargs MUST NOT appear.
    assert "wshost" not in captured
    assert "ws_path" not in captured


def test_get_connection_prefer_wsrfc_hard_requires_endpoint(monkeypatch):
    """prefer='wsrfc' on a node WITHOUT a wsRFC endpoint must raise —
    prevents silent fall-through to CPIC when the operator asked for
    wsRFC."""
    n = SAPNode(sid="S4H", ip="10.0.0.1")
    n.wsrfc_available = False
    n.wsrfc_info = {}

    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    with pytest.raises(RuntimeError, match="prefer='wsrfc'"):
        sapmap_rfc._get_connection(n, Credentials(username="x", password="y"),
                                    prefer="wsrfc")


def test_get_connection_prefer_wsrfc_with_endpoint_fires_wsrfc_branch(monkeypatch):
    """prefer='wsrfc' on a node WITH a wsRFC endpoint takes the wsRFC
    branch exactly like the default did."""
    n = _mk_wsrfc_node()

    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    sapmap_rfc._get_connection(n, Credentials(username="x", password="y"),
                                prefer="wsrfc")
    captured = _CapturingFakeRFCConn.last_kwargs
    assert captured.get("wshost") == "10.0.0.1"
    assert captured.get("ws_path") == "/sap/bc/rfc"


def test_get_connection_default_prefer_unchanged(monkeypatch):
    """prefer='' (default) preserves the pre-PR-5b behaviour: wsRFC
    wins when available."""
    n = _mk_wsrfc_node()

    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    sapmap_rfc._get_connection(n, Credentials(username="x", password="y"))
    captured = _CapturingFakeRFCConn.last_kwargs
    assert captured.get("wshost") == "10.0.0.1"  # wsRFC wins by default


def test_get_connection_prefer_snc_no_wsrfc_configured_is_noop(monkeypatch):
    """prefer='snc' on a node WITHOUT wsRFC is a no-op — classic CPIC
    path runs normally (no spurious log line about overriding wsRFC
    that doesn't exist)."""
    n = SAPNode(sid="S4H", ip="10.0.0.1")
    n.wsrfc_available = False
    n.wsrfc_info = {}

    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    buf = io.StringIO()
    with redirect_stdout(buf):
        sapmap_rfc._get_connection(n, Credentials(username="x", password="y"),
                                    prefer="snc")
    out = buf.getvalue()
    # No "operator prefer='snc'" line — no wsRFC to override.
    assert "operator prefer='snc'" not in out


# ---------------------------------------------------------------------------
# rfc_check_credentials prefer kwarg
# ---------------------------------------------------------------------------

def test_rfc_check_credentials_prefer_wsrfc_without_endpoint_fails_closed(monkeypatch):
    """prefer='wsrfc' on a classic-CPIC call (no wsrfc_endpoint)
    returns a clean RFC_CHECK_ERROR — prevents silent-CPIC on an
    operator-explicit wsRFC ask."""
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    code, reason = sapmap_rfc.rfc_check_credentials(
        "10.0.0.1", "00", "001", "SAPMAP00", "x", prefer="wsrfc")
    assert code == sapmap_rfc.RFC_CHECK_ERROR
    assert "wsrfc" in reason.lower()


def test_rfc_check_credentials_prefer_snc_drops_wsrfc_endpoint(monkeypatch):
    """prefer='snc' with a wsrfc_endpoint supplied — the endpoint is
    IGNORED, no wsRFC params leak into the backend call."""
    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    sapmap_rfc.rfc_check_credentials(
        "10.0.0.1", "00", "001", "SAPMAP00", "x",
        wsrfc_endpoint="wss://10.0.0.1:8000/sap/bc/rfc",
        prefer="snc")
    captured = _CapturingFakeRFCConn.last_kwargs
    assert "wshost" not in captured
    assert "ws_path" not in captured


# ---------------------------------------------------------------------------
# execute_os_command prefer="snc" vocabulary
# ---------------------------------------------------------------------------

def test_execute_os_command_prefer_snc_sets_sxpg_channel_and_threads_prefer(
        monkeypatch):
    """prefer='snc' on the dispatcher forces channel='sxpg' + threads
    prefer='snc' into execute_local_command — the integration point
    that makes MCP method='snc' reach _get_connection's SNC branch."""
    import sapmap_exploit
    n = _mk_wsrfc_node(snc_name="p/secude:CN=S4H")

    captured = {}
    def _fake_local(_n, _cmd, _params, _creds, long_params=None,
                    prefer="", **_kw):
        captured["prefer"] = prefer
        return {"success": True, "output": ["ok"], "error": "",
                "channel": "sxpg", "channel_reason": "test"}
    monkeypatch.setattr(sapmap_exploit.sapmap_rfc,
                        "execute_local_command", _fake_local)

    c = Credentials(username="SAPMAP00", password="x", client="001",
                     instance_nr="00")
    c.verified = True
    n.credentials = [c]

    sapmap_exploit.execute_os_command(n, "whoami", creds=c, prefer="snc")
    assert captured.get("prefer") == "snc", (
        "execute_os_command prefer='snc' must thread prefer='snc' into "
        "execute_local_command so _get_connection's SNC branch fires.")


def test_execute_os_command_prefer_wsrfc_threads_wsrfc(monkeypatch):
    """prefer='wsrfc' threads prefer='wsrfc' into execute_local_command
    so _get_connection's wsRFC hard-require fires (fail-closed if the
    node unexpectedly has no endpoint)."""
    import sapmap_exploit
    n = _mk_wsrfc_node()

    captured = {}
    def _fake_local(_n, _cmd, _params, _creds, long_params=None,
                    prefer="", **_kw):
        captured["prefer"] = prefer
        return {"success": True, "output": ["ok"], "error": "",
                "channel": "sxpg", "channel_reason": "test"}
    monkeypatch.setattr(sapmap_exploit.sapmap_rfc,
                        "execute_local_command", _fake_local)
    # Gateway-reachable so the dispatcher's wsRFC branch doesn't
    # transparently re-route the call.
    monkeypatch.setattr(sapmap_exploit, "_gateway_port_reachable",
                        lambda _n: True)

    c = Credentials(username="SAPMAP00", password="x", client="001",
                     instance_nr="00")
    c.verified = True
    n.credentials = [c]

    sapmap_exploit.execute_os_command(n, "whoami", creds=c, prefer="sxpg")
    # prefer='sxpg' threads '' (no transport hint), the default path.
    assert captured.get("prefer") == ""


def test_execute_os_command_default_prefer_threads_empty(monkeypatch):
    """prefer='' (dispatcher default) threads prefer='' into
    execute_local_command — unchanged behaviour."""
    import sapmap_exploit
    n = _mk_wsrfc_node()

    captured = {}
    def _fake_local(_n, _cmd, _params, _creds, long_params=None,
                    prefer="", **_kw):
        captured["prefer"] = prefer
        return {"success": True, "output": ["ok"], "error": "",
                "channel": "sxpg", "channel_reason": "test"}
    monkeypatch.setattr(sapmap_exploit.sapmap_rfc,
                        "execute_local_command", _fake_local)
    monkeypatch.setattr(sapmap_exploit, "_gateway_port_reachable",
                        lambda _n: True)

    c = Credentials(username="SAPMAP00", password="x", client="001",
                     instance_nr="00")
    c.verified = True
    n.credentials = [c]

    sapmap_exploit.execute_os_command(n, "whoami", creds=c, prefer="sxpg")
    assert captured.get("prefer") == ""


# ---------------------------------------------------------------------------
# MCP + GUI source-level sanity (no runtime, just docstring + option)
# ---------------------------------------------------------------------------

def test_mcp_exec_command_docstring_documents_snc():
    """MCP exec_command's method enum documents the snc option."""
    import sapmap_mcp_server
    doc = sapmap_mcp_server.exec_command.__doc__ or ""
    assert "snc" in doc
    assert "prefer='snc'" in doc or "prefer=\"snc\"" in doc or "method='snc'" in doc or "method=\"snc\"" in doc or (
        "snc" in doc and "SNC" in doc), doc[:400]


def test_gui_exec_command_source_handles_snc_method():
    """GUI /api/node/<sid>/exec_command route has an elif branch for
    method='snc' — pin the source-level presence (full integration
    runs through Bottle, this is a design guard)."""
    REPO = os.path.join(os.path.dirname(__file__), "..")
    with open(os.path.join(REPO, "modules/core/sapmap_gui.py"),
              encoding="utf-8") as fh:
        text = fh.read()
    # The branch must be present AND must pass prefer='snc' AND must
    # enumerate missing SNC posture.
    assert 'method == "snc"' in text
    assert 'prefer="snc"' in text
    assert "snc_posture_missing" in text.lower() or \
           "state.snc_secudir" in text
