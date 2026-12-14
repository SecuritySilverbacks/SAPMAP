"""Issue #332 — sapxpg SM59 destinations default to METHOD="A"
(Start on Application Server) instead of METHOD="E" (Start on
Explicit Host).

A4H lab 2026-12-14 proved SAPMAP's previous METHOD="E" default
triggered the gateway's reginfo/secinfo ACL check on kernel-916
systems with no ACL files configured. The operator's SM59
Connection Test on a SAPMAP_A4H_* destination surfaced:

    ERROR: Program cannot be started on the host; no authorization
    LOCATION: SAP-Server vhcala4hci_A4H_00 on host vhcala4hci (wp 5)
    COMPONENT: CPIC
    RETURN CODE: 676

while an equivalent "Start on Application Server" destination
(METHOD="A") executed sapxpg locally without any ACL check. The
self-referencing exec case (SAPMAP running OS commands on the node
it's logged into) wants local execution: no network leg, no
registered-program handshake, no reginfo check.

Cross-SID callers (sapmap_gui's create-TCP/IP-dest action against
a different target SID) must explicitly request method="E" so they
still get a dest whose source gateway launches sapxpg on
target_host.
"""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from modules.core.sapmap_models import Credentials, SAPNode, InstanceInfo
from modules.discovery import sapmap_rfc


# --------------------------------------------------------------------------
# Shared patched connection — records every FM call
# --------------------------------------------------------------------------


@pytest.fixture
def _patched_conn(monkeypatch):
    class _Conn:
        def __init__(self):
            self.calls = []

        def call(self, fm, **kwargs):
            self.calls.append((fm, kwargs))
            return {"RETURN": {"TYPE": "S", "MESSAGE": "ok"}}

    conn = _Conn()

    class _Ctx:
        def __enter__(self):
            return conn

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(sapmap_rfc, "_get_connection",
                         lambda *a, **k: _Ctx())
    return conn


def _mk_node(sid="A"):
    return SAPNode(
        sid=sid, ip="10.0.0.1",
        instances=[InstanceInfo(instance_nr="00", ip="10.0.0.1",
                                 ports={3300: "gateway"})])


# --------------------------------------------------------------------------
# Default behavior: self-referencing exec → METHOD="A"
# --------------------------------------------------------------------------


def test_default_method_is_application_server(_patched_conn):
    """The default method must be "A" — the self-referencing exec case
    (SAPMAP's dominant use) runs the program locally with no
    gateway ACL check."""
    r = sapmap_rfc.create_tcpip_destination(
        _mk_node(), target_host="10.0.0.1", target_sid="A",
        target_gw_port="3300", creds=Credentials("u", "p"))
    assert r["success"]
    fm, kwargs = _patched_conn.calls[0]
    assert fm == sapmap_rfc.DEST_RFC_TCPIP_CREATE
    assert kwargs["METHOD"] == "A"
    assert kwargs["PROGRAM"] == "sapxpg"


def test_method_a_omits_server_name_and_gateway_fields(_patched_conn):
    """METHOD="A" means "run on the AS that handles the RFC call" —
    SERVER_NAME / GATEWAY_HOST / GATEWAY_SERVICE are meaningless.
    The SM59 record should carry NONE of them; otherwise SAP's kernel
    may warn or (worse) silently prefer the explicit host."""
    sapmap_rfc.create_tcpip_destination(
        _mk_node(), target_host="10.0.0.1", target_sid="A",
        target_gw_port="3300", creds=Credentials("u", "p"))
    _, kwargs = _patched_conn.calls[0]
    assert "SERVER_NAME" not in kwargs
    assert "GATEWAY_HOST" not in kwargs
    assert "GATEWAY_SERVICE" not in kwargs


def test_method_a_omits_snc_even_with_partnername(_patched_conn):
    """METHOD="A" has no network leg to secure. Even when the caller
    passes a non-empty snc_partnername (e.g. propagated from the
    target node for consistency with an "E" cross-SID call on a
    related host), the SM59 record must NOT carry SNC_ACTIVE —
    some SAP kernels reject the combination with "SNC not allowed
    for local execution"."""
    r = sapmap_rfc.create_tcpip_destination(
        _mk_node(), target_host="10.0.0.1", target_sid="A",
        target_gw_port="4800", creds=Credentials("u", "p"),
        snc_partnername="p/cstb:sapn2a")
    assert r["success"]
    _, kwargs = _patched_conn.calls[0]
    assert kwargs["METHOD"] == "A"
    assert "SNC_ACTIVE" not in kwargs
    assert "SNC_PARAMETER" not in kwargs


# --------------------------------------------------------------------------
# Explicit method="E" preserves cross-SID behavior
# --------------------------------------------------------------------------


def test_explicit_method_e_writes_all_network_fields(_patched_conn):
    """Cross-SID pivot callers (sapmap_gui's create-TCP/IP-dest
    action) must still be able to produce the pre-#332 SM59 record
    shape: SERVER_NAME + GATEWAY_HOST + GATEWAY_SERVICE present,
    METHOD="E"."""
    sapmap_rfc.create_tcpip_destination(
        _mk_node("SRC"), target_host="10.9.9.9", target_sid="TGT",
        target_gw_port="3301", creds=Credentials("u", "p"),
        method="E")
    _, kwargs = _patched_conn.calls[0]
    assert kwargs["METHOD"] == "E"
    assert kwargs["SERVER_NAME"] == "10.9.9.9"
    assert kwargs["GATEWAY_HOST"] == "10.9.9.9"
    assert kwargs["GATEWAY_SERVICE"] == "3301"


def test_explicit_method_e_with_snc_still_sets_snc_fields(_patched_conn):
    """Issue #172 behavior must survive: cross-SID with SNC on the
    target gateway still wants SNC_ACTIVE + SNC_PARAMETER."""
    sapmap_rfc.create_tcpip_destination(
        _mk_node("SRC"), target_host="10.9.9.9", target_sid="TGT",
        target_gw_port="4801", creds=Credentials("u", "p"),
        snc_partnername="p/cstb:tgt",
        method="E")
    _, kwargs = _patched_conn.calls[0]
    assert kwargs["METHOD"] == "E"
    assert kwargs.get("SNC_ACTIVE") == "X"
    assert kwargs.get("SNC_PARAMETER") == {
        "SNC_QOP": "8",
        "SNC_PNAME": "p/cstb:tgt",
    }


# --------------------------------------------------------------------------
# execute_local_command — path that uses the new default
# --------------------------------------------------------------------------


def test_execute_local_command_fresh_dest_uses_method_a(monkeypatch,
                                                          _patched_conn):
    """When execute_local_command creates a fresh dest (no cached /
    reusable row), the dest MUST land as METHOD="A" so SXPG doesn't
    hit the gateway's reginfo ACL on kernel-916 lab systems like
    A4H."""
    node = _mk_node()

    # Short-circuit the RFCDES scan to "no reusable row found".
    class _ScanConn:
        def call(self, fm, **kwargs):
            if fm == "RFC_READ_TABLE":
                return {"DATA": []}
            return {}

    class _ScanCtx:
        def __enter__(self):
            return _ScanConn()

        def __exit__(self, *a):
            return False

    # _get_connection is shared between the scan and the dest
    # create — the fixture patched it to _patched_conn's context.
    # Override it to produce two different contexts: scan first,
    # then the patched create-recording conn.
    sequence = [_ScanCtx(), _patched_conn]
    original_ctx = [None]

    def _get_conn_multi(*a, **k):
        if sequence:
            item = sequence.pop(0)
            if isinstance(item, _ScanCtx):
                return item
            # patched create-conn
            class _Wrap:
                def __enter__(self):
                    return item

                def __exit__(self, *a):
                    return False
            return _Wrap()
        # execute_remote_command's connection — return a stub success
        class _StubConn:
            def call(self, fm, **kwargs):
                return {"STATUS": "0",
                         "LOG": [{"LINE": "jorisadm"}]}

        class _StubCtx:
            def __enter__(self):
                return _StubConn()

            def __exit__(self, *a):
                return False
        return _StubCtx()

    monkeypatch.setattr(sapmap_rfc, "_get_connection", _get_conn_multi)
    # Stub out the actual execute_remote_command path so we only
    # observe the dest-create FM call shape.
    monkeypatch.setattr(sapmap_rfc, "execute_remote_command",
                         lambda *a, **k: {
                             "success": True, "output": ["jorisadm"],
                             "error": ""})
    monkeypatch.setattr(sapmap_rfc, "_resolve_gateway_service",
                         lambda node, snc=None: "3300")
    monkeypatch.setattr(sapmap_rfc, "_sapxpg_dest_host",
                         lambda node, port: "10.0.0.1")

    res = sapmap_rfc.execute_local_command(
        node, "/bin/sh", "-c whoami",
        creds=Credentials("u", "p"))
    assert res["success"]

    # Among the recorded create calls, at least one must be a
    # DEST_RFC_TCPIP_CREATE with METHOD="A".
    create_calls = [(fm, kw) for fm, kw in _patched_conn.calls
                     if fm == sapmap_rfc.DEST_RFC_TCPIP_CREATE]
    assert create_calls, "execute_local_command must create a dest"
    assert all(kw["METHOD"] == "A" for fm, kw in create_calls), \
        "every dest created by execute_local_command must be method=A"
