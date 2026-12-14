"""Issue #328 follow-up — broken-gateway short-circuit tests.

PR #328 recovers from stale SM59 TCP/IP rows on PROGRAM_START_ERROR.
On A4H (in the follow-up bug log) the gateway's sapxpg program
binding itself was broken — so even a freshly-created SM59 row also
returned PROGRAM_START_ERROR. The follow-up adds:

  1. A node-level ``_sxpg_broken_gateway_until`` TTL stamp set when
     the retry on a fresh dest also comes back stale.
  2. A fast-path check at the top of ``execute_local_command`` that
     short-circuits for ``_SXPG_BROKEN_GATEWAY_TTL_S`` seconds so a
     caller fallback chain (File Browser's 12-variant ls loop) does
     not spawn a fresh recovery per attempt.

Tests mock the FM layer end-to-end so no live SAP is required; no
real credentials are referenced.
"""
from __future__ import annotations

import sys
import time
import types

import pytest

from modules.discovery import sapmap_rfc


class _FakeConn:
    """Minimal stand-in for an open RFC connection.

    ``call(fm, **kwargs)`` returns a canned response the test
    constructor pinned. Used for RFCDES scan (returns a row that
    matches own_prefix) and the DEST_RFC_TCPIP_DELETE call (returns
    nothing / raises per the scenario).
    """

    def __init__(self, rfcdes_row_name: str = ""):
        self.rfcdes_row_name = rfcdes_row_name
        self.calls = []

    def call(self, fm, **kwargs):
        self.calls.append((fm, kwargs))
        if fm == "RFC_READ_TABLE" and kwargs.get("QUERY_TABLE") == "RFCDES":
            if not self.rfcdes_row_name:
                return {"DATA": []}
            # The caller parses lines of form "NAME|TYPE|OPTIONS"
            line = f"{self.rfcdes_row_name}|T|H={self.host} S=sapxpg".strip()
            return {"DATA": [{"WA": line}]}
        if fm == "DEST_RFC_TCPIP_DELETE":
            return {}
        # Default: empty dict so callers that don't explicitly expect
        # a shape don't blow up.
        return {}

    @property
    def host(self):  # pragma: no cover — convenience for the RFCDES scan string
        return "127.0.0.1"


class _FakeCtx:
    """Context-manager wrapper around a ``_FakeConn``."""

    def __init__(self, conn):
        self._conn = conn

    def __enter__(self):
        return self._conn

    def __exit__(self, *exc):
        return False


def _mk_node(sid="TST"):
    node = types.SimpleNamespace(
        sid=sid,
        ip="127.0.0.1",
        hostname="localhost",
        fqdn="",
        wsrfc_available=False,
        wsrfc_disabled=False,
        wsrfc_opt_in=False,
        wsrfc_override="",
        snc_partnername="",
        instances=[],
    )
    return node


_CREDS = types.SimpleNamespace(username="x", password="x", client="001",
                                instance_nr="00")


def test_broken_gateway_short_circuit_fires_within_ttl(monkeypatch):
    """When ``_sxpg_broken_gateway_until`` is hot, execute_local_command
    returns the diagnostic error without any RFC call."""
    node = _mk_node()
    node._sxpg_broken_gateway_until = (time.time(), "SAPMAP_TST_123")

    # If anything tries to open a connection we'd fail the test — the
    # short-circuit must return BEFORE any RFC work.
    def _fail_connect(*a, **k):
        raise AssertionError("short-circuit must not open a connection")

    monkeypatch.setattr(sapmap_rfc, "_get_connection", _fail_connect)

    res = sapmap_rfc.execute_local_command(
        node, "/bin/ls", "-la /tmp", _CREDS)

    assert res["success"] is False
    assert "PROGRAM_START_ERROR" in res["error"]
    assert "gateway sapxpg binding broken" in res["error"]
    assert "SAPMAP_TST_123" in res["error"]
    # TTL reference preserved for the operator
    assert f"{int(sapmap_rfc._SXPG_BROKEN_GATEWAY_TTL_S)}s" in res["error"]


def test_broken_gateway_short_circuit_expires_after_ttl(monkeypatch):
    """After ``_SXPG_BROKEN_GATEWAY_TTL_S`` the short-circuit clears
    and the normal flow runs."""
    node = _mk_node()
    # Stamp a cache entry that's older than the TTL.
    node._sxpg_broken_gateway_until = (
        time.time() - sapmap_rfc._SXPG_BROKEN_GATEWAY_TTL_S - 5,
        "SAPMAP_TST_123",
    )

    # Expect the fast-path to fall through — so _get_connection WILL
    # be called (we simulate a benign scan returning no rows, no
    # existing dest, which forces create_tcpip_destination).
    #
    # We stub create_tcpip_destination to a controlled failure so the
    # test terminates cleanly without hitting live code. The important
    # assertion is: the broken-gateway attribute got deleted and the
    # normal flow ran.
    called = {"scan": 0, "create": 0}

    def _fake_get_conn(node, creds, host_override="", *, prefer=""):
        called["scan"] += 1
        return _FakeCtx(_FakeConn(rfcdes_row_name=""))

    def _fake_create(node, target_host, target_sid, target_gw_port,
                     creds, snc_partnername=""):
        called["create"] += 1
        return {"success": False, "message": "policy denial for test"}

    monkeypatch.setattr(sapmap_rfc, "_get_connection", _fake_get_conn)
    monkeypatch.setattr(sapmap_rfc, "create_tcpip_destination",
                         _fake_create)
    monkeypatch.setattr(sapmap_rfc, "_resolve_gateway_service",
                         lambda node, snc=None: "3300")
    monkeypatch.setattr(sapmap_rfc, "_sapxpg_dest_host",
                         lambda node, port: "127.0.0.1")

    res = sapmap_rfc.execute_local_command(
        node, "/bin/ls", "-la /tmp", _CREDS)

    assert called["scan"] >= 1, "normal flow should run after TTL expiry"
    # TTL-expired attribute must be cleared so the next call retries fresh
    assert not hasattr(node, "_sxpg_broken_gateway_until")
    # The downstream create failed; verify the TTL short-circuit did NOT
    # fire its "gateway sapxpg binding broken" error path.
    assert "gateway sapxpg binding broken" not in res["error"]


def test_tail_recovery_stamps_broken_gateway_when_fresh_dest_also_stale(
        monkeypatch):
    """When the RFCDES-reused dest AND the freshly-created retry both
    return PROGRAM_START_ERROR, stamp _sxpg_broken_gateway_until and
    clear the positive cache so subsequent calls short-circuit."""
    node = _mk_node()

    # RFCDES scan returns one SAPMAP_TST_* row the caller will reuse.
    scan_conn = _FakeConn(rfcdes_row_name="SAPMAP_TST_OLD")
    # delete-dest connection — also canned
    delete_conn = _FakeConn()

    conn_sequence = [scan_conn, delete_conn, delete_conn]

    def _fake_get_conn(node, creds, host_override="", *, prefer=""):
        if conn_sequence:
            return _FakeCtx(conn_sequence.pop(0))
        return _FakeCtx(_FakeConn())

    def _fake_execute_remote(node, dest_name, cmd, params, creds,
                              **kwargs):
        # Both the reused dest AND the fresh retry come back stale.
        return {"success": False, "output": [],
                 "error": ("PROGRAM_START_ERROR [key=PROGRAM_START_ERROR, "
                           "msg_number=000]")}

    def _fake_create(node, target_host, target_sid, target_gw_port,
                      creds, snc_partnername=""):
        return {"success": True, "dest_name": "SAPMAP_TST_FRESH"}

    monkeypatch.setattr(sapmap_rfc, "_get_connection", _fake_get_conn)
    monkeypatch.setattr(sapmap_rfc, "execute_remote_command",
                         _fake_execute_remote)
    monkeypatch.setattr(sapmap_rfc, "create_tcpip_destination",
                         _fake_create)
    monkeypatch.setattr(sapmap_rfc, "_resolve_gateway_service",
                         lambda node, snc=None: "3300")
    monkeypatch.setattr(sapmap_rfc, "_sapxpg_dest_host",
                         lambda node, port: "127.0.0.1")

    res = sapmap_rfc.execute_local_command(
        node, "/bin/ls", "-la /tmp", _CREDS)

    # PROGRAM_START_ERROR surfaces as the primary error
    assert "PROGRAM_START_ERROR" in res["error"]

    # Follow-up requirements:
    assert hasattr(node, "_sxpg_broken_gateway_until"), \
        "broken-gateway TTL must be stamped so next call short-circuits"
    stamped = node._sxpg_broken_gateway_until
    assert isinstance(stamped, tuple) and len(stamped) == 2
    ts, hint = stamped
    assert time.time() - ts < 2.0, "stamp must be a recent time()"
    assert hint == "SAPMAP_TST_FRESH"

    # Positive cache must be cleared so the cached-fast-path doesn't
    # keep delete+recreate-looping on the dead fresh_dest.
    assert not hasattr(node, "_sxpg_dest_cache"), \
        "positive cache for the broken fresh_dest must be cleared"


def test_tail_recovery_does_not_stamp_when_fresh_dest_works(monkeypatch):
    """Normal successful recovery (reused dest was stale, fresh dest
    works) must NOT stamp the broken-gateway TTL."""
    node = _mk_node()

    scan_conn = _FakeConn(rfcdes_row_name="SAPMAP_TST_OLD")
    conn_sequence = [scan_conn, _FakeConn()]

    def _fake_get_conn(node, creds, host_override="", *, prefer=""):
        if conn_sequence:
            return _FakeCtx(conn_sequence.pop(0))
        return _FakeCtx(_FakeConn())

    call_count = {"n": 0}

    def _fake_execute_remote(node, dest_name, cmd, params, creds,
                              **kwargs):
        call_count["n"] += 1
        if call_count["n"] == 1:
            # reused old dest returns stale
            return {"success": False, "output": [],
                     "error": "PROGRAM_START_ERROR msg_number=000"}
        # retry on fresh dest succeeds
        return {"success": True, "output": ["tstadm"], "error": ""}

    def _fake_create(node, target_host, target_sid, target_gw_port,
                      creds, snc_partnername=""):
        return {"success": True, "dest_name": "SAPMAP_TST_FRESH"}

    monkeypatch.setattr(sapmap_rfc, "_get_connection", _fake_get_conn)
    monkeypatch.setattr(sapmap_rfc, "execute_remote_command",
                         _fake_execute_remote)
    monkeypatch.setattr(sapmap_rfc, "create_tcpip_destination",
                         _fake_create)
    monkeypatch.setattr(sapmap_rfc, "_resolve_gateway_service",
                         lambda node, snc=None: "3300")
    monkeypatch.setattr(sapmap_rfc, "_sapxpg_dest_host",
                         lambda node, port: "127.0.0.1")

    res = sapmap_rfc.execute_local_command(
        node, "/bin/ls", "-la /tmp", _CREDS)

    assert res["success"] is True
    assert "tstadm" in res["output"]
    # No broken-gateway stamp on a successful recovery
    assert not hasattr(node, "_sxpg_broken_gateway_until")
    # Positive cache keeps the fresh working dest
    assert getattr(node, "_sxpg_dest_cache", None) == "SAPMAP_TST_FRESH"


def test_clear_sxpg_dest_cache_also_clears_broken_gateway_ttl():
    """``clear_sxpg_dest_cache`` must drop the new TTL too so an
    operator who just fixed the gateway side retries immediately."""
    node = _mk_node()
    node._sxpg_dest_cache = "SAPMAP_TST_123"
    node._sxpg_dest_cache_err = ("err", time.time(), False, 300)
    node._sxpg_broken_gateway_until = (time.time(), "SAPMAP_TST_123")

    sapmap_rfc.clear_sxpg_dest_cache(node)

    assert not hasattr(node, "_sxpg_dest_cache")
    assert not hasattr(node, "_sxpg_dest_cache_err")
    assert not hasattr(node, "_sxpg_broken_gateway_until")
