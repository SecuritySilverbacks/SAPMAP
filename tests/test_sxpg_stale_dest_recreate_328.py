#!/usr/bin/env python3
"""Issue #328 — stale SAPMAP-created TCP/IP destination auto-recovery.

Lab symptom (A4H, 2026-12-14): the File Browser's `ls /tmp` returned
empty stdout on every strategy and the OS Command Terminal's `whoami`
blew up with `ABAPApplicationError: PROGRAM_START_ERROR msg_number=000`.
The reused dest was a 2-month-old SAPMAP_A4H_* SM59 row whose gateway-
registered sapxpg program ID had died. Nothing in execute_local_command
invalidated the cache or recreated the row, so every bulk File Browser
/ Terminal call on that node fell silent.

These tests pin the recovery contract:

  * `_is_stale_sxpg_dest_error` detects PROGRAM_START_ERROR in the
    error dict `execute_remote_command` returns.
  * The CACHED-dest fast path, on PROGRAM_START_ERROR, deletes the
    stale SM59 row, clears both `_sxpg_dest_cache` and
    `_sxpg_dest_cache_err`, and falls through to the full discovery
    path.
  * The RFCDES-REUSED path, on PROGRAM_START_ERROR, deletes the stale
    row, creates a fresh destination, retries the command once, and
    memoizes the new name.
  * A FRESHLY-CREATED dest never triggers the retry (no infinite loop
    on a persistent systemic denial that's not a stale row).
  * A non-stale error (AUTHORIZATION_FAILURE etc.) never triggers the
    recreate — surface it as-is.
  * A plain success never triggers the recreate.
"""
from __future__ import annotations

from unittest.mock import patch

import pytest


# --------------------------------------------------------------------- helpers


class _FakeConn:
    """Stub pyrfc connection — canned RFC_READ_TABLE rows, nothing else."""
    def __init__(self, rfcdes_rows):
        self._rows = rfcdes_rows

    def call(self, fm, **kwargs):
        if fm == "RFC_READ_TABLE" and kwargs.get("QUERY_TABLE") == "RFCDES":
            return {"DATA": [{"WA": wa} for wa in self._rows]}
        raise RuntimeError(f"unexpected RFC call: {fm}")


class _FakeCtx:
    def __init__(self, conn):
        self._conn = conn
    def __enter__(self):
        return self._conn
    def __exit__(self, *a):
        return False


def _mk_node(sid="A4H", ip="192.168.2.136", hostname="vhcala4hci"):
    from sapmap_models import SAPNode, InstanceInfo
    n = SAPNode(sid=sid, ip=ip, hostname=hostname, system_type="ABAP")
    n.instances.append(InstanceInfo(instance_nr="00", ip=ip,
                                     ports={3300: "gateway"}))
    return n


def _creds():
    from sapmap_models import Credentials
    # Dummy credential — tests never dial out, _get_connection is
    # mocked in every test below.
    return Credentials(username="SAPMAP00", password="x", client="001",
                       instance_nr="00")


# PROGRAM_START_ERROR as `format_rfc_exception` would render it in the
# live code — the exact substring the lab A4H surfaced in the terminal.
_STALE_ERR = {
    "success": False,
    "output": [],
    "error": ("ABAPApplicationError: PROGRAM_START_ERROR  "
              "[key=PROGRAM_START_ERROR, msg_number=000]"),
}

_OK = {"success": True, "output": ["joris"], "error": ""}

_UNRELATED_ERR = {
    "success": False, "output": [],
    "error": "ABAPApplicationError: AUTHORIZATION_FAILURE [key=AUTHORIZATION_FAILURE]",
}


# --------------------------------------------------------------- unit-level


def test_is_stale_sxpg_dest_error_detects_program_start_error():
    import sapmap_rfc
    assert sapmap_rfc._is_stale_sxpg_dest_error(_STALE_ERR) is True


def test_is_stale_sxpg_dest_error_rejects_unrelated_errors():
    import sapmap_rfc
    assert sapmap_rfc._is_stale_sxpg_dest_error(_UNRELATED_ERR) is False


def test_is_stale_sxpg_dest_error_rejects_success():
    import sapmap_rfc
    assert sapmap_rfc._is_stale_sxpg_dest_error(_OK) is False


def test_is_stale_sxpg_dest_error_handles_empty_and_none():
    import sapmap_rfc
    assert sapmap_rfc._is_stale_sxpg_dest_error({}) is False
    assert sapmap_rfc._is_stale_sxpg_dest_error({"error": ""}) is False
    assert sapmap_rfc._is_stale_sxpg_dest_error(None) is False  # type: ignore[arg-type]


# --------------------------------------------- CACHED-dest fast path recovery


def test_cached_dest_stale_triggers_delete_and_fallthrough():
    """Cached dest → PROGRAM_START_ERROR → delete row, clear caches,
    full discovery runs and creates a fresh dest. Final result is from
    the FRESH dest, not the stale one."""
    import sapmap_rfc

    node = _mk_node()
    node._sxpg_dest_cache = "SAPMAP_A4H_20261018202826"
    # A prior failure cache must also be cleared when the stale-dest
    # path fires — otherwise the fresh create below would short-circuit.
    node._sxpg_dest_cache_err = (
        "transient", 0.0, True, sapmap_rfc._SXPG_CREATE_RETRY_TTL_S)

    # No matching sapxpg dest in RFCDES — forces the create path.
    conn = _FakeConn(rfcdes_rows=[])
    ctx = _FakeCtx(conn)

    calls = []
    def fake_exec(_n, dest, *a, **kw):
        calls.append(dest)
        return _STALE_ERR if dest == "SAPMAP_A4H_20261018202826" else _OK

    with patch.object(sapmap_rfc, "_get_connection", return_value=ctx), \
         patch.object(sapmap_rfc, "execute_remote_command",
                      side_effect=fake_exec) as run, \
         patch.object(sapmap_rfc, "_delete_sxpg_destination",
                      return_value=True) as delete, \
         patch.object(sapmap_rfc, "create_tcpip_destination",
                      return_value={"success": True,
                                     "dest_name": "SAPMAP_A4H_NEW",
                                     "message": ""}), \
         patch.object(sapmap_rfc, "_resolve_gateway_service",
                      return_value="sapgw00"), \
         patch.object(sapmap_rfc, "_sapxpg_dest_host",
                      return_value="192.168.2.136"):
        res = sapmap_rfc.execute_local_command(
            node, "whoami", "", _creds())

    # Stale row was deleted, exactly the one we had cached.
    delete.assert_called_once()
    assert delete.call_args.args[1] == "SAPMAP_A4H_20261018202826"

    # Two execute_remote_command calls: the first against the stale
    # cached dest, the second against the freshly created one.
    assert calls == ["SAPMAP_A4H_20261018202826", "SAPMAP_A4H_NEW"]

    # Final result is success from the fresh dest.
    assert res == _OK

    # Both failure and success caches rebuilt around the new dest.
    assert getattr(node, "_sxpg_dest_cache", None) == "SAPMAP_A4H_NEW"
    assert not hasattr(node, "_sxpg_dest_cache_err")


def test_cached_dest_non_stale_error_passes_through_unchanged():
    """A non-PROGRAM_START_ERROR error on the cached fast path must
    NOT delete the dest or invalidate the cache — surface as-is."""
    import sapmap_rfc

    node = _mk_node()
    node._sxpg_dest_cache = "SAPMAP_A4H_CACHED"

    with patch.object(sapmap_rfc, "_get_connection") as gc, \
         patch.object(sapmap_rfc, "execute_remote_command",
                      return_value=_UNRELATED_ERR) as run, \
         patch.object(sapmap_rfc, "_delete_sxpg_destination") as delete, \
         patch.object(sapmap_rfc, "create_tcpip_destination") as mk_dest:
        res = sapmap_rfc.execute_local_command(
            node, "whoami", "", _creds())

    delete.assert_not_called()
    mk_dest.assert_not_called()
    # RFCDES scan must not even run.
    gc.assert_not_called()
    assert run.call_count == 1
    assert res == _UNRELATED_ERR
    # Cache intact — operator can still use the dest for a retry.
    assert node._sxpg_dest_cache == "SAPMAP_A4H_CACHED"


def test_cached_dest_success_passes_through_unchanged():
    """Happy path — cached dest works, no delete, no recreate."""
    import sapmap_rfc

    node = _mk_node()
    node._sxpg_dest_cache = "SAPMAP_A4H_CACHED"

    with patch.object(sapmap_rfc, "execute_remote_command",
                      return_value=_OK) as run, \
         patch.object(sapmap_rfc, "_delete_sxpg_destination") as delete, \
         patch.object(sapmap_rfc, "create_tcpip_destination") as mk_dest:
        res = sapmap_rfc.execute_local_command(
            node, "whoami", "", _creds())

    delete.assert_not_called()
    mk_dest.assert_not_called()
    assert run.call_count == 1
    assert res == _OK
    assert node._sxpg_dest_cache == "SAPMAP_A4H_CACHED"


# ------------------------------------------- RFCDES-reused path recovery


def test_rfcdes_reused_own_match_stale_triggers_delete_and_recreate():
    """A SAPMAP_<SID>_* match from the RFCDES scan that comes back with
    PROGRAM_START_ERROR must be deleted, a fresh dest created, and
    retried exactly once. Final result is from the new dest."""
    import sapmap_rfc

    node = _mk_node()
    # No per-node cache — force RFCDES scan path.
    assert not hasattr(node, "_sxpg_dest_cache")

    conn = _FakeConn(rfcdes_rows=[
        "SAPMAP_A4H_20261018202826|T|"
        "PROGRAM=SAPXPG GWHOST=192.168.2.136 GWSERV=3300",
    ])
    ctx = _FakeCtx(conn)

    calls = []
    def fake_exec(_n, dest, *a, **kw):
        calls.append(dest)
        return _STALE_ERR if dest == "SAPMAP_A4H_20261018202826" else _OK

    with patch.object(sapmap_rfc, "_get_connection", return_value=ctx), \
         patch.object(sapmap_rfc, "execute_remote_command",
                      side_effect=fake_exec), \
         patch.object(sapmap_rfc, "_delete_sxpg_destination",
                      return_value=True) as delete, \
         patch.object(sapmap_rfc, "create_tcpip_destination",
                      return_value={"success": True,
                                     "dest_name": "SAPMAP_A4H_NEW",
                                     "message": ""}) as mk_dest, \
         patch.object(sapmap_rfc, "_resolve_gateway_service",
                      return_value="sapgw00"), \
         patch.object(sapmap_rfc, "_sapxpg_dest_host",
                      return_value="192.168.2.136"):
        res = sapmap_rfc.execute_local_command(
            node, "whoami", "", _creds())

    delete.assert_called_once()
    assert delete.call_args.args[1] == "SAPMAP_A4H_20261018202826"
    mk_dest.assert_called_once()
    assert calls == ["SAPMAP_A4H_20261018202826", "SAPMAP_A4H_NEW"]
    assert res == _OK
    assert node._sxpg_dest_cache == "SAPMAP_A4H_NEW"


def test_freshly_created_dest_never_triggers_delete_retry_loop():
    """When the SM59 row is created by THIS very call and the first
    execute_remote_command still comes back with PROGRAM_START_ERROR,
    we must NOT delete-and-recreate — that would be an infinite loop
    on a persistent systemic denial (e.g. SDEST policy refusal). The
    stale-error is surfaced as-is."""
    import sapmap_rfc

    node = _mk_node()

    # Empty RFCDES — forces the create path.
    conn = _FakeConn(rfcdes_rows=[])
    ctx = _FakeCtx(conn)

    with patch.object(sapmap_rfc, "_get_connection", return_value=ctx), \
         patch.object(sapmap_rfc, "execute_remote_command",
                      return_value=_STALE_ERR) as run, \
         patch.object(sapmap_rfc, "_delete_sxpg_destination") as delete, \
         patch.object(sapmap_rfc, "create_tcpip_destination",
                      return_value={"success": True,
                                     "dest_name": "SAPMAP_A4H_FRESH",
                                     "message": ""}) as mk_dest, \
         patch.object(sapmap_rfc, "_resolve_gateway_service",
                      return_value="sapgw00"), \
         patch.object(sapmap_rfc, "_sapxpg_dest_host",
                      return_value="192.168.2.136"):
        res = sapmap_rfc.execute_local_command(
            node, "whoami", "", _creds())

    # Exactly one create and one execute — no loop.
    mk_dest.assert_called_once()
    assert run.call_count == 1
    delete.assert_not_called()
    # Error surfaces as-is so the dispatcher can decide to fall back.
    assert res == _STALE_ERR


def test_rfcdes_reused_non_stale_error_passes_through():
    """A non-PROGRAM_START_ERROR error on the RFCDES-reuse tail must
    NOT delete or recreate — surface it, don't paper over an auth
    denial or a transient network blip."""
    import sapmap_rfc

    node = _mk_node()

    conn = _FakeConn(rfcdes_rows=[
        "SAPMAP_A4H_EXISTING|T|"
        "PROGRAM=SAPXPG GWHOST=192.168.2.136 GWSERV=3300",
    ])
    ctx = _FakeCtx(conn)

    with patch.object(sapmap_rfc, "_get_connection", return_value=ctx), \
         patch.object(sapmap_rfc, "execute_remote_command",
                      return_value=_UNRELATED_ERR) as run, \
         patch.object(sapmap_rfc, "_delete_sxpg_destination") as delete, \
         patch.object(sapmap_rfc, "create_tcpip_destination") as mk_dest:
        res = sapmap_rfc.execute_local_command(
            node, "whoami", "", _creds())

    delete.assert_not_called()
    mk_dest.assert_not_called()
    assert run.call_count == 1
    assert res == _UNRELATED_ERR


def test_rfcdes_reused_success_passes_through():
    """Happy reused path — no delete, no recreate, result passes through."""
    import sapmap_rfc

    node = _mk_node()

    conn = _FakeConn(rfcdes_rows=[
        "SAPMAP_A4H_EXISTING|T|"
        "PROGRAM=SAPXPG GWHOST=192.168.2.136 GWSERV=3300",
    ])
    ctx = _FakeCtx(conn)

    with patch.object(sapmap_rfc, "_get_connection", return_value=ctx), \
         patch.object(sapmap_rfc, "execute_remote_command",
                      return_value=_OK) as run, \
         patch.object(sapmap_rfc, "_delete_sxpg_destination") as delete, \
         patch.object(sapmap_rfc, "create_tcpip_destination") as mk_dest:
        res = sapmap_rfc.execute_local_command(
            node, "whoami", "", _creds())

    delete.assert_not_called()
    mk_dest.assert_not_called()
    assert run.call_count == 1
    assert res == _OK


def test_rfcdes_reused_stale_recreate_fails_surfaces_original_error():
    """When the stale-dest path fires but create_tcpip_destination
    ALSO fails (e.g. gateway SDEST refusal on the fresh create too),
    the original PROGRAM_START_ERROR surfaces so the operator sees
    what actually happened at the wire — not a secondary create
    failure that might mask it."""
    import sapmap_rfc

    node = _mk_node()

    conn = _FakeConn(rfcdes_rows=[
        "SAPMAP_A4H_STALE|T|"
        "PROGRAM=SAPXPG GWHOST=192.168.2.136 GWSERV=3300",
    ])
    ctx = _FakeCtx(conn)

    with patch.object(sapmap_rfc, "_get_connection", return_value=ctx), \
         patch.object(sapmap_rfc, "execute_remote_command",
                      return_value=_STALE_ERR) as run, \
         patch.object(sapmap_rfc, "_delete_sxpg_destination",
                      return_value=True) as delete, \
         patch.object(sapmap_rfc, "create_tcpip_destination",
                      return_value={"success": False,
                                     "dest_name": "",
                                     "message": "SDEST E 017"}), \
         patch.object(sapmap_rfc, "_resolve_gateway_service",
                      return_value="sapgw00"), \
         patch.object(sapmap_rfc, "_sapxpg_dest_host",
                      return_value="192.168.2.136"):
        res = sapmap_rfc.execute_local_command(
            node, "whoami", "", _creds())

    # Delete fired once; execute_remote_command only once (no retry
    # because recreate failed). Original stale error surfaces.
    delete.assert_called_once()
    assert run.call_count == 1
    assert res == _STALE_ERR
