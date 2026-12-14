"""Issue #328 follow-up — File Browser (TargetFS) fallback-chain
short-circuit tests.

A4H bug log showed a single File Browser click on a dead-gateway
system fan out across 12 ls candidates + file-redirect — each
spawning a fresh ``execute_local_command`` recovery pass and
orphaning a new ``SAPMAP_A4H_<timestamp>`` SM59 row per attempt.
The follow-up adds a ``_is_broken_sxpg_gateway(result)`` guard
after every ``exec_fn`` call that abandons the chain the moment the
result's ``error`` contains "PROGRAM_START_ERROR".
"""
from __future__ import annotations

import types
from typing import Callable

import pytest

from modules.postex import sap_target_fs


# A plausible error string as surfaced by execute_local_command after
# the tail recovery concluded the gateway is broken.
_BROKEN = (
    "PROGRAM_START_ERROR — gateway sapxpg binding broken for all "
    "callers (last recovery attempt against 'SAPMAP_TST_FRESH' also "
    "failed). Short-circuited for 60s."
)
_OK_EMPTY = {"success": True, "output": [], "error": ""}


def _mk_target_fs(exec_fn: Callable, os_type="Linux"):
    """Build a TargetFS without triggering its __init__ RFC paths."""
    node = types.SimpleNamespace(
        sid="TST", os_type=os_type, ip="127.0.0.1",
        hostname="localhost", fqdn="",
    )
    fs = sap_target_fs.TargetFS.__new__(sap_target_fs.TargetFS)
    fs.node = node
    fs.creds = None
    fs.exec_fn = exec_fn
    fs.label = "TST"
    fs.os_family = "linux" if os_type.lower() == "linux" else "windows"
    fs._python3_spec = None
    return fs


# --------------------------------------------------------------------------
# _is_broken_sxpg_gateway — unit tests
# --------------------------------------------------------------------------


def test_is_broken_detects_marker():
    assert sap_target_fs._is_broken_sxpg_gateway(
        {"success": False, "error": _BROKEN}) is True


def test_is_broken_ignores_other_errors():
    assert sap_target_fs._is_broken_sxpg_gateway(
        {"error": "AUTHORIZATION_FAILURE"}) is False


def test_is_broken_handles_none_safely():
    assert sap_target_fs._is_broken_sxpg_gateway(None) is False


def test_is_broken_handles_empty_dict():
    assert sap_target_fs._is_broken_sxpg_gateway({}) is False


# --------------------------------------------------------------------------
# _list_dir_linux: first exec returns broken-gateway → STOP
# --------------------------------------------------------------------------


def test_list_dir_linux_first_exec_short_circuits(capsys):
    """When the first ls -la call returns PROGRAM_START_ERROR, the
    retry + shell-wrapped + names + file-redirect fallbacks must NOT
    fire."""
    calls = []

    def _exec(prog, args):
        calls.append((prog, args))
        return {"success": False, "output": [], "error": _BROKEN}

    # Also stub _stat_linux so the file-path short-circuit at the
    # top of _list_dir_linux skips cleanly.
    fs = _mk_target_fs(_exec)

    def _fake_stat(_p):
        return {"ok": True, "exists": True, "is_dir": True, "size": 0}

    fs._stat_linux = _fake_stat

    r = fs._list_dir_linux("/tmp")

    assert r["ok"] is False
    assert "broken" in r["error"].lower() \
        or "PROGRAM_START_ERROR" in r["error"]
    # Exactly ONE exec call — the chain stopped after the first.
    assert len(calls) == 1, \
        f"expected 1 exec, got {len(calls)}: {calls}"


# --------------------------------------------------------------------------
# _list_dir_via_names: short-circuit inside the candidate loop
# --------------------------------------------------------------------------


def test_list_dir_via_names_short_circuits_in_candidate_loop(capsys):
    """The 12-candidate loop in _list_dir_via_names must bail on the
    FIRST PROGRAM_START_ERROR — otherwise one File Browser click
    orphans 12 SM59 rows."""
    calls = []

    def _exec(prog, args):
        calls.append((prog, args))
        return {"success": False, "output": [], "error": _BROKEN}

    fs = _mk_target_fs(_exec)
    result = fs._list_dir_via_names("/tmp")

    assert result is None
    # Chain must stop on the very first candidate, not iterate all 12.
    assert len(calls) == 1


# --------------------------------------------------------------------------
# _list_dir_via_file_redirect_linux: short-circuit at the top
# --------------------------------------------------------------------------


def test_list_dir_via_file_redirect_short_circuits():
    calls = []

    def _exec(prog, args):
        calls.append((prog, args))
        return {"success": False, "output": [], "error": _BROKEN}

    fs = _mk_target_fs(_exec)
    result = fs._list_dir_via_file_redirect_linux("/tmp")

    assert result is None
    # Must not attempt _stat_linux or _download_linux after the first
    # broken-gateway result — a single exec call is all we should see.
    assert len(calls) == 1


# --------------------------------------------------------------------------
# Non-broken error paths unchanged — the chain still runs as before
# --------------------------------------------------------------------------


def test_normal_empty_result_still_cascades_to_next_variant():
    """A benign empty result (not PROGRAM_START_ERROR) must keep
    going — we only short-circuit on the gateway-dead marker."""
    calls = []

    def _exec(prog, args):
        calls.append((prog, args))
        # Empty output, no error — not a broken-gateway signal.
        return _OK_EMPTY

    fs = _mk_target_fs(_exec)
    result = fs._list_dir_via_names("/tmp")

    # None because no candidate produced names, but the loop walked
    # the FULL candidate list (12 entries), not 1.
    assert result is None
    assert len(calls) == 12, \
        f"benign empty must not short-circuit; got {len(calls)} calls"


# --------------------------------------------------------------------------
# Windows twin: _list_dir_windows short-circuit
# --------------------------------------------------------------------------


def test_list_dir_windows_first_dir_short_circuits():
    """Windows _list_dir_windows mirrors the Linux short-circuit —
    PROGRAM_START_ERROR on the first `dir /-C /A` must abandon the
    names-only + file-redirect fallbacks too."""
    calls = []

    def _win_cmd(cmd):
        calls.append(cmd)
        return {"success": False, "output": [], "error": _BROKEN}

    # Build a Windows-flavoured TargetFS and short out the methods
    # the function tries to call before/around our exec stubs.
    fs = _mk_target_fs(lambda *a, **k: _OK_EMPTY, os_type="Windows")
    fs._win_cmd = _win_cmd

    def _fake_stat_windows(_p):
        return {"ok": True, "exists": True, "is_dir": True, "size": 0}

    fs._stat_windows = _fake_stat_windows

    r = fs._list_dir_windows("C:\\tmp")

    assert r["ok"] is False
    assert "broken" in r["error"].lower() \
        or "PROGRAM_START_ERROR" in r["error"]
    # Exactly one _win_cmd call — the dir /-C /A — before bail-out.
    assert len(calls) == 1
