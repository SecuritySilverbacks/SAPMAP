"""Issue #328 follow-up — wsRFC "routing via classic CPIC" banner
dedup tests.

The two legacy-fallback banners in ``_get_connection`` (wsrfc_disabled
and the PR 5g default opt-in posture) used to print on every
connection open, flooding the log at ~50 lines/min during a File
Browser session on the A4H box in the bug report. The follow-up adds
``_emit_wsrfc_inactive_once(node, banner_type, message)`` which
rate-limits to once per ``(node, banner_type)`` per TTL window, with
``clear_wsrfc_inactive_notice(node)`` to re-arm on operator toggle.
"""
from __future__ import annotations

import time
import types

import pytest

from modules.discovery import sapmap_rfc


def _mk_node(sid="TST"):
    return types.SimpleNamespace(sid=sid)


def test_first_call_prints(capsys):
    node = _mk_node()
    sapmap_rfc._emit_wsrfc_inactive_once(
        node, "opt_in_default",
        f"[*] {node.sid}: wsRFC endpoint detected but INACTIVE")
    out = capsys.readouterr().out
    assert "wsRFC endpoint detected but INACTIVE" in out


def test_second_call_within_ttl_is_deduped(capsys):
    node = _mk_node()
    msg = "[*] TST: wsRFC endpoint detected but INACTIVE (opt-in required; PR 5g)"
    sapmap_rfc._emit_wsrfc_inactive_once(node, "opt_in_default", msg)
    capsys.readouterr()  # drain
    sapmap_rfc._emit_wsrfc_inactive_once(node, "opt_in_default", msg)
    out = capsys.readouterr().out
    assert msg not in out, "banner must be deduped on the second call"


def test_different_banner_type_still_prints(capsys):
    """An operator who flipped from wsrfc_disabled to opt-in-default
    should see the NEW reason immediately, not wait a TTL."""
    node = _mk_node()
    sapmap_rfc._emit_wsrfc_inactive_once(
        node, "disabled",
        "[*] TST: wsRFC endpoint detected but operator-disabled")
    capsys.readouterr()
    sapmap_rfc._emit_wsrfc_inactive_once(
        node, "opt_in_default",
        "[*] TST: wsRFC endpoint detected but INACTIVE (opt-in required)")
    out = capsys.readouterr().out
    assert "INACTIVE (opt-in required)" in out


def test_ttl_expiry_rearms(capsys, monkeypatch):
    """After ``_WSRFC_INACTIVE_NOTICE_TTL_S`` the same banner reprints."""
    node = _mk_node()
    msg = "[*] TST: wsRFC INACTIVE PR 5g"
    sapmap_rfc._emit_wsrfc_inactive_once(node, "opt_in_default", msg)
    capsys.readouterr()

    # Rewind the stamp by more than the TTL.
    bt, _ts = node._wsrfc_inactive_last_logged
    node._wsrfc_inactive_last_logged = (
        bt, time.time() - sapmap_rfc._WSRFC_INACTIVE_NOTICE_TTL_S - 1)

    sapmap_rfc._emit_wsrfc_inactive_once(node, "opt_in_default", msg)
    out = capsys.readouterr().out
    assert msg in out


def test_clear_wsrfc_inactive_notice_rearms(capsys):
    """Operator toggle (via sapmap_gui REST handler) calls
    ``clear_wsrfc_inactive_notice`` so the next classic-CPIC fallback
    prints again even if TTL hasn't expired."""
    node = _mk_node()
    msg = "[*] TST: wsRFC inactive"
    sapmap_rfc._emit_wsrfc_inactive_once(node, "opt_in_default", msg)
    capsys.readouterr()

    sapmap_rfc.clear_wsrfc_inactive_notice(node)
    assert not hasattr(node, "_wsrfc_inactive_last_logged")

    sapmap_rfc._emit_wsrfc_inactive_once(node, "opt_in_default", msg)
    out = capsys.readouterr().out
    assert msg in out


def test_per_node_isolation(capsys):
    """Two different SAPNode instances dedup independently — a banner
    from node A does not suppress the first print on node B."""
    a = _mk_node("AAA")
    b = _mk_node("BBB")
    msg_a = "[*] AAA: wsRFC inactive"
    msg_b = "[*] BBB: wsRFC inactive"
    sapmap_rfc._emit_wsrfc_inactive_once(a, "opt_in_default", msg_a)
    sapmap_rfc._emit_wsrfc_inactive_once(b, "opt_in_default", msg_b)
    out = capsys.readouterr().out
    assert msg_a in out
    assert msg_b in out


def test_dedup_survives_many_calls_in_tight_loop(capsys):
    """Simulate a File Browser click's 12+ exec_fn calls — only the
    first banner should hit stdout."""
    node = _mk_node()
    msg = "[*] TST: wsRFC inactive banner"
    for _ in range(50):
        sapmap_rfc._emit_wsrfc_inactive_once(node, "opt_in_default", msg)
    out = capsys.readouterr().out
    assert out.count(msg) == 1, \
        f"expected exactly 1 banner across 50 calls, got {out.count(msg)}"
