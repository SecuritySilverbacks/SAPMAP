#!/usr/bin/env python3
"""The CVE-2020-6207 MS steer from #398 registered a rogue DIAG app server and
then returned, letting the registration socket close — so the Message Server
reaped the evil-twin ~10 s later (NIECONN_BROKEN in DEV_MS) and it vanished
from SMMS before any victim could pick it from Server Selection.

The fix holds the registration open for the life of the capture: the steer
forwards a ``stop_event`` to ``betrusted`` (which then keeps the MS TCP
connection open in its hold-alive loop), runs it on a listener-owned thread,
and tears it down — dropping the connection so the MS deregisters the AS —
when the capture listener is stopped.

These tests pin:
- ``steer_clients_via_ms`` forwards ``stop_event`` (and ``diag_port``) to betrusted;
- the listener owns + tears down the steer hold (``stop_steer`` / ``stop``);
- the capture summary reports the ``steering`` flag;
- the GUI steer route holds on a listener thread and the stop route drops it.
"""
from __future__ import annotations

import re
import threading
from pathlib import Path

import sap_ms_betrusted as betr
import sap_ms_logon_capture as lc
import sapmap_gui as gui

HERE = Path(__file__).resolve().parent
GUI_SRC = (HERE.parent / "modules" / "core" / "sapmap_gui.py").read_text()


# ---------------------------------------------------------------------------
# steer_clients_via_ms forwards the hold handle
# ---------------------------------------------------------------------------

def test_steer_forwards_stop_event_to_betrusted(monkeypatch):
    seen = {}

    def fake_betrusted(host, port, attacker_ip, **kwargs):
        seen["args"] = (host, port, attacker_ip)
        seen["kwargs"] = kwargs
        return {"success": True}

    monkeypatch.setattr(betr, "betrusted", fake_betrusted)
    ev = threading.Event()
    res = lc.steer_clients_via_ms("10.0.0.1", 3901, "10.0.0.2",
                                  attacker_port=3299, confirm=True,
                                  target_sid="S4H", stop_event=ev)
    assert res["ok"] is True and res["steered"] is True
    assert seen["args"] == ("10.0.0.1", 3901, "10.0.0.2")
    # the hold handle and the capture-listener port reach betrusted
    assert seen["kwargs"].get("stop_event") is ev
    assert seen["kwargs"].get("diag_port") == 3299


def test_steer_still_confirm_gated_with_stop_event():
    """A stop_event must not bypass the confirm gate."""
    ev = threading.Event()
    res = lc.steer_clients_via_ms("10.0.0.1", 3901, "10.0.0.2",
                                  attacker_port=3299, stop_event=ev)
    assert res["ok"] is False and res["steered"] is False
    assert "confirm" in res["error"].lower()


# ---------------------------------------------------------------------------
# the listener owns + tears down the steer hold
# ---------------------------------------------------------------------------

def test_stop_steer_sets_event_and_clears_handles():
    lst = lc.DiagLogonCaptureListener(bind_port=0)  # constructed, not started
    ev = threading.Event()
    lst._steer_stop = ev
    lst.steering = True
    lst.stop_steer()
    assert ev.is_set()
    assert lst._steer_stop is None
    assert lst._steer_thread is None
    assert lst.steering is False


def test_stop_steer_is_a_noop_when_not_steering():
    lst = lc.DiagLogonCaptureListener(bind_port=0)
    lst.stop_steer()  # must not raise
    assert lst.steering is False


def test_listener_stop_tears_down_the_steer_hold():
    """Stopping the capture must drop the registration (set the hold event)
    so the MS deregisters the rogue AS."""
    lst = lc.DiagLogonCaptureListener(bind_port=0)
    ev = threading.Event()
    lst._steer_stop = ev
    lst.steering = True
    lst.stop()  # not started, but must still tear the steer down
    assert ev.is_set()
    assert lst.steering is False


# ---------------------------------------------------------------------------
# the capture summary exposes the steering flag
# ---------------------------------------------------------------------------

def test_summary_reports_steering_true():
    lst = lc.DiagLogonCaptureListener(bind_port=0)
    lst.steering = True
    s = gui._ms_logon_capture_summary(lst)
    assert s["steering"] is True


def test_summary_none_has_steering_false():
    assert gui._ms_logon_capture_summary(None)["steering"] is False


# ---------------------------------------------------------------------------
# GUI route wiring (source-level)
# ---------------------------------------------------------------------------

def test_steer_route_holds_on_a_listener_owned_thread():
    # anchor the end on the final return's unique marker so the non-greedy
    # match spans the whole route body, not just the early not-found guard
    m = re.search(r'def node_ms_logon_steer\(sid\):.*?"holding": True',
                  GUI_SRC, re.S)
    assert m, "node_ms_logon_steer route not found"
    body = m.group(0)
    # a hold event is created, stored on the listener, and forwarded
    assert "hold = threading.Event()" in body
    assert "lst._steer_stop = hold" in body
    assert "stop_event=hold" in body
    # held on a listener-owned thread, not a fire-and-forget _bg task
    assert "lst._steer_thread = t" in body
    # re-steer first tears down any prior hold (no stacked registrations)
    assert "lst.stop_steer()" in body


def test_stop_route_reports_steer_teardown():
    m = re.search(
        r"def node_ms_logon_capture_stop\(sid\):.*?return json\.dumps\(summ\)",
        GUI_SRC, re.S)
    assert m, "node_ms_logon_capture_stop route not found"
    body = m.group(0)
    assert "was_steering" in body
    assert "steer_stopped" in body
