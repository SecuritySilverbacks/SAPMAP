#!/usr/bin/env python3
"""Regression: the "DIAG Logon Capture Status" ctx-menu action from PR #398's
CVE-2020-6207 DIAG logon capture was a silent no-op.

The backend GET route ``node_ms_logon_capture_status`` returned JSON without
printing anything, and the GUI ``ms_logon_capture_status`` case fired the GET
and discarded the response — so clicking "DIAG Logon Capture Status" produced
no visible feedback in the terminal OR the GUI.  (Sibling start / stop / steer
actions all print, so Status looked uniquely broken.)

This is the exact no-op the menu-consistency pass fixed for the ASCS_GW
capture-status action; this PR applies the same fix to the DIAG sibling:

* backend — the status route now emits a terminal line (listening + bind +
  relay target + counts, or a "no listener" hint), mirroring start / stop.
* frontend — the case now captures the GET response and shows a toast with
  the listener state and counts.

The captured password must still never appear in either surface (it lands on
the node credential list via ``track_captured_credential``); that invariant is
pinned in ``test_ms_logon_capture.py`` and re-checked here at the UI layer.
"""
from __future__ import annotations

import re
from pathlib import Path

import sapmap_gui
import sapmap_html

HERE = Path(__file__).resolve().parent
GUI_SRC = (HERE.parent / "modules" / "core" / "sapmap_gui.py").read_text()
HTML = sapmap_html.get_html()


# ---------------------------------------------------------------------------
# backend: the status route must print, like start / stop do
# ---------------------------------------------------------------------------

def _status_route_src() -> str:
    m = re.search(
        r"def node_ms_logon_capture_status\(sid\):.*?return json\.dumps\(summ\)",
        GUI_SRC, re.S)
    assert m, "node_ms_logon_capture_status route not found in sapmap_gui.py"
    return m.group(0)


def test_status_route_emits_terminal_line():
    body = _status_route_src()
    assert "print(" in body, (
        "the DIAG logon capture status route must print a status line to "
        "stdout — it was a silent no-op before this fix")
    # both branches present: the listening summary and the not-running hint
    assert "DIAG logon capture status" in body
    assert "no listener running" in body
    assert "Arm DIAG Logon Capture" in body


def test_status_route_surfaces_counts_not_the_bare_summary_dump():
    """The old route body was a one-liner that just json.dumps'd the summary.
    The fixed route computes `summ` first and prints counts off it."""
    body = _status_route_src()
    assert "summ = _ms_logon_capture_summary(" in body
    assert "summ['captured_logons']" in body
    assert "summ['raw_captures']" in body


# ---------------------------------------------------------------------------
# frontend: the case must consume the GET response and toast, not discard it
# ---------------------------------------------------------------------------

def _status_case_block() -> str:
    idx = HTML.find("case 'ms_logon_capture_status': {")
    assert idx != -1, (
        "ms_logon_capture_status case must be a block that consumes the GET "
        "response (was a discarding one-liner)")
    # end at the next case so the window does not bleed into a sibling action
    end = HTML.find("case '", idx + 10)
    assert end != -1
    return HTML[idx:end]


def test_frontend_case_captures_and_toasts_the_response():
    block = _status_case_block()
    assert "await api('GET'" in block
    assert "showToast(" in block, "status case must surface a toast"
    # counts rendered in the toast
    assert "captured_logons" in block
    assert "raw frame(s)" in block
    # both the listening and the not-running toast variants
    assert "listening on" in block
    assert "no listener running" in block


def test_frontend_old_discarding_oneliner_is_gone():
    """Guard against regressing to the fire-and-discard form."""
    assert ("await api('GET',  `node/${sid}/ms_logon_capture_status`); break;"
            not in HTML), (
        "the old discarding one-liner for ms_logon_capture_status is back")


def test_frontend_status_toast_does_not_echo_a_password_field():
    """The capture summary carries no password, so the toast can only render
    counts + bind + upstream; make sure nobody wires a password field into it."""
    block = _status_case_block()
    assert "password" not in block.lower(), (
        "the status toast must not reference a captured password")


# ---------------------------------------------------------------------------
# read-only classification of #398's POST routes (pre-existing gap folded in)
# ---------------------------------------------------------------------------
# #398 added three POST routes but never classified them for --read-only mode,
# so test_route_classification_310 (every POST/DELETE in exactly one set) was
# red.  Classify them to mirror the ASCS_GW sibling: the capture listener
# start/stop are local/relay reads → READ_ONLY_SAFE; the MS steer is the
# rogue-app-server registration (mutates the Message Server) → WRITE_ROUTES.

def test_ms_logon_capture_start_stop_are_read_only_safe():
    assert "/api/node/<sid>/ms_logon_capture_start" in sapmap_gui.READ_ONLY_SAFE
    assert "/api/node/<sid>/ms_logon_capture_stop" in sapmap_gui.READ_ONLY_SAFE
    # …and NOT also in WRITE_ROUTES (the 310 test requires exactly one set)
    assert "/api/node/<sid>/ms_logon_capture_start" not in sapmap_gui.WRITE_ROUTES
    assert "/api/node/<sid>/ms_logon_capture_stop" not in sapmap_gui.WRITE_ROUTES


def test_ms_logon_steer_is_a_write_route():
    assert "/api/node/<sid>/ms_logon_steer" in sapmap_gui.WRITE_ROUTES
    assert "/api/node/<sid>/ms_logon_steer" not in sapmap_gui.READ_ONLY_SAFE
