#!/usr/bin/env python3
"""The DIAG logon-capture listener must bind the port a SAP GUI actually dials.

#398 defaulted the listener to 3299, but when a GUI picks the rogue AS from
Server Selection the Message Server hands back the server's instance dispatcher
service (sapdp00 = 3200 for instance 00), and sap_ms_betrusted advertises the
DIAG logon address as attacker_ip:3200 — neither honours an arbitrary port.
So the GUI dialed 192.168.2.195:3200 while the listener sat on 3299 and got
'Connection refused' (NiPConnect2 … Error No 61, observed live).

Fix: the listener (and the GUI arm route) default to 3200 — the DIAG
dispatcher port of the instance-00 rogue AS the steer registers.
"""
from __future__ import annotations

import re
from pathlib import Path

import sap_ms_logon_capture as lc

HERE = Path(__file__).resolve().parent
GUI_SRC = (HERE.parent / "modules" / "core" / "sapmap_gui.py").read_text()
BETR_SRC = (HERE.parent / "modules" / "exploitation" / "sap_ms_betrusted.py").read_text()

# The DIAG dispatcher port for instance 00 (sapdp00) — what the GUI dials.
DIAG_DISPATCHER_PORT_INST00 = 3200


def test_listener_default_binds_the_diag_dispatcher_port():
    # construct without start() so no socket is bound
    lst = lc.DiagLogonCaptureListener()
    assert lst.bind_port == DIAG_DISPATCHER_PORT_INST00


def test_listener_default_is_not_the_old_3299():
    assert lc.DiagLogonCaptureListener().bind_port != 3299


def test_gui_arm_route_defaults_to_3200():
    # the arm route's bind_port default must be 3200, not the old 3299
    assert 'data.get("bind_port") or 3200' in GUI_SRC
    assert 'data.get("bind_port") or 3299' not in GUI_SRC


def test_cli_default_port_is_3200():
    m = re.search(r'add_argument\("--port",\s*type=int,\s*default=(\d+)',
                  lc.__file__ and Path(lc.__file__).read_text())
    assert m, "--port argument not found in sap_ms_logon_capture __main__"
    assert int(m.group(1)) == DIAG_DISPATCHER_PORT_INST00


def test_listener_port_matches_betrusted_advertised_diag_port():
    """Invariant: the port we LISTEN on must equal the DIAG port
    sap_ms_betrusted ADVERTISES to the MS (MS_SET_LOGON DIAG tuple), or the
    GUI connects somewhere we aren't.  If someone changes one, this fails."""
    m = re.search(r'\("diag",\s*(\d+),\s*"DIAG"', BETR_SRC)
    assert m, "MS_SET_LOGON DIAG tuple not found in sap_ms_betrusted"
    advertised = int(m.group(1))
    assert lc.DiagLogonCaptureListener().bind_port == advertised
