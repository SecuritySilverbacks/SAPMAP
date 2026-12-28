#!/usr/bin/env python3
"""GUI wiring for the CVE-2026-58240 ASCS_GW capture listener.

Covers the sapmap_gui helpers that stand up / tear down the
AscsGwCaptureListener (``_ascs_gw_start_capture`` / ``_ascs_gw_capture_summary``
/ the registry) and the two SAPMAPState sinks the listener feeds
(``track_captured_ticket`` / ``track_captured_credential``).

Security-critical invariant: the capture summary NEVER echoes a replayable
secret — not the MYSAPSSO2 cookie, not a captured password, not raw hash
material.  Those surface only in the tickets panel / node credential list.
"""
from __future__ import annotations

import json

import pytest

import sapmap_gui as gui
from sapmap_models import SAPMAPState, SAPNode, Credentials, ForgedTicket


# ---------------------------------------------------------------------------
# listener registry + summary
# ---------------------------------------------------------------------------

def test_ascs_gw_start_capture_registers_and_stops():
    sid = "CAPTEST1"
    lst, started, err = gui._ascs_gw_start_capture(sid, 0, state=None)
    try:
        assert err == ""
        assert lst is not None and started is True
        # a second call for the same sid+port reuses the live listener
        lst2, started2, _ = gui._ascs_gw_start_capture(sid, lst.bind_port,
                                                        state=None)
        assert lst2 is lst and started2 is False
        assert gui._ascs_gw_listener_get(sid) is lst
    finally:
        popped = gui._ascs_gw_listener_pop(sid)
        if popped is not None:
            try: popped.stop()
            except Exception: pass
    assert gui._ascs_gw_listener_get(sid) is None


def test_capture_summary_none_is_not_listening():
    s = gui._ascs_gw_capture_summary(None)
    assert s["listening"] is False
    assert s["captured_tickets"] == 0
    assert s["captured_credentials"] == 0


def test_capture_summary_omits_replayable_secrets():
    """A summary of a listener that has caught a ticket + a password logon
    must expose counts and non-secret metadata only — never the cookie,
    password, or raw hash."""
    sid = "CAPTEST2"
    lst, _, err = gui._ascs_gw_start_capture(sid, 0, state=None)
    assert err == "" and lst is not None
    try:
        tkt = ForgedTicket(user="VICTIM", client="001", sid="S4H",
                           cookie_b64="AJAX-SECRET-COOKIE-DO-NOT-LEAK",
                           validity_min=480)
        lst.captured_tickets.append(tkt)
        lst.captured_credentials.append(
            Credentials(username="BWREMOTE", password="hunter2-SECRET",
                        client="001"))
        lst.captured_hashes.append(
            {"user": "DDIC", "hash_type": "iSSHA-1",
             "hashcat_mode": 10300, "peer": "10.0.0.9",
             "loot": "/loot/x.hash", "hash": "SECRET-HASH-MATERIAL"})
        s = gui._ascs_gw_capture_summary(lst)
        blob = json.dumps(s)
        assert s["listening"] is True
        assert s["captured_tickets"] == 1
        assert s["captured_credentials"] == 1
        assert s["captured_hashes"] == 1
        # non-secret metadata is fine…
        assert any(t["user"] == "VICTIM" for t in s["tickets"])
        assert any(c["user"] == "BWREMOTE" for c in s["credentials"])
        # …but no replayable secret may appear anywhere in the summary
        assert "AJAX-SECRET-COOKIE-DO-NOT-LEAK" not in blob
        assert "hunter2-SECRET" not in blob
        assert "SECRET-HASH-MATERIAL" not in blob
    finally:
        gui._ascs_gw_listener_pop(sid)
        try: lst.stop()
        except Exception: pass


# ---------------------------------------------------------------------------
# SAPMAPState sinks
# ---------------------------------------------------------------------------

def test_track_captured_ticket_lands_on_both_tiers_without_pwning():
    state = SAPMAPState()
    node = SAPNode(sid="S4H", hostname="h", ip="10.0.0.5", system_type="ABAP")
    state.nodes["S4H"] = node
    tkt = ForgedTicket(user="AUDITOR", client="001", sid="S4H",
                       cookie_b64="x", validity_min=480)
    state.track_captured_ticket(tkt)
    assert tkt in state.forged_tickets
    assert tkt in node.forged_tickets
    assert node.pwned is False   # capture != key compromise


def test_track_captured_credential_attaches_and_dedupes():
    state = SAPMAPState()
    node = SAPNode(sid="S4H", hostname="h", ip="10.0.0.5", system_type="ABAP")
    state.nodes["S4H"] = node
    c1 = Credentials(username="BWREMOTE", password="p1", client="001")
    c2 = Credentials(username="BWREMOTE", password="p2", client="001")
    state.track_captured_credential(c1, sid="S4H", source="ascs_gw")
    state.track_captured_credential(c2, sid="S4H", source="ascs_gw")
    users = [c.username for c in node.credentials]
    assert users.count("BWREMOTE") == 1   # de-duped on (username, kind)
    assert node.pwned is False
