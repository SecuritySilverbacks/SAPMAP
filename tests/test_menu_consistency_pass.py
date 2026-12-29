#!/usr/bin/env python3
"""Context-menu consistency / readability pass (operator feedback 2026-12-29).

Pins the SAP-node context-menu cleanups so they can't silently regress:

  1. "ASCS_GW Capture Status" surfaces its result — the backend route PRINTS a
     status line (like capture_start/stop) and the GUI ctxAction case shows a
     toast instead of discarding the GET response (it used to look like a no-op).
  2. "Propagate Transport across TMS Domain" is no longer force-coloured orange
     (the inline colour also defeated the .ctx-item.disabled grey).
  3. "Set GW Source IP (SAProuter/NAT)" moved from the Exploitation flyout to
     the Settings flyout (keeps data-action / write-op / title so its WRITE
     route + --read-only gate are unchanged).
  4. Every Settings item carries the gear glyph ⚙ (&#9881;) EXCEPT the
     Enable / Disable-wsRFC pair, which keep their distinct on/off icons.
  5. Scanning submenu: every scan + vuln/CVE "Check" item uses the one
     right-pointing magnifying glass 🔎 (&#128270;); the RFC/network probes
     keep 📡 (&#128225;), the hardening-posture + LPE checks keep 🔒/🔓
     (&#128274;/&#128275;), and Check Default Accounts keeps ⚠ (&#9888;).
  6. "Reverse Shell" uses a terminal glyph 🖥️ (&#128421;), distinct from the
     OS Command Terminal's 💻 (&#128187;).
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

import sapmap_html

REPO_ROOT = Path(__file__).resolve().parents[1]

# Icon HTML-entity codepoints referenced below.
GEAR = "&#9881;"            # ⚙
GLASS_R = "&#128270;"       # 🔎  right-pointing magnifying glass
GLASS_L = "&#128269;"       # 🔍  left-pointing magnifying glass
ANTENNA = "&#128225;"       # 📡
LOCK = "&#128274;"          # 🔒
LOCK_OPEN = "&#128275;"     # 🔓
WARN = "&#9888;"            # ⚠
NO_ENTRY = "&#9940;"        # ⛔
MONITOR = "&#128421;"       # 🖥️ desktop computer / terminal
LAPTOP = "&#128187;"        # 💻 OS Command Terminal


@pytest.fixture(scope="module")
def html() -> str:
    return sapmap_html.get_html()


@pytest.fixture(scope="module")
def gui_src() -> str:
    return (REPO_ROOT / "modules" / "core" / "sapmap_gui.py").read_text(
        encoding="utf-8")


def _icon_for(html: str, action: str) -> str:
    """The first ``&#NNN;`` icon entity rendered for a ctx-item data-action."""
    m = re.search(
        r'data-action="' + re.escape(action) + r'"[^>]*>\s*(&#\d+;)',
        html)
    assert m, f"menu item data-action={action!r} / its icon not found"
    return m.group(1)


def _region(html: str, start_marker: str, end_marker: str) -> str:
    i = html.find(start_marker)
    assert i != -1, f"start marker not found: {start_marker!r}"
    j = html.find(end_marker, i + len(start_marker))
    assert j != -1, f"end marker not found: {end_marker!r}"
    return html[i:j]


def _exploitation_flyout(html: str) -> str:
    return _region(html, "&#9876; Exploitation", "Cloud Connector submenu")


def _settings_flyout(html: str) -> str:
    return _region(html, "<!-- Settings submenu -->",
                   'data-action="delete_system"')


def _scanning_flyout(html: str) -> str:
    # First Scanning submenu == the SAP-node menu's (the SCC menu's comes later).
    return _region(html, "<!-- Scanning submenu -->", "<!-- Exploitation submenu -->")


# ---------------------------------------------------------------------------
# 1. ASCS_GW Capture Status now produces output
# ---------------------------------------------------------------------------

def test_capture_status_backend_prints(gui_src: str):
    """The status route must emit a stdout line like capture_start/stop."""
    idx = gui_src.find("def node_cve_2026_58240_capture_status(sid):")
    assert idx != -1, "capture_status route handler not found"
    body = gui_src[idx:gui_src.find("@app.route(", idx + 1)]
    assert "print(" in body, "capture_status must print a status line"
    assert "ASCS_GW capture status" in body


def test_capture_status_frontend_surfaces_result(html: str):
    """The ctxAction case must consume the GET and toast it (not discard)."""
    m = re.search(
        r"case 'exploit_cve_58240_capture_status':\s*\{(.*?)\n\s*\}",
        html, re.DOTALL)
    assert m, "capture_status ctxAction case (block form) not found"
    block = m.group(1)
    assert "cve_2026_58240_capture_status" in block
    assert "showToast(" in block, "status result must be surfaced via showToast"
    # The old no-op form fired the GET and immediately `break`d with no handling.
    assert "const cs" in block or "cs." in block, \
        "the GET response must be captured into a variable, not discarded"


# ---------------------------------------------------------------------------
# 2. Propagate Transport is no longer forced orange
# ---------------------------------------------------------------------------

def test_tms_propagate_has_no_inline_colour(html: str):
    m = re.search(r'<div class="ctx-item"[^>]*data-action="tms_propagate"[^>]*>',
                  html)
    assert m, "tms_propagate menu item not found"
    assert "style=" not in m.group(0), \
        "tms_propagate must not carry an inline style/colour (defeats .disabled grey)"


# ---------------------------------------------------------------------------
# 3. Set GW Source IP moved to Settings
# ---------------------------------------------------------------------------

def test_set_gw_source_ip_is_in_settings_not_exploitation(html: str):
    assert 'data-action="set_gw_source_ip"' in _settings_flyout(html), \
        "Set GW Source IP must live in the Settings flyout"
    assert 'data-action="set_gw_source_ip"' not in _exploitation_flyout(html), \
        "Set GW Source IP must no longer be in the Exploitation flyout"


def test_set_gw_source_ip_keeps_writeop_and_action(html: str):
    """Moving it must NOT change its route-gating contract: still write-op,
    same data-action, title preserved."""
    assert 'write-op ctx-item" data-action="set_gw_source_ip"' in html
    assert "F_SAP_INIT ncpic_lu" in html  # title text preserved


def test_set_gw_source_ip_appears_once(html: str):
    assert html.count('data-action="set_gw_source_ip"') == 1


# ---------------------------------------------------------------------------
# 4. Settings submenu — gears everywhere except the wsRFC on/off pair
# ---------------------------------------------------------------------------

_SETTINGS_GEAR_ACTIONS = [
    "set_type", "set_sid", "edit_clients", "set_db_type", "set_os_type",
    "set_instance_nr", "set_saprouter", "set_gw_source_ip", "set_snc_name",
    "use_pse_as_snc", "set_telnet_override", "set_wsrfc_override",
    "trust_wsrfc_cert",
]


@pytest.mark.parametrize("action", _SETTINGS_GEAR_ACTIONS)
def test_settings_items_are_gears(html: str, action: str):
    settings = _settings_flyout(html)
    assert _icon_for(settings, action) == GEAR, \
        f"Settings item {action!r} should use the gear glyph"


def test_settings_wsrfc_pair_stays_distinct(html: str):
    settings = _settings_flyout(html)
    assert _icon_for(settings, "enable_wsrfc") == ANTENNA
    assert _icon_for(settings, "disable_wsrfc") == NO_ENTRY


# ---------------------------------------------------------------------------
# 5. Scanning submenu icon taxonomy
# ---------------------------------------------------------------------------

# Every scan + vuln/CVE "Check" item: the one right-pointing magnifying glass.
_SCAN_GLASS_ACTIONS = [
    "standard_scan", "standard_scan_all_ports", "enum_webservices",
    "check_gw", "check_ms", "check_cve_58240", "check_cve_31324",
    "check_cve_42884", "check_cve_6287", "check_cve_22536",
    "check_router_info", "check_ms_info_leak", "scan_logon_banners",
    "router_scan",
]


@pytest.mark.parametrize("action", _SCAN_GLASS_ACTIONS)
def test_scan_check_items_use_one_glass(html: str, action: str):
    scanning = _scanning_flyout(html)
    assert _icon_for(scanning, action) == GLASS_R, \
        f"{action!r} should use the uniform right-pointing 🔎"


def test_no_left_glass_left_in_scanning(html: str):
    """The left/right mix is gone — no left-pointing glass remains."""
    assert GLASS_L not in _scanning_flyout(html)


def test_scanning_category_icons_preserved(html: str):
    scanning = _scanning_flyout(html)
    # RFC / network / topology probes keep the antenna.
    for a in ("rfc_system_info", "discover_app_servers", "check_wsrfc",
              "retrieve_rfcs", "read_java_destinations", "tms_discover"):
        assert _icon_for(scanning, a) == ANTENNA, f"{a!r} should stay 📡"
    # Hardening-posture + LPE checks keep lock / open-lock.
    assert _icon_for(scanning, "check_snc") == LOCK
    assert _icon_for(scanning, "check_tls_posture") == LOCK
    assert _icon_for(scanning, "check_windows_lpe") == LOCK
    assert _icon_for(scanning, "check_linux_lpe") == LOCK_OPEN
    # Default-account probe keeps the lockout-risk warning.
    assert _icon_for(scanning, "default_creds") == WARN


# ---------------------------------------------------------------------------
# 6. Reverse Shell terminal glyph
# ---------------------------------------------------------------------------

def test_reverse_shell_uses_terminal_glyph(html: str):
    assert _icon_for(html, "reverse_shell") == MONITOR
    # ...and stays visually distinct from the OS Command Terminal item.
    assert _icon_for(html, "os_terminal") == LAPTOP
