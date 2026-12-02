#!/usr/bin/env python3
"""Surfacing coverage for CVE-2025-42884 across the scripting engine, the
MCP server, and the docs — the interfaces a new exploit must reach besides
the GUI (the feature-surfacing checklist).

Scripting is tested through the real `_map_step` translator; MCP is tested at
source level (the `mcp` SDK is an optional dependency, mirroring
test_scripting_mcp_parity.py).
"""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modules  # noqa: F401  — registers modules/* subdir paths

from sapmap_script import _map_step, _ACTION_LABELS, DESTRUCTIVE_ACTIONS

_ROOT = Path(__file__).resolve().parent.parent


def _step(action, **kw):
    s = {"action": action}
    s.update(kw)
    return s


# --- Scripting engine -----------------------------------------------------

def test_check_cve_42884_verb_maps_to_check_route():
    method, path, body, wait = _map_step(_step("check_cve_42884", target="SJJ"))
    assert method == "POST"
    assert path == "/api/node/SJJ/check_cve_2025_42884"
    assert body == {}
    assert wait is True


def test_check_all_cve_42884_sweep_verb():
    method, path, body, _ = _map_step(_step("check_all_cve_42884"))
    assert method == "POST"
    assert path == "/api/actions/check_all_cve_42884"
    assert body == {}


def test_exploit_cve_42884_defaults_to_dropshell():
    method, path, body, _ = _map_step(_step("exploit_cve_42884", target="SJJ"))
    assert method == "POST"
    assert path == "/api/node/SJJ/exploit_cve_2025_42884"
    assert body == {"mode": "dropshell"}


def test_exploit_cve_42884_command_requires_a_command():
    with pytest.raises(ValueError):
        _map_step(_step("exploit_cve_42884", target="SJJ", mode="command"))


def test_exploit_cve_42884_command_carries_listener():
    _, _, body, _ = _map_step(_step(
        "exploit_cve_42884", target="SJJ", mode="command",
        command="whoami", listener_host="10.0.0.5", listener_port=1099))
    assert body["mode"] == "command"
    assert body["command"] == "whoami"
    assert body["listener_host"] == "10.0.0.5"
    assert body["listener_port"] == 1099


def test_exploit_cve_42884_is_confirm_gated_but_check_is_not():
    assert "exploit_cve_42884" in DESTRUCTIVE_ACTIONS
    assert "check_cve_42884" not in DESTRUCTIVE_ACTIONS


def test_42884_action_labels_present():
    assert _ACTION_LABELS["check_cve_42884"] == "Checking CVE-2025-42884"
    assert _ACTION_LABELS["exploit_cve_42884"] == "Exploiting CVE-2025-42884"


def test_42884_verbs_in_docstring():
    src = (_ROOT / "modules/automation/sapmap_script.py").read_text()
    # the module docstring lists supported verbs — both must appear
    head = src[:src.index("def ")]
    assert "check_cve_42884" in head
    assert "exploit_cve_42884" in head


# --- MCP server (source level) --------------------------------------------

def test_mcp_check_vulnerability_covers_42884():
    src = (_ROOT / "modules/mcp/sapmap_mcp_server.py").read_text()
    assert '"cve_2025_42884": f"/api/node/{sid}/check_cve_2025_42884"' in src
    assert '"all_cve_42884": "/api/actions/check_all_cve_42884"' in src


def test_mcp_exploit_has_42884_action():
    src = (_ROOT / "modules/mcp/sapmap_mcp_server.py").read_text()
    assert 'action == "exploit_cve_42884"' in src
    assert "/api/node/{sid}/exploit_cve_2025_42884" in src


# --- Docs -----------------------------------------------------------------

def test_claude_md_lists_42884_module():
    src = (_ROOT / "CLAUDE.md").read_text()
    assert "sap_cve_2025_42884.py" in src
