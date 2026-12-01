"""Scripting + MCP parity gaps (feature-surfacing audit, group 4).

Three gaps the audit found:
  * GW SAPXPG --source-ip override (#79/#232) shipped in the standalone CLI,
    GUI and autopwn, but a scripted playbook / MCP agent could not pin
    node.gw_source_ip, so SAProuter/NAT runs hung at P3.
  * The GUI "Add SNC Name" override (node.snc_partnername) had no script
    verb, unlike every sibling metadata override (set_sid/set_type/
    set_snc_identity).
  * The eight #85 lock guardrail verbs had NO _ACTION_LABELS entries, so the
    GUI activity bar flashed the raw action id instead of a label.
"""

import sys
import os
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
import modules  # noqa: F401

_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def map_step():
    from sapmap_script import _map_step
    return _map_step


# ---------------------------------------------------------------------------
# Script verbs
# ---------------------------------------------------------------------------

def test_set_gw_source_ip_verb(map_step):
    method, path, payload, wait = map_step({
        "action": "set_gw_source_ip", "target": "S4H",
        "gw_source_ip": "10.9.9.9",
    })
    assert method == "POST"
    assert path == "/api/node/S4H/set_gw_source_ip"
    assert payload == {"gw_source_ip": "10.9.9.9"}
    assert wait is False


def test_set_gw_source_ip_clear(map_step):
    _, _, payload, _ = map_step({"action": "set_gw_source_ip", "target": "S4H"})
    assert payload == {"gw_source_ip": ""}      # empty clears (auto-detect)


def test_set_snc_name_verb(map_step):
    method, path, payload, wait = map_step({
        "action": "set_snc_name", "target": "S4H",
        "snc_partnername": "p/secude:CN=S4H",
    })
    assert method == "POST"
    assert path == "/api/node/S4H/set_snc_name"
    assert payload == {"snc_partnername": "p/secude:CN=S4H"}
    assert wait is False


def test_new_setters_not_destructive():
    from sapmap_script import DESTRUCTIVE_ACTIONS
    assert "set_gw_source_ip" not in DESTRUCTIVE_ACTIONS
    assert "set_snc_name" not in DESTRUCTIVE_ACTIONS


def test_labels_present():
    from sapmap_script import _ACTION_LABELS
    for verb in ("set_gw_source_ip", "set_snc_name",
                 "lock_host", "unlock_host", "lock_scc", "unlock_scc",
                 "lock_btp_subaccount", "unlock_btp_subaccount",
                 "lock_whitelist_add", "lock_whitelist_remove"):
        assert verb in _ACTION_LABELS, "missing label: " + verb
        assert _ACTION_LABELS[verb] != verb


def test_docstring_advertises_setters():
    import sapmap_script
    doc = sapmap_script.__doc__ or ""
    assert "set_gw_source_ip" in doc
    assert "set_snc_name" in doc


# ---------------------------------------------------------------------------
# MCP (source-level — the mcp SDK is an optional dep)
# ---------------------------------------------------------------------------

def test_mcp_configure_system_has_new_params():
    src = (_ROOT / "modules/mcp/sapmap_mcp_server.py").read_text()
    # signature gained both params
    assert "gw_source_ip: str" in src
    assert "snc_partnername: str" in src
    # and routes them to the backend
    assert "/set_gw_source_ip" in src
    assert "/set_snc_name" in src


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
