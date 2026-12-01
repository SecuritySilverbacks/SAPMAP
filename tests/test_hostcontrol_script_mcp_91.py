"""Scripting + MCP + README surfacing for SAP(Host)Control lock/unlock (#91).

A Host Agent's only mutating operator action is lock/unlock, exposed from
the GUI/API (/api/hostcontrol/<host>/lock|unlock) but not from the scripting
engine or MCP — because HostControl hosts live outside state.nodes, so the
lock_host (/api/node/<sid>) and lock_scc (/api/scc/<host>) verbs can't reach
them. This adds dedicated lock_hostcontrol / unlock_hostcontrol surfaces and
a README prose entry for the system type.
"""

import ast
import sys
import os
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
import modules  # noqa: F401  (registers subpackage paths)


_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Scripting engine
# ---------------------------------------------------------------------------

@pytest.fixture
def map_step():
    from sapmap_script import _map_step
    return _map_step


def test_script_lock_hostcontrol_maps_to_route(map_step):
    method, path, payload, wait = map_step({
        "action": "lock_hostcontrol", "target": "10.0.0.1",
        "reason": "customer PRD host — out of scope", "by": "op1",
    })
    assert method == "POST"
    assert path == "/api/hostcontrol/10.0.0.1/lock"
    assert payload == {"reason": "customer PRD host — out of scope",
                       "by": "op1"}
    assert wait is True


def test_script_unlock_hostcontrol_maps_to_route(map_step):
    method, path, payload, _ = map_step({
        "action": "unlock_hostcontrol", "target": "10.0.0.1",
        "reason": "cleared by lead", "by": "op2",
    })
    assert method == "POST"
    assert path == "/api/hostcontrol/10.0.0.1/unlock"
    assert payload["reason"] == "cleared by lead"


def test_script_labels_present():
    from sapmap_script import _ACTION_LABELS
    assert "lock_hostcontrol" in _ACTION_LABELS
    assert "unlock_hostcontrol" in _ACTION_LABELS
    assert _ACTION_LABELS["lock_hostcontrol"] != "lock_hostcontrol"


def test_script_lock_not_destructive():
    # Lock/unlock are guardrail ops, gated like the other lock verbs — not
    # in DESTRUCTIVE_ACTIONS (they open no socket against a target).
    from sapmap_script import DESTRUCTIVE_ACTIONS
    assert "lock_hostcontrol" not in DESTRUCTIVE_ACTIONS
    assert "unlock_hostcontrol" not in DESTRUCTIVE_ACTIONS


def test_script_docstring_advertises_verbs():
    import sapmap_script
    doc = sapmap_script.__doc__ or ""
    assert "lock_hostcontrol" in doc
    assert "unlock_hostcontrol" in doc


# ---------------------------------------------------------------------------
# MCP server (AST — the mcp SDK is an optional dep, not installed in CI)
# ---------------------------------------------------------------------------

def _mcp_tool_names() -> set:
    src = (_ROOT / "modules/mcp/sapmap_mcp_server.py").read_text()
    tree = ast.parse(src)
    names = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            # @mcp.tool() -> ast.Call(func=ast.Attribute(attr="tool"))
            if (isinstance(dec, ast.Call)
                    and isinstance(dec.func, ast.Attribute)
                    and dec.func.attr == "tool"):
                names.add(node.name)
    return names


def test_mcp_exposes_hostcontrol_lock_tools():
    names = _mcp_tool_names()
    for expected in ("lock_hostcontrol_host", "unlock_hostcontrol_host"):
        assert expected in names, \
            "MCP server missing @mcp.tool() for %r" % expected


def test_mcp_routes_to_hostcontrol_endpoint():
    src = (_ROOT / "modules/mcp/sapmap_mcp_server.py").read_text()
    assert "/api/hostcontrol/" in src
    # both lock and unlock endpoints present
    assert "}/lock" in src and "}/unlock" in src


# ---------------------------------------------------------------------------
# README
# ---------------------------------------------------------------------------

def test_readme_mentions_hostcontrol():
    readme = (_ROOT / "README.md").read_text()
    assert "SAP(Host)Control" in readme or "Host Agent" in readme
    assert "SAPHostControl" in readme


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
