#!/usr/bin/env python3
"""Regression tests for CVE-2025-42884 post-exploitation OS-exec wiring.

Live symptoms these pin (operator-reported on a hardened Java-only SJJ box,
Windows, firewalled RFC gateway, /ctc/ConfigServlet removed):

  1. ``read_java_destinations`` failed with "Could not deploy JDBC JSP" —
     _ensure_java_db_jsp had deploy vectors CVE-31324 / GW SAPXPG / SAPControl
     / CTC / Telnet but NOT CVE-2025-42884, even though 42884 had just dropped
     JSP webshells during user-create.

  2. The File Browser (and every execute_os_command consumer) returned no
     output — the selector picked ``sxpg``, the TCP/IP RFC dest was refused,
     and the sxpg-failure fall-back returned the empty GW SAPXPG result
     WITHOUT ever trying the 42884 JSP webshell channel.

Offline only: the webshell / write / probe primitives are monkeypatched so no
AS Java node is contacted.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modules  # noqa: F401  — registers modules/* subdir paths

import sapmap_exploit as ex
import sap_java_runner as runner
import sap_cve_2025_31324 as c31324
from sapmap_models import SAPNode, InstanceInfo, Credentials


def _java_node(**kw):
    base = dict(sid="SJJ", system_type="AS JAVA", ip="10.0.0.9",
                os_type="Windows NT")
    base.update(kw)
    return SAPNode(**base)


# --- FIX 1: the shared webshell channel helper ----------------------------

def test_webshell_helper_dispatches_to_42884_on_42884_only_node(monkeypatch):
    """On a 42884-only node the helper must use the 42884 re-drop path
    (the 31324 helper cannot re-drop a stale shell there)."""
    n = _java_node(cve_2025_42884_vulnerable=True)
    calls = {}

    def fake_42884(node, cmd, **kw):
        calls["42884"] = cmd
        return {"success": True, "output": ["dir-output"], "error": ""}

    def fake_31324(node, cmd, **kw):
        calls["31324"] = cmd
        return {"success": False, "output": [], "error": "no shell"}

    monkeypatch.setattr(ex, "execute_cve_2025_42884_via_shell", fake_42884)
    monkeypatch.setattr(ex, "execute_cve_2025_31324_via_shell", fake_31324)

    r = ex._try_java_webshell_os_exec(n, "cmd.exe", "/C dir")
    assert r is not None
    assert r["channel"] == "cve_2025_42884"
    assert r["output"] == ["dir-output"]
    assert calls.get("42884") == "cmd.exe /C dir"
    assert "31324" not in calls


def test_webshell_helper_prefers_31324_when_31324_vulnerable(monkeypatch):
    n = _java_node(cve_2025_31324_vulnerable=True, cve_2025_42884_vulnerable=True)

    def _boom(*a, **k):
        raise AssertionError("must not call 42884 when 31324 is vulnerable")

    monkeypatch.setattr(ex, "execute_cve_2025_42884_via_shell", _boom)
    monkeypatch.setattr(ex, "execute_cve_2025_31324_via_shell",
                        lambda node, cmd, **k: {"success": True,
                                                "output": ["ok"], "error": ""})
    r = ex._try_java_webshell_os_exec(n, "whoami")
    assert r["channel"] == "cve_2025_31324"


def test_webshell_helper_returns_none_without_java_vector():
    """ABAP / no-CVE node → None so the caller falls through to GW SAPXPG."""
    n = SAPNode(sid="ABC", system_type="ABAP", ip="10.0.0.1")
    assert ex._try_java_webshell_os_exec(n, "whoami") is None


def test_webshell_helper_joins_long_params(monkeypatch):
    n = _java_node(cve_2025_42884_vulnerable=True)
    seen = {}
    monkeypatch.setattr(ex, "execute_cve_2025_42884_via_shell",
                        lambda node, cmd, **k: seen.update(cmd=cmd) or
                        {"success": True, "output": ["x"], "error": ""})
    ex._try_java_webshell_os_exec(n, "cmd.exe", "/C echo", long_params="hello")
    assert seen["cmd"] == "cmd.exe /C echo hello"


# --- FIX 1 integration: sxpg-failure must reach the webshell --------------

def test_execute_os_command_sxpg_fail_falls_through_to_42884_webshell(monkeypatch):
    """Reproduces the File Browser bug: selector picks sxpg, the TCP/IP RFC
    dest is refused, and the GW SAPXPG fall-back returns nothing — the 42884
    webshell channel must win instead of an empty GW result."""
    import sapmap_evasion
    n = _java_node(cve_2025_42884_vulnerable=True)
    creds = Credentials(username="u", password="p", client="000")

    monkeypatch.setattr(sapmap_evasion, "effective_os_exec_channel",
                        lambda *a, **k: ("sxpg", "forced-for-test"))
    # sxpg primitive fails exactly like the live TCP/IP dest refusal.
    monkeypatch.setattr(ex.sapmap_rfc, "execute_local_command",
                        lambda *a, **k: {"success": False, "output": [],
                                         "error": "connect refused"})
    # GW SAPXPG is an ABAP-kernel channel — must NOT be what answers here.
    monkeypatch.setattr(ex, "execute_gw_command",
                        lambda *a, **k: {"success": False, "output": [],
                                         "error": "gw unreachable"})
    monkeypatch.setattr(ex, "execute_cve_2025_42884_via_shell",
                        lambda node, cmd, **k: {"success": True,
                                                "output": ["WEBSHELL-OUT"],
                                                "error": ""})

    r = ex.execute_os_command(n, "cmd.exe", "/C dir", creds=creds)
    assert r["success"] is True
    assert "WEBSHELL-OUT" in r["output"]
    assert r["channel"] == "cve_2025_42884"


# --- FIX 2: _ensure_java_db_jsp gains the 42884 deploy vector --------------

def test_ensure_java_db_jsp_deploys_via_42884(monkeypatch):
    """42884-only Windows box (no CTC/telnet/GW/31324) must still deploy the
    JDBC-query JSP by writing it through a 42884 webshell."""
    n = _java_node(
        cve_2025_42884_vulnerable=True, cve_2025_42884_port=50200,
        instances=[InstanceInfo(instance_nr="02", ip="10.0.0.9",
                                ports={50200: "java_http"})])

    monkeypatch.setattr(runner, "_ctc_deploy_available", lambda node: False)
    monkeypatch.setattr(runner, "_telnet_deploy_available", lambda node: False)
    monkeypatch.setattr(ex, "_cve_42884_available", lambda: True)

    def fake_via_shell(node, cmd, **kw):
        # Mirrors drop_cve_2025_42884_shell populating the shared shell list.
        node.cve_2025_31324_shells = [
            {"url": "http://10.0.0.9:50200/irj/sh.jsp", "name": "sh.jsp"}]
        return {"success": True, "output": ["sapmap_prime"], "error": ""}

    monkeypatch.setattr(ex, "execute_cve_2025_42884_via_shell", fake_via_shell)
    monkeypatch.setattr(c31324, "write_file_via_shell",
                        lambda url, path, content, **kw: {"success": True,
                                                          "chunks_written": 4})
    monkeypatch.setattr(runner, "_wait_for_jsp_ready", lambda *a, **k: True)

    url = runner._ensure_java_db_jsp(n)
    assert url, "expected a deployed JDBC JSP URL via the 42884 vector"
    assert ":50200/irj/" in url and url.endswith(".jsp")
    assert n.java_deploy_blocked is False


def test_ensure_java_db_jsp_42884_falls_through_to_ctc(monkeypatch):
    """Multi-method chain: if the 42884 webshell can't be obtained, deploy
    must fall through to the CTC path, not dead-end with an empty result."""
    n = _java_node(
        cve_2025_42884_vulnerable=True, cve_2025_42884_port=50200,
        instances=[InstanceInfo(instance_nr="02", ip="10.0.0.9",
                                ports={50200: "java_http"})])
    monkeypatch.setattr(runner, "_ctc_deploy_available", lambda node: True)
    monkeypatch.setattr(runner, "_telnet_deploy_available", lambda node: False)
    monkeypatch.setattr(ex, "_cve_42884_available", lambda: True)
    # 42884 webshell never materialises (drop fails) → no shells populated.
    monkeypatch.setattr(ex, "execute_cve_2025_42884_via_shell",
                        lambda node, cmd, **k: {"success": False,
                                                "output": [], "error": "drop failed"})
    ctc_called = {}

    def fake_ctc(node, content, path, **kw):
        ctc_called["yes"] = True
        return {"success": True, "bytes_written": 4428, "method": "ctc"}

    monkeypatch.setattr(runner, "_deploy_jsp_via_ctc", fake_ctc)
    monkeypatch.setattr(runner, "_wait_for_jsp_ready", lambda *a, **k: True)

    url = runner._ensure_java_db_jsp(n)
    assert url and ":50200/irj/" in url
    assert ctc_called.get("yes") is True
    assert n.java_deploy_blocked is False


def test_ensure_java_db_jsp_42884_skipped_on_linux(monkeypatch):
    """42884 webshell write is Windows-only — a known-Linux node must NOT
    take the 42884 branch (it falls through to CTC/telnet, here absent)."""
    n = _java_node(
        os_type="Linux", cve_2025_42884_vulnerable=True,
        cve_2025_42884_port=50200,
        instances=[InstanceInfo(instance_nr="02", ip="10.0.0.9",
                                ports={50200: "java_http"})])
    monkeypatch.setattr(runner, "_ctc_deploy_available", lambda node: False)
    monkeypatch.setattr(runner, "_telnet_deploy_available", lambda node: False)
    monkeypatch.setattr(ex, "_cve_42884_available", lambda: True)

    def _boom(*a, **k):
        raise AssertionError("42884 branch must be skipped on Linux")

    monkeypatch.setattr(ex, "execute_cve_2025_42884_via_shell", _boom)
    url = runner._ensure_java_db_jsp(n)
    assert url == ""  # no deploy path → empty


# --- GUI gating: the Java data-extraction menu items recognise 42884 ------

def test_gui_gates_include_cve42884():
    import sapmap_html
    html = sapmap_html.get_html()
    for action in ("read_java_destinations", "download_java_secstore",
                   "impact_assess_java"):
        # the enable rule for each must list hasCve42884
        idx = html.find("'" + action + "':")
        assert idx != -1, "rule for %s not found" % action
        rule = html[idx:idx + 220]
        assert "hasCve42884" in rule, (
            "%s enable rule should include hasCve42884" % action)
