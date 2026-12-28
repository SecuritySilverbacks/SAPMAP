"""Issue #381 — end-of-scan TLS/PQC posture sweep (default-on, opt-out).

Pins sweep_tls_pq_posture (parallel across systems, cancellable, never-raises,
summary counts) and the wiring of the scan option across every surface: the
GUI scan flow + modal toggle, the CLI --no-tls-pqc flag, the scripting scan
verb pass-through, and the MCP scan_network parameter.
"""
from __future__ import annotations

import os
import threading

from sapmap_models import SAPNode, InstanceInfo
from sapmap_findings import snapshot, clear as clear_findings
import sap_tls_pq_probe as tp

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(rel):
    with open(os.path.join(_ROOT, rel), encoding="utf-8") as f:
        return f.read()


def _node(sid, host, ports):
    n = SAPNode(sid=sid, ip="10.0.0.9")
    n.instances = [InstanceInfo(instance_nr="00", hostname=host, ports=ports)]
    return n


# ---------------------------------------------------------------------------
# sweep_tls_pq_posture — behaviour
# ---------------------------------------------------------------------------

def test_sweep_probes_every_open_tls_port_and_summarises():
    clear_findings()
    n1 = _node("AAA", "h1", {44300: "icm_https", 3200: "dispatcher"})
    n2 = _node("BBB", "h2", {44300: "icm_https", 50014: "sapstartsrv_s"})
    probed = []

    def _p(host, port, *, saprouter="", timeout=4.0, tls_verify=False):
        probed.append((host, port))
        if port == 50014:
            return {"reachable": True, "tls_version": "TLSv1.3",
                    "tls13_capable": True, "pq_hybrid": True,
                    "group_name": "X25519MLKEM768", "classification": "pq_hybrid"}
        return {"reachable": True, "tls_version": "TLSv1.2",
                "tls13_capable": False, "tls13_proven_absent": True,
                "pq_hybrid": False, "classification": "tls12_only"}

    summ = tp.sweep_tls_pq_posture([n1, n2], probe=_p, max_workers=4)
    # only TLS-labelled, confirmed-open ports — the dispatcher port is skipped
    assert set(probed) == {("h1", 44300), ("h2", 44300), ("h2", 50014)}
    assert summ["systems"] == 2 and summ["ports"] == 3
    assert summ["pq_ready"] == 1 and summ["reachable"] == 3
    assert summ["weak"] == 2
    assert n1.tls_posture and n2.tls_posture
    # findings were emitted as part of the sweep
    assert any(f.get("ref", "").startswith("tls.") for f in snapshot())


def test_sweep_accepts_state_with_nodes_attr():
    class _State:
        pass
    st = _State()
    st.nodes = {"AAA": _node("AAA", "h", {44300: "icm_https"})}
    summ = tp.sweep_tls_pq_posture(
        st, probe=lambda *a, **k: {"reachable": False,
                                   "classification": "unreachable"})
    assert summ["systems"] == 1 and summ["ports"] == 1


def test_sweep_no_tls_ports_is_noop():
    n = _node("AAA", "h", {3200: "dispatcher", 8000: "icm_http"})
    summ = tp.sweep_tls_pq_posture([n], probe=lambda *a, **k: {})
    assert summ == {"systems": 0, "ports": 0, "pq_ready": 0,
                    "weak": 0, "reachable": 0}


def test_sweep_honours_cancel_event():
    ev = threading.Event()
    ev.set()                         # cancelled before it starts
    probed = []

    def _p(*a, **k):
        probed.append(1)
        return {"reachable": True}

    n = _node("AAA", "h", {44300: "icm_https"})
    summ = tp.sweep_tls_pq_posture([n], probe=_p, cancel_event=ev)
    assert probed == []              # no endpoint was probed
    assert summ["reachable"] == 0


def test_sweep_never_raises_on_probe_error():
    def _boom(*a, **k):
        raise RuntimeError("boom")

    n = _node("AAA", "h", {44300: "icm_https"})
    # integrate_tls_pq_posture catches the per-port error → sweep completes
    summ = tp.sweep_tls_pq_posture([n], probe=_boom)
    assert summ["systems"] == 1 and summ["ports"] == 1


# ---------------------------------------------------------------------------
# Wiring across surfaces (source-level pins — no import side effects)
# ---------------------------------------------------------------------------

def test_gui_scan_flow_runs_sweep_gated_on_config():
    src = _read("modules/core/sapmap_gui.py")
    assert "sweep_tls_pq_posture(self.state" in src
    assert 'config.get("tls_pqc_sweep", True)' in src


def test_gui_modal_has_default_on_toggle_and_config_key():
    src = _read("modules/core/sapmap_html.py")
    assert 'id="adv-tls-pqc-sweep"' in src
    assert "tls_pqc_sweep:" in src              # config payload key


def test_cli_has_no_tls_pqc_flag_and_runs_sweep():
    src = _read("sapmap.py")
    assert "--no-tls-pqc" in src
    assert 'dest="tls_pqc_sweep"' in src
    assert "sweep_tls_pq_posture(api.state)" in src


def test_script_scan_verb_passes_tls_pqc():
    src = _read("modules/automation/sapmap_script.py")
    assert 'body["tls_pqc_sweep"]' in src


def test_mcp_scan_network_has_tls_pqc_param():
    src = _read("modules/mcp/sapmap_mcp_server.py")
    assert "tls_pqc_sweep: bool = True" in src
    assert '"tls_pqc_sweep": tls_pqc_sweep' in src
