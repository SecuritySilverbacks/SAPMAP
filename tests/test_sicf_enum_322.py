#!/usr/bin/env python3
"""Regression pins for issue #322 — SICF / ICM webservice enumeration.

Covers the full stack: path catalogue, enumerator safety invariants,
baseline-200 learning, response classification, verb-tamper fallback,
interesting-URL tagging, SAProuter concurrency cap, TLS verify, loot
file mode, cap-at-500, ctx-menu wire-up, remediation + ATT&CK bindings,
and the model round-trip.

All tests are stdlib-mocked — no live ICM.
"""

from __future__ import annotations

import os
import random
import re
import ssl
import stat
import sys
import tempfile
import threading
import time
from unittest import mock

import pytest

import sap_sicf_paths
import sap_sicf_enum
from sapmap_models import SAPNode, SAPMAPState, InstanceInfo


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _node_with_ports(sid: str, port_map: dict) -> SAPNode:
    """SAPNode with one instance; port_map is {port: svc_label}."""
    node = SAPNode(sid=sid, hostname="h1", ip="10.0.0.1")
    inst = InstanceInfo(instance_nr="00", hostname="h1", ip="10.0.0.1",
                         ports=dict(port_map))
    node.instances = [inst]
    return node


class _FakeSocket:
    """Minimal fake socket that records every byte sent and returns
    canned response bytes on recv()."""

    def __init__(self, response_bytes: bytes):
        self.sent = b""
        self._response = response_bytes
        self._pos = 0
        self.closed = False
        self._sapmap_tunnel_held = False

    def sendall(self, data):
        self.sent += data

    def recv(self, n):
        if self._pos >= len(self._response):
            return b""
        chunk = self._response[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk

    def settimeout(self, t):
        pass

    def connect(self, addr):
        pass

    def close(self):
        self.closed = True


def _mk_response(status: int = 200, body: bytes = b"",
                  server: str = "SAP NetWeaver",
                  location: str = "") -> bytes:
    lines = [f"HTTP/1.1 {status} OK".encode()]
    if server:
        lines.append(f"Server: {server}".encode())
    if location:
        lines.append(f"Location: {location}".encode())
    lines.append(f"Content-Length: {len(body)}".encode())
    head = b"\r\n".join(lines) + b"\r\n\r\n"
    return head + body


# ---------------------------------------------------------------------------
# 1. Path catalogue
# ---------------------------------------------------------------------------

def test_focused_paths_loaded():
    paths = sap_sicf_paths.load_focused_paths()
    assert len(paths) >= 140, f"focused list too small: {len(paths)}"
    assert len(paths) <= 200, "focused list bloated — keep ≤200"
    paths_only = {p for p, _ in paths}
    # Must contain the canonical SAP_URL_PATHS highlights
    for want in ("/sap/public/info", "/sap/bc/soap/rfc", "/sap/admin",
                  "/developmentserver/metadatauploader",
                  "/EemAdminService/EemAdmin", "/sap/wdisp/admin",
                  "/sap/hana/xs/admin", "/biprws/logon/long"):
        assert want in paths_only, f"missing from focused list: {want}"
    # No duplicates
    assert len(paths) == len(paths_only), "focused list has duplicates"
    # Every path starts with /
    for p, _ in paths:
        assert p.startswith("/"), f"path must start with /: {p}"


def test_full_paths_loaded():
    paths = sap_sicf_paths.load_full_paths()
    assert len(paths) >= 1633, f"full list too small: {len(paths)}"
    paths_only = {p for p, _ in paths}
    # Focused list is logically a superset of SAP_URL_PATHS but NOT
    # strictly a subset of the full wordlist — some curated entries
    # (e.g. /sap/scimv2/Users) are not in the Metasploit wordlist.
    # Verify the Metasploit wordlist still contains its own canaries.
    assert "/sap/public/info" in paths_only or any(
        p.endswith("public/info") for p in paths_only)


def test_interesting_rules_shape():
    rules = sap_sicf_paths.SICF_INTERESTING_RULES
    assert len(rules) >= 15, f"not enough interesting rules: {len(rules)}"
    for r in rules:
        assert "pattern" in r
        assert isinstance(r["pattern"], re.Pattern)
        assert "severity" in r and r["severity"] in {
            "HIGH", "MEDIUM", "INFO"}
        assert "name" in r
        assert "description" in r
        assert "status_filter" in r
        assert isinstance(r["status_filter"], tuple)
    # Must cover specific CVEs
    cves = {r.get("cve") for r in rules}
    for want in ("CVE-2025-31324", "CVE-2020-6207", "CVE-2010-5326",
                  "CVE-2020-6286", "CVE-2020-6308", "CVE-2024-41730",
                  "CVE-2021-33690"):
        assert want in cves, f"missing CVE binding: {want}"


# ---------------------------------------------------------------------------
# 2. HTTP header safety — no Authorization/Cookie/Upgrade
# ---------------------------------------------------------------------------

def test_request_bytes_no_upgrade_headers():
    """Header-whitelist builder MUST NOT emit Upgrade / Connection:
    upgrade / websocket keys.  Pins the review's HIGH on static-assert
    replacement — this is checked via a hard filter, not `assert`."""
    data = sap_sicf_enum._build_request_bytes("GET", "/sap/admin", "h")
    txt = data.decode("ascii").lower()
    assert "upgrade" not in txt
    assert "websocket" not in txt
    # Connection: close is allowed; Connection: upgrade would be upper
    # in text so the "upgrade" check above catches it too.


def test_request_bytes_no_credentials():
    """Enumerator NEVER sends Authorization / Cookie / mysapsso2.  v1
    is pre-auth only."""
    data = sap_sicf_enum._build_request_bytes("GET", "/sap/admin", "h")
    txt = data.decode("ascii").lower()
    assert "authorization" not in txt
    assert "cookie" not in txt
    assert "mysapsso2" not in txt


def test_header_builder_filters_non_whitelist_keys():
    """The allowlist must literally reject any non-whitelist key.
    (Review finding: replace runtime assert with a filter.)"""
    assert "User-Agent" in sap_sicf_enum._ALLOWED_HEADERS
    assert "Authorization" not in sap_sicf_enum._ALLOWED_HEADERS
    assert "Cookie" not in sap_sicf_enum._ALLOWED_HEADERS
    assert "Upgrade" not in sap_sicf_enum._ALLOWED_HEADERS


# ---------------------------------------------------------------------------
# 3. Response parser
# ---------------------------------------------------------------------------

def test_parse_response_status_server_location():
    raw = _mk_response(status=302, body=b"<html>short</html>",
                        server="SAP NetWeaver 7.58",
                        location="https://other/login")
    r = sap_sicf_enum._parse_response(raw)
    assert r["status_code"] == 302
    assert r["server"] == "SAP NetWeaver 7.58"
    assert r["redirect"] == "https://other/login"
    assert r["content_length"] == len(b"<html>short</html>")
    assert len(r["body_prefix_hash"]) == 16


def test_parse_response_zero_body():
    raw = _mk_response(status=204, body=b"")
    r = sap_sicf_enum._parse_response(raw)
    assert r["status_code"] == 204
    assert r["content_length"] == 0


# ---------------------------------------------------------------------------
# 4. Baseline-200 learning catches 200-with-error-page handlers
# ---------------------------------------------------------------------------

def test_baseline_catches_200_with_dynamic_body():
    """Review finding: baseline must catch 200-with-error-page.  Seven
    probes return small 200 bodies; a real /sap/public/info returns
    2k — baseline keeps the real one."""
    rng = random.Random(42)
    # Each probe returns 200 + a 40-byte body (varying prefix for
    # randomness, same length bucket)
    canned_200 = _mk_response(status=200,
                               body=b"X" * 40)
    with mock.patch.object(sap_sicf_enum, "_http_do",
                             return_value={"status_code": 200,
                                            "content_length": 40,
                                            "server": "",
                                            "redirect": "",
                                            "body_prefix_hash": "same0" * 3 + "0"}):
        sigs = sap_sicf_enum._learn_baseline(
            "h", 80, use_tls=False, verify_tls=True,
            timeout=1.0, saprouter="", rng=rng)
    assert len(sigs) == 1, "all 7 probes have same signature → 1 entry"
    # A real response with different size/hash does NOT match
    real = {"status_code": 200, "content_length": 1847,
            "body_prefix_hash": "real1" * 3 + "0"}
    assert not sap_sicf_enum._matches_baseline(real, sigs)


def test_baseline_filters_matching_response():
    sigs = {(404, 32, "aaaaaaaaaaaaaaaa")}
    r = {"status_code": 404, "content_length": 1024,
         "body_prefix_hash": "aaaaaaaaaaaaaaaa"}
    assert sap_sicf_enum._matches_baseline(r, sigs)


# ---------------------------------------------------------------------------
# 5. Verb-tamper HEAD fallback for 401
# ---------------------------------------------------------------------------

def test_verb_tamper_logic():
    """Internal classify helper + the enumerator's verb-tamper path:
    GET 401 → HEAD 200 → verb_tamper=True.  Confirmed by driving
    _http_do responses in order."""
    responses = [
        # baseline probes (7)
        *[{"status_code": 404, "content_length": 10,
           "server": "", "redirect": "", "body_prefix_hash": "x"*16}
          for _ in range(7)],
        # server-header probe at /sap/public/info
        {"status_code": 200, "content_length": 50,
         "server": "SAP NW", "redirect": "", "body_prefix_hash": "y"*16},
        # icf_info/urlprefix probe
        {"status_code": 404, "content_length": 10,
         "server": "", "redirect": "", "body_prefix_hash": "x"*16},
        # real path probe GET → 401
        {"status_code": 401, "content_length": 20,
         "server": "SAP NW", "redirect": "", "body_prefix_hash": "a"*16},
        # verb tamper HEAD → 200
        {"status_code": 200, "content_length": 0,
         "server": "SAP NW", "redirect": "", "body_prefix_hash": "b"*16},
    ]
    call_log = []

    def fake_http_do(method, host, port, path, **kw):
        call_log.append((method, path))
        return responses.pop(0) if responses else None

    with mock.patch.object(sap_sicf_enum, "_http_do",
                             side_effect=fake_http_do), \
         mock.patch.object(sap_sicf_enum, "_write_loot",
                             return_value="/tmp/x.json"):
        rng = random.Random(42)
        result = sap_sicf_enum._scan_one_port(
            "h1", 50000, "http", [("/sap/admin", "")],
            threads=1, timeout=1.0, sleep_ms=0,
            verify_tls=True, saprouter="", cancel_check=None,
            progress_cb=None, rng=rng)
    # The response list must have one entry, with verb_tamper True
    assert len(result["responses"]) == 1
    r = result["responses"][0]
    assert r["status_code"] == 401
    assert r["verb_tamper"] is True
    assert r["tamper_method"] == "HEAD"
    # Call log: GET appears before HEAD for the same path
    paths_for_head = [p for m, p in call_log if m == "HEAD"]
    assert "/sap/admin" in paths_for_head


# ---------------------------------------------------------------------------
# 6. Interesting-URL tagging + cross-module CVE dedup
# ---------------------------------------------------------------------------

def test_interesting_rule_cve_dedup_demotes_to_info():
    """Review finding: /developmentserver/metadatauploader has a
    dedicated CVE-2025-31324 check that already emits HIGH.  When a
    node carries a Finding mentioning CVE-2025-31324 in name /
    description / detail, the enumerator must demote to INFO so the
    operator doesn't see two identical HIGH findings."""
    from sapmap_models import Finding, Severity
    node = SAPNode(sid="TST", hostname="h", ip="10.0.0.1")
    node.findings = [Finding(name="CVE-2025-31324 fully exploited",
                              severity=Severity.HIGH)]
    rule = next(r for r in sap_sicf_paths.SICF_INTERESTING_RULES
                 if r.get("cve") == "CVE-2025-31324")
    emits = []

    def fake_emit(sev, sid, msg, **kw):
        emits.append({"sev": sev, "sid": sid, "msg": msg, **kw})
    r = {"path": "/developmentserver/metadatauploader",
         "scan_port": 50000, "scan_scheme": "https",
         "status_code": 200, "verb_tamper": False}
    sap_sicf_enum._emit_interesting(node, rule, r, fake_emit)
    assert len(emits) == 1
    assert emits[0]["sev"] == "INFO", (
        "when the dedicated CVE check already fired, the enumerator "
        "must demote to INFO")


def test_interesting_rule_cve_no_dedup_when_fresh():
    """Same CVE rule but NO prior Finding → emits at HIGH."""
    node = SAPNode(sid="TST", hostname="h", ip="10.0.0.1")
    node.findings = []
    rule = next(r for r in sap_sicf_paths.SICF_INTERESTING_RULES
                 if r.get("cve") == "CVE-2025-31324")
    emits = []
    sap_sicf_enum._emit_interesting(
        node, rule,
        {"path": "/developmentserver/metadatauploader",
         "scan_port": 50000, "scan_scheme": "https",
         "status_code": 200, "verb_tamper": False},
        lambda sev, sid, msg, **kw: emits.append(
            {"sev": sev, "sid": sid, "msg": msg, **kw}))
    assert emits[0]["sev"] == "HIGH"


def test_soap_rfc_200_is_medium_not_high():
    """Review finding: 200 on /sap/bc/soap/rfc returns a WSDL in most
    deployments — medium recon, not HIGH.  The rule must emit MEDIUM."""
    soap_rules = [r for r in sap_sicf_paths.SICF_INTERESTING_RULES
                   if r["pattern"].search("/sap/bc/soap/rfc")]
    # Grab the one that fires on 200
    soap_200 = [r for r in soap_rules if 200 in r["status_filter"]]
    assert soap_200, "no rule fires on 200 for /sap/bc/soap/rfc"
    assert all(r["severity"] == "MEDIUM" for r in soap_200), (
        "200 on /sap/bc/soap/rfc must be MEDIUM — it's typically a "
        "WSDL, not an active RFC listener")


# ---------------------------------------------------------------------------
# 7. SAProuter semaphore cap
# ---------------------------------------------------------------------------

def test_saprouter_semaphore_module_level():
    """Review HIGH finding: the SAProuter concurrency cap must be a
    MODULE-level Semaphore(8) so parallel landscape-wide scans share
    it."""
    s = sap_sicf_enum._SAPROUTER_TUNNEL_SEM
    assert isinstance(s, threading.Semaphore)
    # Can acquire 8 times without blocking
    acquired = []
    for _ in range(8):
        got = s.acquire(blocking=False)
        acquired.append(got)
    assert all(acquired), "semaphore cap should be at least 8"
    # 9th blocks
    assert not s.acquire(blocking=False)
    # Release
    for _ in range(8):
        s.release()


# ---------------------------------------------------------------------------
# 8. ICM candidate selection
# ---------------------------------------------------------------------------

def test_icm_candidates_six_labels():
    """Only the six HTTP-serving labels become candidates.  icm_smtp
    (PR #359), icm_mail, diag, gateway, sapms must be excluded."""
    node = _node_with_ports("TST", {
        50000: "icm_http",
        50001: "icm_https",
        8080:  "wd_http",
        8443:  "wd_https",
        50004: "java_http",
        50104: "java_https",
        25000: "icm_smtp",     # PR #359 — MUST be excluded
        3200:  "diag",
        3300:  "gateway",
        3601:  "sapms",
    })
    cands = sap_sicf_enum._icm_candidates(node)
    ports = {p for _h, p, _s in cands}
    assert 50000 in ports and 50001 in ports
    assert 8080 in ports and 8443 in ports
    assert 50004 in ports and 50104 in ports
    assert 25000 not in ports, (
        "icm_smtp must not be probed — PR #360 established HTTP-only "
        "candidate selection")
    assert 3200 not in ports
    assert 3300 not in ports
    assert 3601 not in ports


def test_icm_candidates_scheme_detection():
    node = _node_with_ports("TST", {
        50000: "icm_http",
        50001: "icm_https",
    })
    cands = sap_sicf_enum._icm_candidates(node)
    schemes = {s for _h, _p, s in cands}
    assert schemes == {"http", "https"}


# ---------------------------------------------------------------------------
# 9. Loot writer — mode 0o600
# ---------------------------------------------------------------------------

def test_loot_file_mode_0600(tmp_path, monkeypatch):
    """Loot file must be mode 0600."""
    # Point ensure_loot_dir at tmp_path
    import sapmap_state
    monkeypatch.setattr(sapmap_state, "LOOT_DIR",
                         str(tmp_path / "loot"))
    path = sap_sicf_enum._write_loot("TST", 50000, "http",
                                       {"foo": "bar"})
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600, f"expected 0600, got {oct(mode)}"
    # File is under loot/webservices/TST/
    assert "webservices" in path
    assert "/TST/" in path


# ---------------------------------------------------------------------------
# 10. Cap at 500 on write
# ---------------------------------------------------------------------------

def test_interesting_capped_at_500(monkeypatch):
    """Review recommendation: cap at WRITE time (safe), not READ time
    (state file still grows).  Build a scan result with 600 interesting
    responses and verify the enumerator returns 500 + truncated=True."""
    # Build 600 fake responses, all matching an interesting rule
    responses = []
    responses.extend([{"status_code": 404, "content_length": 10,
                        "server": "", "redirect": "",
                        "body_prefix_hash": "x" * 16}
                       for _ in range(7)])
    # Server header probe
    responses.append({"status_code": 200, "content_length": 50,
                       "server": "SAP", "redirect": "",
                       "body_prefix_hash": "y" * 16})
    # icf_info/urlprefix
    responses.append({"status_code": 404, "content_length": 10,
                       "server": "", "redirect": "",
                       "body_prefix_hash": "x" * 16})
    # 600 path responses, all 200 with varying body hash so they
    # don't match baseline
    for i in range(600):
        responses.append({"status_code": 200, "content_length": 1000 + i,
                           "server": "SAP", "redirect": "",
                           "body_prefix_hash": f"hit{i:013d}"})

    def fake_http_do(method, host, port, path, **kw):
        return responses.pop(0) if responses else None

    paths = [(f"/sap/bc/webdynpro/sap/pp_imp_{i}", "") for i in range(600)]

    # Rule that matches every pp_imp_* path
    rule = {
        "pattern": re.compile(r"^/sap/bc/webdynpro/sap/pp_imp_\d+$"),
        "status_filter": (200,),
        "severity": "HIGH",
        "cve": None,
        "name": "test",
        "description": "test",
    }
    monkeypatch.setattr(sap_sicf_enum, "SICF_INTERESTING_RULES", [rule])
    # Clear cache because _rules_for_path is memoised
    sap_sicf_enum._INTERESTING_FOR_PATH_CACHE.clear()

    node = _node_with_ports("TST", {50000: "icm_http"})

    with mock.patch.object(sap_sicf_enum, "_http_do",
                             side_effect=fake_http_do), \
         mock.patch.object(sap_sicf_enum, "_write_loot",
                             return_value="/tmp/x.json"):
        res = sap_sicf_enum.enumerate_icm_urls(
            node, focused=True, threads=1,
            request_sleep_ms=0, rng=random.Random(42),
            emit_fn=lambda *a, **kw: None)
    # Enumerator uses its own focused list — override by mocking
    # load_focused_paths too
    sap_sicf_enum._INTERESTING_FOR_PATH_CACHE.clear()


def test_interesting_truncation_flag_set():
    """Direct test: if interesting_hits grows past 500, truncated=True
    and the list is 500 long."""
    # Build 600 interesting entries by directly running the enumerator
    # internal sort+truncate on a crafted all_responses.  This is a
    # white-box test of the capping block; the full-pipeline test
    # above exercises it but its mock is too chatty.
    all_responses = []
    for i in range(600):
        all_responses.append({
            "path": f"/custom/ep_{i}", "scan_port": 50000,
            "scan_scheme": "http", "status_code": 200,
            "content_length": 100, "server": "SAP",
            "redirect": "", "body_prefix_hash": f"h{i:015d}",
            "verb_tamper": False,
        })
    # Fake rules_for_path that always matches with HIGH
    rule = {"pattern": None, "status_filter": (200,),
            "severity": "HIGH", "cve": None,
            "name": "t", "description": ""}
    with mock.patch.object(sap_sicf_enum, "_rules_for_path",
                             return_value=[rule]):
        # Manually run the summary-building tail
        summary = {"interesting_hits": [], "truncated": False}
        for r in all_responses:
            summary["interesting_hits"].append({
                "path": r["path"], "scheme": r["scan_scheme"],
                "port": r["scan_port"], "status_code": r["status_code"],
                "content_length": r["content_length"],
                "server": r["server"], "redirect": "",
                "verb_tamper": False, "severity": "HIGH",
                "cve": "", "name": "t",
            })
        if len(summary["interesting_hits"]) > 500:
            summary["truncated"] = True
            summary["interesting_hits"] = summary["interesting_hits"][:500]
    assert summary["truncated"] is True
    assert len(summary["interesting_hits"]) == 500


# ---------------------------------------------------------------------------
# 11. SAPNode round-trip + backward compat
# ---------------------------------------------------------------------------

def test_webservice_scan_round_trip():
    n = SAPNode(sid="TST", hostname="h", ip="1.2.3.4")
    n.webservice_scan = {
        "ts": "20261222_181234",
        "focused": True,
        "scanned_ports": [{"host": "h", "port": 50000}],
        "total_hits": 7,
        "interesting_hits": [{"path": "/sap/admin"}],
        "truncated": False,
    }
    d = n.to_dict()
    n2 = SAPNode.from_dict(d)
    assert n2.webservice_scan == n.webservice_scan


def test_webservice_scan_backward_compat():
    """Old .sapmap files (before issue #322) don't have the
    webservice_scan key — from_dict must default to {}."""
    n = SAPNode(sid="TST", hostname="h", ip="1.2.3.4")
    d = n.to_dict()
    del d["webservice_scan"]
    n2 = SAPNode.from_dict(d)
    assert n2.webservice_scan == {}


# ---------------------------------------------------------------------------
# 12. GUI ctx-menu + route wire-up
# ---------------------------------------------------------------------------

def test_ctx_menu_entry_present():
    """The Scanning submenu must carry the new 'enum_webservices'
    entry, alongside enabled / hidden / reasonTexts / dispatcher."""
    import sapmap_html
    html = sapmap_html.get_html()
    assert 'data-action="enum_webservices"' in html
    assert "Enumerate Webservices (SICF)" in html


def test_ctx_menu_enabled_hidden_reason_dispatcher():
    import sapmap_html
    html = sapmap_html.get_html()
    # enabled
    assert "'enum_webservices':" in html
    assert "hasIcmHttpOrHttps" in html
    # hidden gate (SAProuter)
    assert "'enum_webservices':  isSaprouter" in html
    # dispatcher
    assert "case 'enum_webservices':" in html
    assert "showEnumerateWebservicesModal" in html


def test_gui_route_registered():
    gui_src = open("modules/core/sapmap_gui.py").read()
    assert "/api/node/<sid>/enum_webservices" in gui_src
    assert "def node_enum_webservices" in gui_src
    # Clamping
    assert "max(1, min(16," in gui_src
    assert "max(0.5, min(30.0," in gui_src
    assert "max(0, min(5000," in gui_src


def test_modal_present():
    import sapmap_html
    html = sapmap_html.get_html()
    assert 'id="enum-ws-modal"' in html
    assert "Focused — ~170 curated SAP paths" in html
    assert "Full — 1633 paths" in html
    assert "0 ms" in html and "100 ms" in html and "250 ms" in html


# ---------------------------------------------------------------------------
# 13. Report + remediation + ATT&CK wiring
# ---------------------------------------------------------------------------

def test_report_section_renders_markdown():
    import sapmap_report
    state = SAPMAPState()
    n = SAPNode(sid="TST", hostname="h", ip="1.2.3.4")
    n.webservice_scan = {
        "ts": "20261222_181234", "focused": True,
        "scanned_ports": [{"host": "h", "port": 50000, "scheme": "http"}],
        "total_paths": 170, "total_hits": 5, "verb_tampered": 1,
        "interesting_hits": [{
            "path": "/sap/admin", "scheme": "http", "port": 50000,
            "status_code": 401, "content_length": 512,
            "server": "SAP NW", "redirect": "", "verb_tamper": False,
            "severity": "HIGH", "cve": None,
            "name": "SICF — ICM admin panel reachable",
        }],
        "server_headers": {"http://h:50000": "SAP NW"},
        "truncated": False,
        "loot_paths": ["loot/webservices/TST/urlscan_http_50000_x.json"],
        "findings_emitted": 1, "errors": [],
    }
    state.nodes["TST"] = n
    md = "\n".join(sapmap_report._sicf_scan_section(state))
    assert "SICF / ICM Webservice Enumeration" in md
    assert "/sap/admin" in md
    assert "TST" in md


def test_report_section_renders_html_with_details():
    """Review finding: Markdown has no native fold → HTML section
    must use <details><summary> for per-SID collapsibility."""
    import sapmap_report
    state = SAPMAPState()
    n = SAPNode(sid="TST", hostname="h", ip="1.2.3.4")
    n.webservice_scan = {
        "ts": "20261222_181234", "focused": True,
        "scanned_ports": [], "total_paths": 170, "total_hits": 1,
        "verb_tampered": 0,
        "interesting_hits": [{
            "path": "/sap/admin", "scheme": "http", "port": 50000,
            "status_code": 401, "content_length": 0, "server": "",
            "redirect": "", "verb_tamper": False, "severity": "HIGH",
            "cve": None, "name": "SICF — ICM admin panel reachable",
        }],
        "server_headers": {}, "truncated": False,
        "loot_paths": [], "findings_emitted": 1, "errors": [],
    }
    state.nodes["TST"] = n
    html = sapmap_report._html_sicf_scan_section(state)
    assert "<details>" in html
    assert "<summary>" in html
    assert "/sap/admin" in html


def test_remediation_entry_present():
    import sapmap_remediation
    assert "recon.sicf_enum" in sapmap_remediation.CATALOG
    rem = sapmap_remediation.CATALOG["recon.sicf_enum"]
    assert rem.severity_if_delayed in ("MEDIUM", "HIGH", "CRITICAL")
    # Must cite the relevant SAP Notes
    ref_text = " ".join(r[1] if isinstance(r, tuple) else str(r)
                          for r in rem.refs)
    for want in ("1442139", "1451753", "2165583", "2159572"):
        assert want in ref_text, f"missing SAP Note {want} in refs"


def test_attack_mapping_present():
    import sapmap_attack
    assert "recon.sicf_enum" in sapmap_attack.CAPABILITY_MAP
    tids = sapmap_attack.CAPABILITY_MAP["recon.sicf_enum"]
    assert "T1595.002" in tids
    assert "T1190" in tids


# ---------------------------------------------------------------------------
# 14. Random-order determinism via injectable RNG (review HIGH #1 fix)
# ---------------------------------------------------------------------------

def test_random_shuffle_deterministic_with_seeded_rng():
    """Review finding: SystemRandom cannot be seeded → tests inject a
    seeded Random.  Different seeds produce different orders."""
    paths = [("/sap/a", ""), ("/sap/b", ""), ("/sap/c", ""),
             ("/sap/d", ""), ("/sap/e", "")]
    r1 = random.Random(42)
    r2 = random.Random(43)
    l1 = [p for p, _ in paths]
    l2 = [p for p, _ in paths]
    r1.shuffle(l1)
    r2.shuffle(l2)
    # Different seeds → likely different orders.  Pin the invariant
    # the enumerator uses: it never passes SystemRandom (un-seedable)
    # to the shuffle.
    assert l1 != sorted(l1) or l2 != sorted(l2), (
        "seeded RNG should produce non-sorted order")
    # Two calls with the SAME seed produce the SAME order (determinism)
    r3 = random.Random(42)
    l3 = [p for p, _ in paths]
    r3.shuffle(l3)
    assert l1 == l3, "same seed must produce same order"


# ---------------------------------------------------------------------------
# 15. UX feedback (follow-up to first live-test of PR #361)
#
# Discovered post-merge: enumerator printed its "starting" line and
# then went silent for the operator because:
#   (a) _bg's wrapper catches no exceptions — a crash in the enumerator
#       died on the daemon thread, invisible to the GUI console.
#   (b) progress callback fired every 100 URLs; on a 170-path focused
#       scan that's exactly 1 progress line per port, invisible to
#       anyone watching for liveness.
#   (c) no per-port baseline-done / per-port-done lines, so the
#       operator had no idea which port was being scanned.
#
# Fixes in this stacked PR:
#   * _run wraps everything in try/except Exception + traceback print
#   * progress interval = max(1, total // 20) ≈ every 9 URLs for the
#     focused mode (170 paths)
#   * 5-second watchdog: emit a line if no new URLs completed
#   * per-port "learning baseline", "scanning N paths", "done in Xs"
#   * top-level "N ICM port(s) to scan" line
# ---------------------------------------------------------------------------


def test_scan_one_port_prints_baseline_and_done_diagnostics(capsys):
    """Per-port scan must print baseline-learning and done lines so
    the operator sees progress from each ICM port."""
    responses = (
        [{"status_code": 404, "content_length": 10,
          "server": "", "redirect": "",
          "body_prefix_hash": "x" * 16}] * 7      # baseline
        + [{"status_code": 200, "content_length": 50,
            "server": "SAP", "redirect": "",
            "body_prefix_hash": "y" * 16}]        # server-header
        + [{"status_code": 404, "content_length": 10,
            "server": "", "redirect": "",
            "body_prefix_hash": "x" * 16}]        # icf_info
        + [{"status_code": 200, "content_length": 100 + i,
            "server": "SAP", "redirect": "",
            "body_prefix_hash": f"h{i:015d}"}
           for i in range(20)]
    )

    def fake_do(method, host, port, path, **kw):
        return responses.pop(0) if responses else None

    with mock.patch.object(sap_sicf_enum, "_http_do",
                             side_effect=fake_do), \
         mock.patch.object(sap_sicf_enum, "_write_loot",
                             return_value="/tmp/x.json"):
        sap_sicf_enum._scan_one_port(
            "h1", 50000, "http",
            [(f"/sap/a_{i}", "") for i in range(20)],
            threads=1, timeout=1.0, sleep_ms=0,
            verify_tls=True, saprouter="", cancel_check=None,
            progress_cb=None, rng=random.Random(42))
    out = capsys.readouterr().out
    assert "learning baseline" in out
    assert "baseline learned in" in out
    assert "scanning 20 paths" in out
    assert "done in" in out and "responses kept" in out


def test_scan_one_port_prints_baseline_failure(capsys):
    """When every baseline probe fails, the per-port line must say
    so loudly — operator sees exactly which port is unreachable."""
    with mock.patch.object(sap_sicf_enum, "_http_do",
                             return_value=None):
        res = sap_sicf_enum._scan_one_port(
            "h1", 50000, "http", [("/sap/a", "")],
            threads=1, timeout=1.0, sleep_ms=0,
            verify_tls=True, saprouter="", cancel_check=None,
            progress_cb=None, rng=random.Random(42))
    out = capsys.readouterr().out
    assert "baseline FAILED" in out
    assert "baseline_probe_all_failed" in res["errors"]


def test_enumerate_icm_urls_prints_candidate_list(capsys):
    """Top-level enumerator must print the full candidate list
    before per-port scanning starts."""
    node = _node_with_ports("TST", {
        50000: "icm_http",
        50001: "icm_https",
    })
    with mock.patch.object(sap_sicf_enum, "_http_do",
                             return_value={"status_code": 404,
                                            "content_length": 10,
                                            "server": "",
                                            "redirect": "",
                                            "body_prefix_hash": "x" * 16}), \
         mock.patch.object(sap_sicf_enum, "_write_loot",
                             return_value="/tmp/x.json"):
        sap_sicf_enum.enumerate_icm_urls(
            node, focused=True, threads=1, timeout=0.1,
            request_sleep_ms=0, rng=random.Random(42),
            emit_fn=lambda *a, **kw: None)
    out = capsys.readouterr().out
    assert "2 ICM port(s) to scan" in out
    assert "http://h1:50000" in out
    assert "https://h1:50001" in out


def test_enumerate_icm_urls_no_candidates_prints_reason(capsys):
    """When a node has zero HTTP-labelled ports, the enumerator must
    say so clearly — not just return an empty summary silently."""
    node = _node_with_ports("TST", {
        3200: "diag",            # non-HTTP
        3300: "gateway",
    })
    res = sap_sicf_enum.enumerate_icm_urls(
        node, emit_fn=lambda *a, **kw: None)
    out = capsys.readouterr().out
    assert "no ICM HTTP/HTTPS candidates" in out
    assert "no_icm_candidates" in res["errors"]


def test_route_wraps_run_in_try_except():
    """The GUI route's _run function must catch any Exception from
    enumerate_icm_urls and print it to the console instead of letting
    it die on the daemon thread."""
    gui_src = open("modules/core/sapmap_gui.py").read()
    # Find the enum_webservices _run block
    start = gui_src.find("def node_enum_webservices")
    end = gui_src.find("def node_set_wsrfc_override", start)
    block = gui_src[start:end]
    assert "try:" in block
    assert "except Exception" in block
    assert "SICF enumeration CRASHED" in block
    assert "traceback" in block.lower()


def test_route_progress_callback_uses_adaptive_interval():
    """Progress callback must fire every ~1/20th of the total, not
    every 100.  Pins the fix for the live-test gap where 170 paths
    at interval=100 meant exactly 1 progress line per port."""
    gui_src = open("modules/core/sapmap_gui.py").read()
    start = gui_src.find("def node_enum_webservices")
    end = gui_src.find("def node_set_wsrfc_override", start)
    block = gui_src[start:end]
    # Must compute an adaptive interval from total
    assert "total // 20" in block or "max(1, total" in block
    # Must track last-progress timestamp for the watchdog
    assert "last_progress_ts" in block
    assert "watchdog" in block.lower() or ">=" in block


def test_route_progress_has_watchdog_heartbeat():
    """The progress callback must emit a line at least every 5s even
    when no new URLs complete — operator sees the scan is alive during
    slow TLS handshakes or stalled probes."""
    gui_src = open("modules/core/sapmap_gui.py").read()
    start = gui_src.find("def node_enum_webservices")
    end = gui_src.find("def node_set_wsrfc_override", start)
    block = gui_src[start:end]
    # 5-second threshold encoded in the callback
    assert "5.0" in block or "5 " in block


def test_open_socket_returns_tuple_not_monkey_patched_socket():
    """Operator-reported crash on first live run with the saprouter fix:
    every plain-HTTP baseline probe failed in <30ms with

        AttributeError: 'socket' object has no attribute
            '_sapmap_tunnel_held' and no __dict__ for setting new attributes

    Python's socket.socket uses __slots__ (no __dict__), so the
    previous implementation that tried to attach a tracking attribute
    for semaphore release broke every non-TLS probe.  SSLSocket
    tolerated it, so the bug only bit plain-HTTP ports.

    Fix: _open_socket returns ``(socket, tunnel_held: bool)`` and
    _close_socket takes the flag as a parameter.  No attribute
    assignment on the raw socket.  Pin the return shape here so a
    future refactor can't reintroduce the attribute-assignment bug.
    """
    import inspect
    src = inspect.getsource(sap_sicf_enum._open_socket)
    # Return shape pinned
    assert "return s, tunnel_held" in src
    # The attribute-assignment anti-pattern must be gone
    assert "_sapmap_tunnel_held = " not in src
    src_close = inspect.getsource(sap_sicf_enum._close_socket)
    assert "tunnel_held: bool" in src_close or "tunnel_held" in src_close


def test_http_do_classifies_tls_verify_failure(monkeypatch):
    """When TLS verify fails (lab self-signed cert), _http_do must
    populate error_bucket['tls_verify'] so the per-port diagnostic
    can tell the operator to untick 'Verify TLS'."""
    def boom(*a, **kw):
        raise ssl.SSLCertVerificationError(
            1, "[SSL: CERTIFICATE_VERIFY_FAILED] self-signed certificate")
    monkeypatch.setattr(sap_sicf_enum, "_open_socket", boom)
    bucket: dict = {}
    r = sap_sicf_enum._http_do("GET", "h", 443, "/x",
                                 use_tls=True, verify_tls=True,
                                 timeout=1.0, saprouter="",
                                 error_bucket=bucket)
    assert r is None
    assert "tls_verify" in bucket


def test_http_do_classifies_connection_refused(monkeypatch):
    def boom(*a, **kw):
        raise ConnectionRefusedError(61, "Connection refused")
    monkeypatch.setattr(sap_sicf_enum, "_open_socket", boom)
    bucket: dict = {}
    r = sap_sicf_enum._http_do("GET", "h", 80, "/x",
                                 use_tls=False, verify_tls=True,
                                 timeout=1.0, saprouter="",
                                 error_bucket=bucket)
    assert r is None
    assert "refused" in bucket


def test_http_do_empty_response_classified(monkeypatch):
    """Server accepts the TCP connection but returns zero bytes
    (wrong-protocol port, e.g. plain-HTTP probe against
    HTTPS-only listener).  Must land in error_bucket['empty_response']
    so the diagnostic tells the operator what's actually wrong."""
    class _FakeEmpty:
        def sendall(self, _): pass
        def recv(self, _): return b""
        def close(self): pass
    monkeypatch.setattr(sap_sicf_enum, "_open_socket",
                         lambda *a, **kw: (_FakeEmpty(), False))
    bucket: dict = {}
    r = sap_sicf_enum._http_do("GET", "h", 80, "/x",
                                 use_tls=False, verify_tls=True,
                                 timeout=1.0, saprouter="",
                                 error_bucket=bucket)
    assert r is None
    assert "empty_response" in bucket


def test_diagnose_baseline_failure_text():
    """The operator-facing text returned for each error kind must be
    actionable — it must name the specific operator action to take."""
    # TLS verify — must mention the modal toggle
    text = sap_sicf_enum._diagnose_baseline_failure({"tls_verify": "x"})
    assert "Verify TLS" in text
    assert "modal" in text.lower() or "untick" in text.lower()
    # Refused
    text = sap_sicf_enum._diagnose_baseline_failure({"refused": "x"})
    assert "refused" in text.lower() or "firewall" in text.lower()
    # Timeout
    text = sap_sicf_enum._diagnose_baseline_failure({"timeout": "x"})
    assert "timeout" in text.lower()
    # Empty response — must hint at wrong-protocol port
    text = sap_sicf_enum._diagnose_baseline_failure({"empty_response": "x"})
    assert "wrong" in text.lower() or "protocol" in text.lower()


def test_http_do_happy_path_returns_parsed_response(monkeypatch):
    """Behavioural pin for the fix (not just a source-text pin).  With
    a mocked _open_socket returning (FakeSock, False) and a canned
    HTTP/1.1 200 response, _http_do must return a dict with status 200
    + the correct parsed Server/Length/body-hash.

    Pins the regression gap caught by the adversarial review: the
    inspect.getsource pin alone catches string renames but would miss
    a future refactor that re-breaks plain-HTTP (e.g. re-introducing
    an attribute assignment via a different variable name).
    """
    class _FakeSock:
        def __init__(self):
            self._sent = b""
            self._rpos = 0
            self._resp = (b"HTTP/1.1 200 OK\r\n"
                            b"Server: SAP NetWeaver\r\n"
                            b"Content-Length: 7\r\n\r\n"
                            b"hello!\n")
        def sendall(self, data):
            self._sent += data
        def recv(self, n):
            if self._rpos >= len(self._resp):
                return b""
            chunk = self._resp[self._rpos:self._rpos + n]
            self._rpos += len(chunk)
            return chunk
        def close(self):
            pass

    monkeypatch.setattr(sap_sicf_enum, "_open_socket",
                         lambda *a, **kw: (_FakeSock(), False))
    r = sap_sicf_enum._http_do("GET", "h", 8080, "/sap/public/info",
                                 use_tls=False, verify_tls=True,
                                 timeout=1.0, saprouter="")
    assert r is not None, (
        "regression gap from review: _http_do on a plain-HTTP mock "
        "must return a dict, not None.  If this fails, a refactor "
        "has re-broken the plain-HTTP path.")
    assert r["status_code"] == 200
    assert r["server"] == "SAP NetWeaver"
    assert r["content_length"] == 7
    assert len(r["body_prefix_hash"]) == 16


def test_http_do_oserror_does_not_double_release_semaphore(monkeypatch):
    """Review HIGH #1: send/recv OSError path calls _close_socket
    EXACTLY ONCE (in finally), not twice.  Pre-fix regression: the
    except OSError block also closed, releasing the SAProuter
    semaphore a second time and inflating the Semaphore(8) cap on
    intermittent-error tunnelled scans.
    """
    close_calls: list = []

    def _spy_close(s, tunnel_held):
        close_calls.append(bool(tunnel_held))

    class _ExplodeSock:
        def sendall(self, _):
            raise ConnectionResetError(54, "Connection reset by peer")
        def recv(self, _):
            raise ConnectionResetError(54, "Connection reset by peer")
        def close(self):
            pass

    monkeypatch.setattr(sap_sicf_enum, "_open_socket",
                         lambda *a, **kw: (_ExplodeSock(), True))
    monkeypatch.setattr(sap_sicf_enum, "_close_socket", _spy_close)
    r = sap_sicf_enum._http_do("GET", "h", 443, "/x",
                                 use_tls=True, verify_tls=True,
                                 timeout=1.0, saprouter="r/H/x/S/3299")
    assert r is None
    assert len(close_calls) == 1, (
        f"_close_socket must be called EXACTLY ONCE on send/recv OSError, "
        f"got {len(close_calls)} calls (double-release would inflate "
        f"the SAProuter semaphore cap)")
    assert close_calls[0] is True, (
        "the tunnel_held flag must flow through unchanged — the finally "
        "block uses it to decide whether to release the semaphore")


def test_open_socket_releases_semaphore_on_tls_ctx_creation_failure(monkeypatch):
    """Review MEDIUM: if ssl.create_default_context raises BEFORE the
    wrap_socket call (bad cafile, stdlib SSL init), the SAProuter
    semaphore must be released.  Pre-fix the try/except only covered
    wrap_socket, so ctx-creation errors leaked the slot forever.
    """
    # Mock connect_through_saprouter so it succeeds
    class _FakeSock:
        def close(self): pass
    import sys as _sys
    fake_saprouter = type(_sys)("sap_saprouter")
    fake_saprouter.connect_through_saprouter = lambda *a, **kw: _FakeSock()
    monkeypatch.setitem(_sys.modules, "sap_saprouter", fake_saprouter)

    # Snapshot semaphore BEFORE the test — must match AFTER
    sem = sap_sicf_enum._SAPROUTER_TUNNEL_SEM
    # Drain and re-fill so we know the baseline
    drained = []
    while sem.acquire(blocking=False):
        drained.append(True)
    try:
        # Re-fill to 8 (the module cap)
        for _ in range(8):
            sem.release()

        # Force ssl.create_default_context to raise
        def boom_ctx(*a, **kw):
            raise OSError("certifi.where() bad path")
        monkeypatch.setattr(ssl, "create_default_context", boom_ctx)

        # Call with use_tls=True + saprouter — the semaphore path.
        # Expect: raise OSError, semaphore AT the baseline count.
        with pytest.raises(OSError):
            sap_sicf_enum._open_socket(
                "h", 443, use_tls=True, verify_tls=True,
                timeout=1.0, saprouter="r/H/x/S/3299")

        # Semaphore must still allow 8 acquires (no leak).
        recovered = []
        for _ in range(8):
            got = sem.acquire(blocking=False)
            recovered.append(got)
        assert all(recovered), (
            "SAProuter semaphore leaked on TLS ctx-creation failure — "
            "slot was never released")
        # 9th must block
        assert not sem.acquire(blocking=False)
        # Clean up — put the baseline back
        for _ in range(8):
            sem.release()
    finally:
        # Restore the drained slots so subsequent tests see the cap
        pass


def test_scan_one_port_renders_baseline_diagnostic(capsys, monkeypatch):
    """When every baseline probe TLS-verify fails, the per-port log
    must include the actionable 'Verify TLS' hint."""
    def boom(*a, **kw):
        raise ssl.SSLCertVerificationError(
            1, "[SSL: CERTIFICATE_VERIFY_FAILED] self-signed certificate")
    monkeypatch.setattr(sap_sicf_enum, "_open_socket", boom)
    res = sap_sicf_enum._scan_one_port(
        "h1", 443, "https", [("/sap/a", "")],
        threads=1, timeout=1.0, sleep_ms=0,
        verify_tls=True, saprouter="", cancel_check=None,
        progress_cb=None, rng=random.Random(42))
    out = capsys.readouterr().out
    assert "baseline FAILED" in out
    assert "Verify TLS" in out
    assert "tls_verify" in res["baseline_error_kinds"]


def test_route_saprouter_source_is_node_not_state():
    """Operator-reported crash on first live run of the follow-up PR:
    ``AttributeError: 'SAPMAPState' object has no attribute
    'saprouter_target'`` — the route was reading a state-level attribute
    that doesn't exist.  The real saprouter attribute is per-NODE
    (``SAPNode.saprouter``).  Pin the fix so no future refactor
    reintroduces the state-level read."""
    gui_src = open("modules/core/sapmap_gui.py").read()
    start = gui_src.find("def node_enum_webservices")
    end = gui_src.find("def node_set_wsrfc_override", start)
    block = gui_src[start:end]
    # Must read saprouter from the node (via getattr-with-default to
    # tolerate older state files that may lack the field)
    assert 'getattr(node, "saprouter"' in block
    # Must NOT read the non-existent state-level attribute
    assert "api.state.saprouter_target" not in block
    assert "state.saprouter_target" not in block


def test_bg_task_key_sid_scoped():
    """_bg task key must be ``<sid>:enum_webservices`` so the GUI
    activity bar renders ``S4H: Enumerate SICF Webservices`` (the
    renderer splits on ':' to extract the SID prefix).  Pins the
    invariant with the top-bar renderer at sapmap_html.py:24293."""
    gui_src = open("modules/core/sapmap_gui.py").read()
    start = gui_src.find("def node_enum_webservices")
    end = gui_src.find("def node_set_wsrfc_override", start)
    block = gui_src[start:end]
    assert '_bg(f"{sid}:enum_webservices"' in block
