#!/usr/bin/env python3
"""Regression pins for issue #310 PR B — non-invasive vuln-check variants.

PR B ships three passive detection paths next to the invasive ones:

1. check_gw_vulnerable_passive (sapmap_exploit) — stops at the P2
   F_SAP_INIT reply.  No P3 SAPXPG_START_XPG_LONG, no whoami, no
   process spawn.  Reuses _probe_gw_port_for_xpg with passive_only=True.

2. check_cve_2025_31324_passive (sap_cve_2025_31324) — unauth GET
   to /developmentserver/metadatauploader, classified on status +
   WWW-Authenticate.  Never reaches the deserialiser, no temp file.

3. assess_icmad_passive (sap_cve_2022_22536) — reads SAP Note 3123396's
   fix-boundary table only.  No smuggle probe, no cross-user poisoning.

Each has a scanner-level sibling in sapmap_scanner.py that preserves
the finding-emission / node-stamping contract.  The three new GUI
routes are listed in READ_ONLY_SAFE; the three invasive siblings stay
in WRITE_ROUTES.

Tests here deliberately avoid any real network I/O — HTTP + socket are
mocked.  Scope: pin the branch logic (status→verdict table, patch-table
→ severity table, passive_only early return) + the GUI classification
contract (new routes in READ_ONLY_SAFE, invasive siblings still in
WRITE_ROUTES).
"""

from __future__ import annotations

import io
import json
from unittest.mock import patch

import pytest

import sapmap_gui
import sapmap_mode
from sapmap_models import SAPNode


# ---------------------------------------------------------------------------
# CVE-2025-31324 passive (unauth GET classifier)
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, status, body, www_auth=""):
        self.status = status
        self._body = body if isinstance(body, bytes) else body.encode("latin1")
        self.headers = {"WWW-Authenticate": www_auth} if www_auth else {}

    def read(self, n=None):
        if n is None:
            return self._body
        return self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _mock_urlopen_factory(responses):
    """Return a urlopen replacement that pops responses in sequence."""
    it = iter(responses)

    def _urlopen(req, timeout=None, context=None):
        nxt = next(it)
        if isinstance(nxt, Exception):
            raise nxt
        return _FakeResponse(*nxt)

    return _urlopen


def test_passive_31324_returns_vulnerable_on_200():
    """Unauth GET returning HTTP 200 → vulnerable (Note 3594142 missing)."""
    from sap_cve_2025_31324 import check_cve_2025_31324_passive
    with patch("urllib.request.urlopen",
               _mock_urlopen_factory([(200, "Metadata upload servlet")])):
        r = check_cve_2025_31324_passive("10.0.0.1", 50000, use_https=False)
    assert r["vulnerable"] is True
    assert r["reachable"] is True
    assert r["http_status"] == 200
    assert r["technique"] == "passive-get"
    assert "Note 3594142" in r["evidence"]


def test_passive_31324_returns_patched_on_401_with_www_auth():
    """HTTP 401 with WWW-Authenticate → patched."""
    from sap_cve_2025_31324 import check_cve_2025_31324_passive
    import urllib.error
    # urllib raises HTTPError on 4xx — simulate that.
    err = urllib.error.HTTPError(
        "http://x", 401, "Unauthorized", {}, io.BytesIO(b""))
    err.headers = {"WWW-Authenticate": 'Basic realm="SAP NetWeaver"'}
    with patch("urllib.request.urlopen",
               _mock_urlopen_factory([err])):
        r = check_cve_2025_31324_passive("10.0.0.1", 50000)
    assert r["vulnerable"] is False
    assert r["http_status"] == 401
    assert "Note 3594142 applied" in r["evidence"]
    assert "SAP NetWeaver" in r["www_authenticate"]


def test_passive_31324_returns_not_deployed_on_404():
    """HTTP 404 → VCFRAMEWORK not deployed."""
    from sap_cve_2025_31324 import check_cve_2025_31324_passive
    import urllib.error
    err = urllib.error.HTTPError(
        "http://x", 404, "Not Found", {}, io.BytesIO(b""))
    err.headers = {}
    with patch("urllib.request.urlopen",
               _mock_urlopen_factory([err])):
        r = check_cve_2025_31324_passive("10.0.0.1", 50000)
    assert r["vulnerable"] is False
    assert r["http_status"] == 404
    assert "not deployed" in r["evidence"].lower()


def test_passive_31324_network_error_sets_unreachable():
    """URLError / timeout → unreachable, not vulnerable."""
    from sap_cve_2025_31324 import check_cve_2025_31324_passive
    import urllib.error
    with patch("urllib.request.urlopen",
               _mock_urlopen_factory([urllib.error.URLError("refused")])):
        r = check_cve_2025_31324_passive("10.0.0.1", 50000)
    assert r["vulnerable"] is False
    assert r["reachable"] is False
    assert "network error" in r["evidence"]


def test_passive_31324_url_has_no_query_string():
    """The passive variant drops the ?CONTENTTYPE=MODEL&CLIENT=1 query —
    it's not needed for pure detection and makes the request minimal."""
    from sap_cve_2025_31324 import check_cve_2025_31324_passive
    with patch("urllib.request.urlopen",
               _mock_urlopen_factory([(200, "")])):
        r = check_cve_2025_31324_passive("10.0.0.1", 50000)
    assert "?" not in r["url"], (
        f"Passive GET should use bare servlet path, got url={r['url']!r}")
    assert r["url"].endswith("/developmentserver/metadatauploader")


def test_passive_31324_200_without_body_hint_is_indeterminate():
    """Adversarial-review finding #4: HTTP 200 with no Visual Composer
    body signature is suggestive but not conclusive — it could be a
    catch-all 200 from a Web Dispatcher custom error page, a reverse
    proxy, or a WAF.  The passive variant must not mark vulnerable
    unless the body actually carries a VC signature."""
    from sap_cve_2025_31324 import check_cve_2025_31324_passive
    with patch("urllib.request.urlopen",
               _mock_urlopen_factory([(200, "<html>Service not available</html>")])):
        r = check_cve_2025_31324_passive("10.0.0.1", 50000)
    assert r["vulnerable"] is False, (
        "HTTP 200 without VisualComposer body signature must NOT fire "
        "vulnerable=True (catch-all 200 FP from WD / WAF / reverse proxy)")
    assert r["http_status"] == 200
    assert "indeterminate" in r["evidence"].lower() or \
           "no visual composer signature" in r["evidence"].lower()


def test_passive_31324_200_with_body_hint_fires_vulnerable():
    """Complement to the body-hint-gate test: when the body DOES carry
    a Visual Composer signature, the passive variant must still fire
    vulnerable=True (that's the primary signal)."""
    from sap_cve_2025_31324 import check_cve_2025_31324_passive
    with patch("urllib.request.urlopen",
               _mock_urlopen_factory([(200, "Metadata upload servlet")])):
        r = check_cve_2025_31324_passive("10.0.0.1", 50000)
    assert r["vulnerable"] is True
    assert r["http_status"] == 200
    assert "metadata upload" in r["evidence"].lower()


def test_passive_31324_403_is_not_vulnerable():
    """HTTP 403 (ACL-blocked / Web Dispatcher in front) is distinct from
    401 — the servlet may still be reachable internally.  Not marked
    vulnerable; evidence tells the operator about the ACL gate."""
    from sap_cve_2025_31324 import check_cve_2025_31324_passive
    import urllib.error
    err = urllib.error.HTTPError(
        "http://x", 403, "Forbidden", {}, io.BytesIO(b""))
    err.headers = {}
    with patch("urllib.request.urlopen",
               _mock_urlopen_factory([err])):
        r = check_cve_2025_31324_passive("10.0.0.1", 50000)
    assert r["vulnerable"] is False
    assert r["http_status"] == 403
    assert "ACL" in r["evidence"].upper() or "blocked" in r["evidence"].lower()


# ---------------------------------------------------------------------------
# CVE-2022-22536 passive (patch-table only)
# ---------------------------------------------------------------------------


def test_passive_22536_vulnerable_kernel_returns_info_severity():
    """Kernel 7.53 PL 500 is below fix line 915 → vulnerable verdict."""
    from sap_cve_2022_22536 import assess_icmad_passive
    v = assess_icmad_passive("10.0.0.1", 8000,
                              kernel_release="753",
                              kernel_patch="500",
                              is_web_dispatcher=False)
    assert v["detection_method"] == "patch_table_only"
    assert v["probe"] is None                  # NO smuggle probe ran
    assert v["patch_status"]["status"] == "vulnerable"
    assert v["severity"] == "info"             # non-WD → info
    assert "3123396" in v["summary"]


def test_passive_22536_vulnerable_kernel_on_wd_escalates_to_high():
    """Vulnerable kernel on a Web Dispatcher → HIGH severity."""
    from sap_cve_2022_22536 import assess_icmad_passive
    v = assess_icmad_passive("10.0.0.1", 8000,
                              kernel_release="753",
                              kernel_patch="500",
                              is_web_dispatcher=True)
    assert v["severity"] == "high"
    assert v["patch_status"]["status"] == "vulnerable"


def test_passive_22536_patched_kernel_returns_no_finding():
    """Kernel 7.53 PL 1121 is above fix line 915 → patched; no severity."""
    from sap_cve_2022_22536 import assess_icmad_passive
    v = assess_icmad_passive("10.0.0.1", 8000,
                              kernel_release="753",
                              kernel_patch="1121",
                              is_web_dispatcher=True)
    assert v["patch_status"]["status"] == "fixed"
    assert v["severity"] == ""
    assert "patched" in v["summary"].lower()


def test_passive_22536_unknown_kernel_returns_info_with_opt_in_hint():
    """Kernel not in the table → unknown verdict + hint to run live probe."""
    from sap_cve_2022_22536 import assess_icmad_passive
    v = assess_icmad_passive("10.0.0.1", 8000,
                              kernel_release="999",     # not in table
                              kernel_patch="1",
                              is_web_dispatcher=False)
    assert v["patch_status"]["status"] == "unknown"
    assert v["severity"] == "info"
    assert "live" in v["summary"].lower()      # "run live probe..."


def test_passive_22536_empty_kernel_returns_unknown():
    """Missing kernel info (RFCKERNRL blank) → unknown, not an error."""
    from sap_cve_2022_22536 import assess_icmad_passive
    v = assess_icmad_passive("10.0.0.1", 8000,
                              kernel_release="",
                              kernel_patch="",
                              is_web_dispatcher=False)
    assert v["patch_status"]["status"] == "unknown"
    assert v["severity"] == "info"


# ---------------------------------------------------------------------------
# check_gw passive — passive_only propagation into _probe_gw_port_for_xpg
# ---------------------------------------------------------------------------


def test_probe_gw_port_passive_only_accepts_the_kwarg():
    """Smoke: the new passive_only kwarg is present on
    _probe_gw_port_for_xpg so check_gw_vulnerable_passive can call it."""
    import inspect
    from sapmap_exploit import _probe_gw_port_for_xpg
    sig = inspect.signature(_probe_gw_port_for_xpg)
    assert "passive_only" in sig.parameters
    # Default must remain False so the existing invasive check continues
    # to execute P3/P4 by default.
    assert sig.parameters["passive_only"].default is False


def test_check_gw_vulnerable_passive_without_module_returns_false():
    """Fallback path: when _GW_EXPLOIT_AVAILABLE is False the passive
    helper returns a result-shaped dict / bool without crashing."""
    import sapmap_exploit
    saved = sapmap_exploit._GW_EXPLOIT_AVAILABLE
    try:
        sapmap_exploit._GW_EXPLOIT_AVAILABLE = False
        node = SAPNode(sid="TST", ip="10.0.0.1")
        assert sapmap_exploit.check_gw_vulnerable_passive(node) is False
        # return_detail=True must give the dict shape callers rely on.
        d = sapmap_exploit.check_gw_vulnerable_passive(node, return_detail=True)
        assert d["vulnerable"] is False
        assert d["technique"] == "p1+p2 stop-at-F_SAP_INIT"
        assert "unavailable" in d["detail"]
    finally:
        sapmap_exploit._GW_EXPLOIT_AVAILABLE = saved


def test_passive_check_does_not_set_invasive_flags():
    """Adversarial-review finding #6: a passive false-positive must
    NOT arm the invasive exploit flags that autopwn reads.
    check_cve_2025_31324_passive and check_gw_vulnerable_passive must
    NEVER touch node.cve_2025_31324_vulnerable or node.gw_vulnerable —
    only the invasive sibling sets those, and sapmap_autopwn's phase2
    launcher gates on them to drop payloads / run whoami.

    Pin via source-grep so a future refactor that re-introduces the
    assignment fails CI loudly.
    """
    import os
    here = os.path.dirname(os.path.abspath(__file__))

    with open(os.path.join(here, "..", "modules", "discovery",
                           "sapmap_scanner.py"),
              encoding="utf-8") as f:
        scanner_src = f.read()
    # Find check_cve_2025_31324_passive (not the invasive sibling).
    passive_idx = scanner_src.find("def check_cve_2025_31324_passive")
    assert passive_idx > 0, "passive sibling not found"
    # Find its end (next top-level def or EOF).
    next_def = scanner_src.find("\ndef ", passive_idx + 1)
    assert next_def > passive_idx
    passive_body = scanner_src[passive_idx:next_def]
    assert "cve_2025_31324_vulnerable = True" not in passive_body, (
        "PR B regression: check_cve_2025_31324_passive must not set "
        "node.cve_2025_31324_vulnerable — autopwn reads that flag to "
        "arm the invasive deserialisation exploit (adversarial review "
        "finding #6)")

    with open(os.path.join(here, "..", "modules", "exploitation",
                           "sapmap_exploit.py"),
              encoding="utf-8") as f:
        exploit_src = f.read()
    passive_gw_idx = exploit_src.find("def check_gw_vulnerable_passive")
    assert passive_gw_idx > 0, "passive GW sibling not found"
    next_def_gw = exploit_src.find("\ndef ", passive_gw_idx + 1)
    assert next_def_gw > passive_gw_idx
    passive_gw_body = exploit_src[passive_gw_idx:next_def_gw]
    assert "node.gw_vulnerable = True" not in passive_gw_body, (
        "PR B regression: check_gw_vulnerable_passive must not set "
        "node.gw_vulnerable — autopwn reads that flag to arm "
        "SAPXPG_START_XPG_LONG whoami execution (adversarial review "
        "finding #6)")


def test_check_gw_vulnerable_passive_returns_false_with_no_gw_port():
    """An unlabelled / port-less node → no_gw_port verdict, False."""
    import sapmap_exploit
    node = SAPNode(sid="TST", ip="10.0.0.1")  # no instances → _find_gw_ports_all empty
    d = sapmap_exploit.check_gw_vulnerable_passive(node, return_detail=True)
    assert d["vulnerable"] is False
    assert d["detail"] == "no_gw_port"


# ---------------------------------------------------------------------------
# GUI classification — PR B route layout
# ---------------------------------------------------------------------------


def test_three_passive_routes_in_read_only_safe():
    """The three new passive GUI routes must be in READ_ONLY_SAFE
    and NOT in WRITE_ROUTES — otherwise they'd be denied under
    --read-only, defeating the point of the PR."""
    safe = sapmap_gui.READ_ONLY_SAFE
    write = sapmap_gui.WRITE_ROUTES
    for route in (
        "/api/node/<sid>/check_gw_passive",
        "/api/node/<sid>/check_cve_2025_31324_passive",
        "/api/node/<sid>/check_cve_2022_22536_passive",
    ):
        assert route in safe, (
            f"PR B invariant: passive route {route!r} must be in "
            f"READ_ONLY_SAFE for --read-only operators to run it")
        assert route not in write, (
            f"PR B invariant: passive route {route!r} must NOT be in "
            f"WRITE_ROUTES (the gate would then deny it)")


def test_invasive_siblings_still_in_write_routes():
    """The three invasive routes must STILL be in WRITE_ROUTES so the
    existing gate behaviour is unchanged — PR B adds a passive OPTION,
    it does not loosen the invasive one."""
    write = sapmap_gui.WRITE_ROUTES
    for route in (
        "/api/node/<sid>/check_gw",
        "/api/node/<sid>/check_cve_2025_31324",
        "/api/node/<sid>/check_cve_2022_22536",
    ):
        assert route in write, (
            f"PR B regression: invasive route {route!r} dropped from "
            f"WRITE_ROUTES — this would silently permit it under "
            f"--read-only")


def test_passive_routes_are_registered_on_the_bottle_app():
    """The passive-route Bottle handlers must be registered — a
    dangling entry in READ_ONLY_SAFE with no matching @app.route would
    fail the stale-entries invariant from PR A0 but this test gives a
    directly-readable failure message if the handler was accidentally
    removed."""
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)
    registered = {r.rule for r in app.routes}
    for route in (
        "/api/node/<sid>/check_gw_passive",
        "/api/node/<sid>/check_cve_2025_31324_passive",
        "/api/node/<sid>/check_cve_2022_22536_passive",
    ):
        assert route in registered, (
            f"PR B invariant: passive route {route!r} not registered on "
            f"the live Bottle app (@app.route missing)")


def test_sapnode_kernel_patch_field_roundtrips():
    """SAPNode.kernel_patch (new in PR B) must survive to_dict/from_dict."""
    n = SAPNode(sid="TST", ip="10.0.0.1",
                 kernel="753", kernel_patch="915")
    d = n.to_dict()
    assert d["kernel_patch"] == "915"
    r = SAPNode.from_dict(d)
    assert r.kernel_patch == "915"


def test_sapnode_kernel_patch_defaults_to_empty():
    """Default value is "" so pre-PR-B .sapmap files load cleanly."""
    n = SAPNode(sid="TST", ip="10.0.0.1")
    assert n.kernel_patch == ""
    # from_dict with the field omitted (legacy .sapmap) must succeed.
    legacy_dict = {"sid": "TST", "ip": "10.0.0.1", "kernel": "753"}
    r = SAPNode.from_dict(legacy_dict)
    assert r.kernel_patch == ""


# ---------------------------------------------------------------------------
# Read-only gate — passive routes work, invasive routes still refused
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_mode():
    sapmap_mode.set_read_only(False)
    yield
    sapmap_mode.set_read_only(False)


def _call_app(app, path, method="POST"):
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured["status"] = status

    env = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "SERVER_NAME": "127.0.0.1",
        "SERVER_PORT": "8080",
        "HTTP_HOST": "127.0.0.1:8080",
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(b""),
        "wsgi.errors": __import__("sys").stderr,
        "wsgi.multithread": False,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
        "CONTENT_LENGTH": "0",
    }
    chunks = app(env, start_response)
    body = b"".join(
        c if isinstance(c, (bytes, bytearray)) else c.encode()
        for c in chunks)
    status_code = int(captured["status"].split(" ", 1)[0])
    return status_code, body.decode("utf-8", errors="replace")


def test_passive_route_not_denied_under_read_only():
    """In --read-only mode, a POST to a passive route must NOT get the
    read_only_mode 403 payload (the handler may still return an
    application-level error about a missing node, which is fine)."""
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)
    sapmap_mode.set_read_only(True)
    for path in (
        "/api/node/NOPE/check_gw_passive",
        "/api/node/NOPE/check_cve_2025_31324_passive",
        "/api/node/NOPE/check_cve_2022_22536_passive",
    ):
        status, body = _call_app(app, path, method="POST")
        assert '"read_only_mode"' not in body, (
            f"PR B regression: passive route {path!r} wrongly denied "
            f"under --read-only (status={status}, body={body[:200]!r})")


def test_invasive_route_still_denied_under_read_only():
    """The invasive siblings must still 403 in --read-only (A1 gate)."""
    api = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(api)
    sapmap_mode.set_read_only(True)
    for path in (
        "/api/node/NOPE/check_gw",
        "/api/node/NOPE/check_cve_2025_31324",
        "/api/node/NOPE/check_cve_2022_22536",
    ):
        status, body = _call_app(app, path, method="POST")
        assert status == 403, (
            f"PR B regression: invasive route {path!r} not denied under "
            f"--read-only (status={status})")
        payload = json.loads(body)
        assert payload["error"] == "read_only_mode"


# ---------------------------------------------------------------------------
# RFCKERNPL extraction in /sap/public/info
# ---------------------------------------------------------------------------


def test_query_public_info_extracts_kernel_patch():
    """The /sap/public/info parser now surfaces RFCKERNPL beside
    RFCKERNRL so the passive ICMAD check has a patch level to compare
    against the SAP Note 3123396 fix-boundary table.

    Source-level pin — the extractor dict literal is not easily
    reachable without a full HTTP mock stack, so this test fails the
    PR if the RFCKERNPL key is accidentally removed by a later edit.
    Paired with the test above (SAPNode.kernel_patch roundtrip) and
    the scanner-level passive wrapper's reliance on it, the chain
    end-to-end is covered."""
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "modules", "discovery",
                           "sapmap_scanner.py"),
              encoding="utf-8") as f:
        src = f.read()
    assert '"kernel_patch": _field("RFCKERNPL")' in src, (
        "PR B regression: /sap/public/info extractor must surface "
        "RFCKERNPL as kernel_patch — the passive ICMAD check reads this")
    # Also pin the info-dict initializer so the key isn't present only
    # in the local dict comprehension at the extractor site.
    assert '"kernel_patch": "",' in src, (
        "PR B regression: enrich_system_info's info dict must include "
        '"kernel_patch" so the per-source merge loop can fill it from '
        "the /sap/public/info parser without a KeyError")
