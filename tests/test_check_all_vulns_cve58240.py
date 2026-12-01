"""CVE-2026-58240 must run in the no-body "check all vulnerabilities" sweep.

The master sweep (/api/actions/check_all_vulns) builds its check list from
`data.get("checks") or {<default dict>}`. The default dict OMITTED the
cve_58240 key, so every non-GUI caller — the MCP `all_vulns` tool and the
scripted `check_all_vulns` verb, which BOTH POST an empty body — silently
skipped the newest ABAP MS CVE. The GUI, which always sends cve_58240:true
explicitly, was unaffected, which hid the gap. Also: the sweep's completion
summary never inspected the 58240 / MS-info-leak result fields, and MCP had
no standalone all_cve_58240 entry.
"""

import io
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
import modules  # noqa: F401  (registers subpackage paths)
from sapmap_models import SAPNode

_ROOT = Path(__file__).resolve().parent.parent


def _wsgi(app, method, path, body=None):
    raw = json.dumps(body).encode() if body is not None else b""
    environ = {
        "REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": "",
        "SERVER_NAME": "localhost", "SERVER_PORT": "8080",
        "SERVER_PROTOCOL": "HTTP/1.1", "CONTENT_TYPE": "application/json",
        "CONTENT_LENGTH": str(len(raw)),
        "wsgi.version": (1, 0), "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(raw), "wsgi.errors": io.StringIO(),
        "wsgi.multithread": False, "wsgi.multiprocess": False,
        "wsgi.run_once": False,
    }
    cap = {}

    def start_response(status, headers, exc_info=None):
        cap["status"] = status

    chunks = app(environ, start_response)
    out = b"".join(c if isinstance(c, bytes) else str(c).encode()
                   for c in chunks)
    return int(cap.get("status", "200 OK").split()[0]), out.decode()


@pytest.fixture
def api(monkeypatch):
    import sapmap_gui
    a = sapmap_gui.SAPMAPApi()
    app = sapmap_gui.create_app(a)
    a.state.add_node(SAPNode(sid="ABA", ip="10.0.0.1", hostname="a.lab",
                             system_type="ABAP"))
    a.state.add_node(SAPNode(sid="ABB", ip="10.0.0.2", hostname="b.lab",
                             system_type="ABAP"))
    # Run the background sweep synchronously so the spy is deterministic.
    monkeypatch.setattr(sapmap_gui, "_bg", lambda key, label, fn: fn())
    return sapmap_gui, a, app


def test_no_body_sweep_runs_cve_58240(api, monkeypatch):
    """The core bug: a POST with NO checks body must still run CVE-2026-58240
    (this is exactly what MCP all_vulns and scripted check_all_vulns send)."""
    sapmap_gui, _a, app = api
    import sapmap_scanner
    hit = []
    monkeypatch.setattr(sapmap_scanner, "check_cve_2026_58240",
                        lambda node: hit.append(node.sid))
    code, _ = _wsgi(app, "POST", "/api/actions/check_all_vulns")   # no body
    assert code == 200
    assert {"ABA", "ABB"} <= set(hit), \
        "CVE-2026-58240 was skipped in the no-body sweep"


def test_empty_checks_body_also_runs_cve_58240(api, monkeypatch):
    # An explicit empty {} (as _api posts) must also fall through to the
    # default and run the check.
    sapmap_gui, _a, app = api
    import sapmap_scanner
    hit = []
    monkeypatch.setattr(sapmap_scanner, "check_cve_2026_58240",
                        lambda node: hit.append(node.sid))
    code, _ = _wsgi(app, "POST", "/api/actions/check_all_vulns", body={})
    assert code == 200
    assert {"ABA", "ABB"} <= set(hit)


def test_mcp_landscape_wide_has_all_cve_58240():
    src = (_ROOT / "modules/mcp/sapmap_mcp_server.py").read_text()
    assert '"all_cve_58240"' in src
    assert "/api/actions/check_all_cve_58240" in src


def test_sweep_summary_reports_58240_and_ms_info():
    src = (_ROOT / "modules/core/sapmap_gui.py").read_text()
    assert 'hits.append("CVE-2026-58240")' in src
    assert 'hits.append("MS-InfoLeak")' in src


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
