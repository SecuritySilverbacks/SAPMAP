"""Issue #381 PR3 — GUI surfacing + route for the TLS/PQC posture probe.

Source-level pins (the route-behaviour contract is covered by the probe +
findings unit tests; this file pins that every GUI surface is wired and the
route is classified read-only).  test_route_classification_310.py separately
enforces that the new POST route lands in exactly one of WRITE_ROUTES /
READ_ONLY_SAFE.
"""
from __future__ import annotations

import os

import pytest

import sapmap_gui
import sapmap_html


def _gui_src():
    path = os.path.join(os.path.dirname(__file__), "..", "modules", "core",
                        "sapmap_gui.py")
    return open(path, encoding="utf-8").read()


# ---------------------------------------------------------------------------
# Route + read-only classification
# ---------------------------------------------------------------------------

def test_route_registered_and_read_only():
    src = _gui_src()
    assert '@app.route("/api/node/<sid>/check_tls_posture", method="POST")' in src
    assert "def node_check_tls_posture(sid):" in src
    # the unauthenticated external probe must be READ_ONLY_SAFE, never WRITE
    assert "/api/node/<sid>/check_tls_posture" in sapmap_gui.READ_ONLY_SAFE
    assert "/api/node/<sid>/check_tls_posture" not in sapmap_gui.WRITE_ROUTES


def test_route_calls_integrate():
    src = _gui_src()
    # handler must drive the PR2 integration entrypoint
    assert "from sap_tls_pq_probe import integrate_tls_pq_posture" in src


# ---------------------------------------------------------------------------
# HTML / JS surfaces (built page)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def html():
    return sapmap_html.get_html()


def test_ctx_menu_item_present(html):
    assert 'data-action="check_tls_posture"' in html
    assert "Check TLS/PQC Posture" in html


def test_capability_var_and_gating(html):
    assert "const hasTlsPort" in html
    assert "'check_tls_posture':     true," in html             # rules: always enabled
    assert "'check_tls_posture': isSaprouter || !hasTlsPort," in html  # hidden gate


def test_ctx_action_dispatch(html):
    assert "case 'check_tls_posture':" in html
    assert "node/${sid}/check_tls_posture" in html


def test_detail_panel_present(html):
    assert "Re-probe TLS/PQC" in html                 # detail-panel block


def test_tls_posture_is_not_a_suggested_next_step(html):
    # Operator preference: the TLS/PQC probe stays in the Scanning submenu but
    # must NOT be pushed as a recommended next step.
    assert "label: 'Check TLS/PQC Posture'" not in html
    assert "action: 'check_tls_posture'" not in html


def test_label_has_no_cve_token(html):
    # The CVE-first label convention (test_cve_menu_label_format.py) only
    # applies to labels containing a CVE token — the TLS label must not have
    # one, or it would be forced into CVE-first ordering.
    import re
    assert not re.search(r"Check TLS/PQC Posture.{0,40}CVE-\d{4}-\d{3,}", html)
