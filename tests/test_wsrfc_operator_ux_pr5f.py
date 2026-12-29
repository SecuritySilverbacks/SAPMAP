"""PR 5f of #305 — operator-UX for wsRFC transport failures.

Covers the five fixes:

1. ``_wsrfc_params_for`` returns ``_ws_scheme`` (operator log honesty).
2. ``_wsrfc_resolve_route`` honours the new ``node.wsrfc_disabled`` flag
   (pin a node on classic CPIC permanently).
3. ``_get_connection`` catches ``SSLError`` / ``ConnectionError`` /
   ``OSError`` / ``socket.timeout`` on wsRFC dial, stamps
   ``node.wsrfc_last_dial_error``, and re-raises with the three
   operator-remedy lines (no auto-fallback — would downgrade a secret-
   bearing request, project memory ``btp_tls_certifi_238``).
4. REST ``/api/node/<sid>/set_wsrfc_override`` keep-if-missing semantic
   for ``wsrfc_override`` + accepts ``wsrfc_disabled``.
5. GUI port-chip tooltip prefers stored service label (``labelForSapService``)
   over port arithmetic (``describeSapPort``) + ``trust_wsrfc_cert`` /
   ``disable_wsrfc`` ctx-menu actions + detail-panel surfacing of
   ``wsrfc_tls_verify`` / ``wsrfc_disabled`` / ``wsrfc_last_dial_error``.
"""
from __future__ import annotations

import socket
import ssl
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import sapmap_rfc
from sapmap_models import SAPNode


# ---------------------------------------------------------------------------
# (1) _wsrfc_params_for returns _ws_scheme — operator-log honesty
# ---------------------------------------------------------------------------

def _mk_node(**kw) -> SAPNode:
    n = SAPNode(sid=kw.pop("sid", "S4H"), ip=kw.pop("ip", "1.2.3.4"))
    for k, v in kw.items():
        setattr(n, k, v)
    return n


def test_params_for_full_url_override_wss_scheme_preserved():
    """Full-URL override ``wss://...`` → ``_ws_scheme == "wss"``."""
    n = _mk_node(wsrfc_override="wss://proxy.example:44300/sap/bc/rfc",
                 wsrfc_available=True)
    p = sapmap_rfc._wsrfc_params_for(n)
    assert p["_ws_scheme"] == "wss"
    assert p["wshost"] == "proxy.example"
    assert p["wsport"] == 44300


def test_params_for_full_url_override_ws_scheme_preserved():
    """Full-URL override ``ws://...`` → ``_ws_scheme == "ws"`` — this is
    the honesty fix.  Pre-5f, the log always printed ``wss://`` even
    when the operator supplied ``ws://``."""
    n = _mk_node(wsrfc_override="ws://192.168.2.209:8080/sap/bc/rfc",
                 wsrfc_available=True)
    p = sapmap_rfc._wsrfc_params_for(n)
    assert p["_ws_scheme"] == "ws"
    assert p["wsport"] == 8080


def test_params_for_scanner_verdict_scheme_from_info():
    """Scanner-verdict branch picks up ``wsrfc_info["scheme"]``."""
    # PR 5g — wsRFC is opt-in; this test exercises the wsRFC route.
    n = _mk_node(wsrfc_available=True, wsrfc_opt_in=True,
                 wsrfc_info={"scheme": "ws", "host": "1.2.3.4",
                             "port": 8080, "path": "/sap/bc/rfc"})
    p = sapmap_rfc._wsrfc_params_for(n)
    assert p["_ws_scheme"] == "ws"


def test_params_for_scanner_verdict_defaults_to_wss_when_scheme_missing():
    """Legacy ``.sapmap`` without ``wsrfc_info["scheme"]`` → safe default
    ``wss`` (tls_verify default is True so this matches what the dial
    actually does)."""
    # PR 5g — wsRFC is opt-in; this test exercises the wsRFC route.
    n = _mk_node(wsrfc_available=True, wsrfc_opt_in=True,
                 wsrfc_info={"host": "1.2.3.4", "port": 443,
                             "path": "/sap/bc/rfc"})
    p = sapmap_rfc._wsrfc_params_for(n)
    assert p["_ws_scheme"] == "wss"


def test_params_for_ws_scheme_is_not_a_saprfclib_kwarg():
    """``_ws_scheme`` is a SAPMAP-internal marker; saprfclib would reject
    it as an unknown connect() kwarg.  PR 5f pops it in _get_connection
    before passing to the backend, so the key MUST be present in the
    dict (to be popped) and the caller MUST not forget to pop it."""
    # PR 5g — wsRFC is opt-in; this test exercises the wsRFC route.
    n = _mk_node(wsrfc_available=True, wsrfc_opt_in=True,
                 wsrfc_info={"scheme": "wss", "host": "h", "port": 443,
                             "path": "/sap/bc/rfc"})
    p = sapmap_rfc._wsrfc_params_for(n)
    assert "_ws_scheme" in p, \
        "_ws_scheme missing from payload — operator log formatter can't derive the real scheme"


# ---------------------------------------------------------------------------
# (2) wsrfc_disabled honoured by the dispatch helper + resolve_route
# ---------------------------------------------------------------------------

def test_wsrfc_disabled_short_circuits_params_for():
    """``wsrfc_disabled=True`` → empty params even with a confirmed
    scanner verdict.  That routes _wsrfc_resolve_route to LEGACY."""
    n = _mk_node(wsrfc_available=True,
                 wsrfc_info={"scheme": "wss", "host": "h", "port": 443,
                             "path": "/sap/bc/rfc"},
                 wsrfc_disabled=True)
    assert sapmap_rfc._wsrfc_params_for(n) == {}


def test_wsrfc_disabled_still_disables_full_url_override():
    """The opt-out wins over an operator override too — the operator
    typed ``wsrfc_disabled=True`` AFTER setting an override, so the
    newer choice holds.  Keeps semantics simple: one switch, one meaning."""
    n = _mk_node(wsrfc_available=True,
                 wsrfc_override="wss://alt.example:443/sap/bc/rfc",
                 wsrfc_disabled=True)
    assert sapmap_rfc._wsrfc_params_for(n) == {}


def test_resolve_route_wsrfc_disabled_returns_legacy():
    """With ``wsrfc_disabled=True`` and no prefer → LEGACY."""
    n = _mk_node(wsrfc_available=True,
                 wsrfc_info={"scheme": "wss", "host": "h", "port": 443,
                             "path": "/sap/bc/rfc"},
                 wsrfc_disabled=True)
    route, _ = sapmap_rfc._wsrfc_resolve_route(n, prefer="")
    assert route == sapmap_rfc.WSRFC_ROUTE_LEGACY


def test_resolve_route_wsrfc_disabled_with_prefer_wsrfc_errors_with_hint():
    """``prefer='wsrfc' + wsrfc_disabled=True`` → ERROR whose message
    tells the operator which flag to clear."""
    n = _mk_node(wsrfc_available=True,
                 wsrfc_info={"scheme": "wss", "host": "h", "port": 443,
                             "path": "/sap/bc/rfc"},
                 wsrfc_disabled=True)
    route, reason = sapmap_rfc._wsrfc_resolve_route(n, prefer="wsrfc")
    assert route == sapmap_rfc.WSRFC_ROUTE_ERROR
    assert "wsrfc_disabled" in str(reason), \
        f"Error must name the opt-out flag so operator knows what to clear; got {reason!r}"


# ---------------------------------------------------------------------------
# (3) _get_connection SSL/network error → stamp + hard-fail with remedies
# ---------------------------------------------------------------------------

class _FakeOpenRaisingConn:
    """Fake RFCConnection whose open() raises a canned exception — used
    to drive the wsRFC SSL / network catch branch in _get_connection
    without a real network dial."""
    def __init__(self, sdk_path=None, exc=None, **params):
        self._params = params
        self._exc = exc
        self.closed = False

    def open(self):
        raise self._exc

    def close(self):
        self.closed = True


def _call_get_connection_with_wsrfc(monkeypatch, exc, prefer=""):
    """Helper: wire a node with a confirmed scanner wsRFC verdict + mock
    the pure backend to raise ``exc`` on open(), then call _get_connection."""
    node = SAPNode(sid="S4H", ip="192.168.2.209")
    # Give the connection search something to find — instance 00 on that IP
    # so _get_connection picks a host.
    from sapmap_models import InstanceInfo, Credentials
    node.instances = [InstanceInfo(hostname="s4hanadev", instance_nr="00",
                                   ports={3300: "gateway", 8000: "icm_https"})]
    node.wsrfc_available = True
    node.wsrfc_info = {"scheme": "wss", "host": "192.168.2.209",
                       "port": 8000, "path": "/sap/bc/rfc"}
    # PR 5g — wsRFC is opt-in; exercise wsRFC branch here.
    node.wsrfc_opt_in = True
    creds = Credentials(username="SAPMAP00", password="x", client="001",
                        instance_nr="00")

    def _fake_pure_backend():
        def _ctor(sdk_path=None, **params):
            return _FakeOpenRaisingConn(sdk_path=sdk_path, exc=exc, **params)
        return _ctor

    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend", _fake_pure_backend)
    # Also patch the default NW SDK backend so if the test path ever
    # falls through to classic CPIC, we fail loudly (we WANT to see that
    # the wsRFC error path doesn't quietly fall back).
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: (lambda **k: pytest.fail("NW SDK backend used — "
                                                          "PR 5f must hard-fail wsRFC errors, not fall back")))

    return node, creds, lambda: sapmap_rfc._get_connection(node, creds, prefer=prefer)


def test_get_connection_wsrfc_ssl_cert_error_hard_fails_with_remedies(monkeypatch):
    """SSLError on wsRFC dial → RuntimeError naming all three remedies
    + stamps node.wsrfc_last_dial_error.  Does NOT fall back to CPIC."""
    exc = ssl.SSLError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] "
                           "certificate verify failed: self-signed certificate")
    node, creds, call = _call_get_connection_with_wsrfc(monkeypatch, exc)
    with pytest.raises(RuntimeError) as ei:
        call()
    msg = str(ei.value)
    assert "wsRFC dial failed" in msg
    assert "CERTIFICATE_VERIFY_FAILED" in msg or "self-signed" in msg
    # The three remedies — operator can act on any of them.
    assert "Trust wsRFC cert" in msg
    assert "Disable wsRFC" in msg
    assert "wsrfc_override" in msg
    # Downgrade-concern invariant: the message must EXPLAIN why we don't
    # auto-fall-back — otherwise the operator thinks it's a bug and asks
    # for the downgrade, defeating the fail-closed posture.
    assert "btp_tls_certifi_238" in msg or "downgrade" in msg.lower(), \
        "Error must explain WHY no auto-fallback — else operator requests one"
    assert node.wsrfc_last_dial_error, "wsrfc_last_dial_error must be stamped"
    assert "SSLError" in node.wsrfc_last_dial_error


def test_get_connection_wsrfc_connection_error_hard_fails(monkeypatch):
    """ConnectionError (refused / reset) also hard-fails cleanly."""
    exc = ConnectionRefusedError("Connection refused on wsRFC dial")
    _, _, call = _call_get_connection_with_wsrfc(monkeypatch, exc)
    with pytest.raises(RuntimeError) as ei:
        call()
    assert "ConnectionRefusedError" in str(ei.value)


def test_get_connection_wsrfc_socket_timeout_hard_fails(monkeypatch):
    """socket.timeout — classic network stall — also hard-fails."""
    exc = socket.timeout("wsRFC handshake timed out")
    _, _, call = _call_get_connection_with_wsrfc(monkeypatch, exc)
    with pytest.raises(RuntimeError) as ei:
        call()
    msg = str(ei.value)
    assert "wsRFC dial failed" in msg
    # socket.timeout IS-A OSError in py3.10+, so the type name may be
    # "TimeoutError" after the alias — either is fine, just not a bare
    # propagation of socket.timeout up through _get_connection.


def test_get_connection_wsrfc_success_clears_stale_last_dial_error(monkeypatch):
    """Successful wsRFC dial clears any lingering wsrfc_last_dial_error
    from a prior failure — prevents a stale red row in the GUI."""
    node = SAPNode(sid="S4H", ip="192.168.2.209")
    from sapmap_models import InstanceInfo, Credentials
    node.instances = [InstanceInfo(hostname="h", instance_nr="00",
                                   ports={3300: "gateway", 8000: "icm_https"})]
    node.wsrfc_available = True
    node.wsrfc_info = {"scheme": "wss", "host": "192.168.2.209", "port": 8000,
                       "path": "/sap/bc/rfc"}
    node.wsrfc_last_dial_error = "SSLError: CERTIFICATE_VERIFY_FAILED (prior run)"
    creds = Credentials(username="SAPMAP00", password="x", client="001",
                        instance_nr="00")

    class _OkConn:
        def __init__(self, sdk_path=None, **params): pass
        def open(self): return
        def close(self): return

    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _OkConn)
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _OkConn)
    sapmap_rfc._get_connection(node, creds)
    assert node.wsrfc_last_dial_error == "", \
        "successful wsRFC dial must clear the stale error marker"


# ---------------------------------------------------------------------------
# (4) Model + to_dict / from_dict round-trip for new fields
# ---------------------------------------------------------------------------

def test_sapnode_defaults_pr5f_fields():
    n = SAPNode(sid="X")
    assert n.wsrfc_disabled is False
    assert n.wsrfc_last_dial_error == ""


def test_sapnode_round_trip_pr5f_fields():
    n = SAPNode(sid="X", wsrfc_disabled=True,
                wsrfc_last_dial_error="SSLError: self-signed")
    d = n.to_dict()
    assert d["wsrfc_disabled"] is True
    assert d["wsrfc_last_dial_error"] == "SSLError: self-signed"
    back = SAPNode.from_dict(d)
    assert back.wsrfc_disabled is True
    assert back.wsrfc_last_dial_error == "SSLError: self-signed"


def test_sapnode_back_compat_pr5f_fields_absent():
    """Loading an old ``.sapmap`` without the new fields must not crash."""
    d = {"sid": "X"}  # legacy minimal shape
    back = SAPNode.from_dict(d)
    assert back.wsrfc_disabled is False
    assert back.wsrfc_last_dial_error == ""


# ---------------------------------------------------------------------------
# (5) GUI assertions — chip tooltip helper + ctx-menu triad
# ---------------------------------------------------------------------------

_HTML_PATH = Path(__file__).resolve().parent.parent / "modules" / "core" / "sapmap_html.py"


def test_js_label_for_sap_service_helper_present():
    """PR 5f — new JS helper that maps scanner-written service slugs
    (``'icm_https'``) to canonical descriptions."""
    src = _HTML_PATH.read_text()
    assert "function labelForSapService(" in src
    # Confirms the helper collapses gateway_snc_verified to gateway_snc
    # for lookup — scanner emits both.
    assert "gateway_snc_verified" in src


def test_js_open_ports_tooltip_prefers_stored_service_label():
    """PR 5f — Open Ports pill MUST read ``labelForSapService(entry.svc)``
    first, with ``describeSapPort(p, entry.nr)`` only as the fallback."""
    src = _HTML_PATH.read_text()
    assert "labelForSapService(entry.svc) || describeSapPort(p, entry.nr)" in src, \
        "chip tooltip must prefer stored svc label; arithmetic is the fallback"
    # Regression guard: the old call-site must be gone, else the renderer
    # could still fall into the collapsed-row bug on operator-remapped ports.
    assert "describeSapPort(p, portInst.get(p))" not in src, \
        "old pre-5f tooltip wire present — port 8000-as-HTTPS would still mislabel"


def test_ctx_menu_entries_trust_cert_and_disable_wsrfc_present():
    src = _HTML_PATH.read_text()
    assert 'data-action="trust_wsrfc_cert"' in src
    assert 'data-action="disable_wsrfc"' in src


def test_ctx_menu_triad_entries_wired():
    """PR 5f — enabled + hidden entries exist per the
    gui_context_menu_hidden_dict memory."""
    src = _HTML_PATH.read_text()
    # enabled rules (operator config — always offer)
    assert "'trust_wsrfc_cert':      true," in src
    assert "'disable_wsrfc':         true," in src
    # hidden rules (SAProuter has no ICM at all)
    assert "'trust_wsrfc_cert':  isSaprouter," in src
    assert "'disable_wsrfc':     isSaprouter," in src
    # dispatcher cases
    assert "case 'trust_wsrfc_cert':" in src
    assert "case 'disable_wsrfc':" in src


def test_detail_panel_surfaces_wsrfc_tls_verify_disabled_and_error():
    src = _HTML_PATH.read_text()
    assert "wsrfc_tls_verify === false" in src
    assert "wsrfc_disabled === true" in src
    assert "wsrfc_last_dial_error" in src


def test_wsrfc_override_modal_has_tls_insecure_checkbox():
    """PR 5f — the modal exposes the TLS-verify toggle (closes the
    PR 3 "GUI knob deferred" item)."""
    src = _HTML_PATH.read_text()
    assert 'id="wsrfc-tls-insecure-input"' in src
    assert "wsrfc_tls_verify: !insecure" in src


# ---------------------------------------------------------------------------
# (6) REST handler semantics
# ---------------------------------------------------------------------------

_GUI_PATH = Path(__file__).resolve().parent.parent / "modules" / "core" / "sapmap_gui.py"


def test_rest_handler_keep_if_missing_override():
    """PR 5f — the REST handler only touches ``wsrfc_override`` when the
    key is PRESENT in the request body.  A missing key leaves the
    operator's pinned URL untouched (ctx-menu single-toggle flows)."""
    src = _GUI_PATH.read_text()
    # Pin the key-presence check; easy to accidentally revert to
    # `node.wsrfc_override = data.get(...) or ""`.
    assert 'if "wsrfc_override" in data:' in src, \
        "keep-if-missing semantic must gate the override overwrite"


def test_rest_handler_accepts_wsrfc_disabled():
    src = _GUI_PATH.read_text()
    assert 'if "wsrfc_disabled" in data' in src
    assert "node.wsrfc_disabled = disabled" in src


def test_rest_handler_response_includes_all_three_fields():
    src = _GUI_PATH.read_text()
    # The dispatcher case in the GUI reads these back from the response.
    assert '"wsrfc_disabled": node.wsrfc_disabled' in src
    assert '"wsrfc_tls_verify": node.wsrfc_tls_verify' in src
    assert '"wsrfc_override": node.wsrfc_override' in src


# ---------------------------------------------------------------------------
# (7) Review-finding regression guards (PR 5f adversarial-review follow-ups)
# ---------------------------------------------------------------------------

def test_ctx_menu_trust_wsrfc_cert_toggle_flips_value():
    """Review finding #1 regression guard — the GUI ctx-menu toggle MUST
    actually flip ``wsrfc_tls_verify``.  Pre-fix the formula was
    ``!currentlyInsecure`` which always re-asserted the current state
    (no-op).  Pin the correct formula so a future refactor can't silently
    revert the fix."""
    src = _HTML_PATH.read_text()
    # The ONE formula that correctly flips:
    assert "const currentlyVerifying = (nw.wsrfc_tls_verify !== false);" in src
    assert "const next = !currentlyVerifying;" in src
    # Guard against the three known-wrong formulas making a silent return:
    assert "const next = !currentlyInsecure;" not in src, \
        "pre-fix no-op formula detected — ctx-menu toggle would re-assert current state"


def test_modal_save_confirms_newly_ticked_insecure_box():
    """Review finding #2 regression guard — the modal-save path must
    require confirm() when the operator NEWLY ticks the insecure box
    (seed was secure, save flips insecure), matching the ctx-menu guard."""
    src = _HTML_PATH.read_text()
    # Pin the seed-vs-new comparison.
    assert "_wsrfcInsecureSeed" in src
    assert "insecure && !_wsrfcInsecureSeed" in src
    # Pin the confirm() wrapper fires in saveWsrfcOverride (one of several).
    assert "Disable TLS cert verification for wsRFC dials on" in src


def test_ctx_menu_toggles_emit_toast_for_visual_confirmation():
    """Review finding #2 fix — both ctx-menu toggles must emit a toast
    so operators see that a security-sensitive flip succeeded.
    The insecure flip uses the 'warn' severity."""
    src = _HTML_PATH.read_text()
    # trust_wsrfc_cert toast
    assert "wsRFC TLS verify DISABLED for" in src
    assert "wsRFC TLS verify re-enabled for" in src
    # disable_wsrfc toast — PR 5g reworded to distinguish hard-off from
    # the opt-in default, but the "classic CPIC" substring stays as the
    # anchor for the operator-visible outcome.
    assert "wsRFC DISABLED" in src and "classic CPIC" in src
    # severity — 'warn' when turning OFF cert verify (most dangerous)
    assert "'info' : 'warn'" in src or '"info" : "warn"' in src


def test_canonical_label_matches_across_surfaces():
    """Review finding #3 regression guard — the canonical ctx-menu label
    is 'Trust wsRFC cert for this host', and the error message's quoted
    remedy (a) must exactly match it so an operator can ⌘F for the quote
    and land on the menu item."""
    gui_src = _HTML_PATH.read_text()
    rfc_src = (Path(__file__).resolve().parent.parent / "modules" /
               "discovery" / "sapmap_rfc.py").read_text()
    # Ctx-menu item text uses the canonical label (not "insecure toggle").
    # Icon unified to the gear (&#9881;) in the 2026-12-29 Settings-submenu
    # consistency pass (all Settings items share the gear except the
    # Enable/Disable-wsRFC on/off pair); the canonical LABEL is what matters
    # for the ⌘F-the-error-quote workflow.
    assert "&#9881; Trust wsRFC cert for this host</div>" in gui_src
    # Error message quotes the canonical label.
    assert "'Trust wsRFC cert for this host'" in rfc_src


def test_rest_handler_clears_last_dial_error_on_posture_write():
    """Review finding #5 regression guard — when the operator writes any
    of the three wsRFC posture flags, the REST handler clears
    ``wsrfc_last_dial_error``.  Otherwise the GUI red row and cred-modal
    banner persist forever after remedy (b)."""
    src = _GUI_PATH.read_text()
    assert "_wrote_posture = any(k in data for k in" in src
    assert '("wsrfc_override", "wsrfc_tls_verify",' in src
    assert 'node.wsrfc_last_dial_error = ""' in src


def test_rest_handler_response_includes_last_dial_error():
    """Review finding #5 — the response should surface the cleared state
    so the GUI can immediately re-render without waiting for a poll."""
    src = _GUI_PATH.read_text()
    assert '"wsrfc_last_dial_error": node.wsrfc_last_dial_error' in src


def test_cred_modal_banner_has_wsrfc_disabled_third_variant():
    """Review finding #6 regression guard — the cred-modal pre-flight
    banner must distinguish 3 states (not-detected / available-TLS /
    available-but-DISABLED).  Pre-fix the disabled case collapsed into
    'display: none', hiding operator intent."""
    src = _HTML_PATH.read_text()
    assert "wsrfcDisabled = hasWsrfcEndpoint && !!n.wsrfc_disabled" in src
    assert "wsRFC detected but DISABLED" in src
    assert "else if (wsrfcDisabled)" in src


def test_legacy_route_logs_wsrfc_disabled_opt_out():
    """Review finding #7 regression guard — the LEGACY branch of
    ``_get_connection`` must print a proof-of-effect line when
    ``wsrfc_disabled=True`` IS the reason the dispatcher landed in
    legacy (vs "wsRFC never detected").  Operator has no other signal."""
    rfc_src = (Path(__file__).resolve().parent.parent / "modules" /
               "discovery" / "sapmap_rfc.py").read_text()
    assert "operator-disabled — routing via classic CPIC" in rfc_src
    assert 'wsrfc_disabled=True' in rfc_src


def test_get_connection_logon_error_not_wrapped_as_wsrfc_tls_remedy(monkeypatch):
    """Review finding #8 regression guard — a LogonError (bad password)
    on the wsRFC dial must re-raise UNWRAPPED so the operator sees the
    real cause.  Pre-fix, `_wsrfc_catch` included RFCError and wrapped
    LogonError with misleading "Trust wsRFC cert / Disable wsRFC"
    remedies."""
    from sap_rfc_pure import LogonError
    exc = LogonError("Name or password is incorrect (repeat logon)")
    node, creds, call = _call_get_connection_with_wsrfc(monkeypatch, exc)
    with pytest.raises(LogonError) as ei:
        call()
    # Verify the raised error is still LogonError (not wrapped in RuntimeError)
    assert isinstance(ei.value, LogonError)
    assert "password" in str(ei.value).lower() or "logon" in str(ei.value).lower()
    # Error IS stamped on the node so the GUI still surfaces it.
    assert "LogonError" in node.wsrfc_last_dial_error


def test_get_connection_wsrfc_embedded_logon_failure_gets_crisp_remedy(monkeypatch):
    """PR 5h follow-up (2026-12-14 lab bug): a wsRFC LOGON that
    authenticated but whose embedded RFCPING was rejected
    ("Name or password is incorrect (repeat logon)" from the server's
    embedded-call auth check — ``ABAPRuntimeError`` wrapping saprfclib's
    ``AbapSystemFailure``) must be intercepted at the dial seam with a
    crisp "flip Disable wsRFC → classic CPIC works" remedy.

    Before this fix, the error landed at ``ping_verbose`` with no wsRFC
    context, telling the operator nothing about WHY wsRFC failed when
    classic CPIC works with the same creds.

    The error message does NOT commit to a single root cause — the lab
    screenshot from USR02 disconfirmed the initial CODVN=H hypothesis
    (joris had CODVN=H populated and classic CPIC accepted it), so the
    message instead names a short list of contributing factors
    (password expiration, security policy, user type, PWDSALTEDHASH
    state) and lets the operator diagnose via SU01.
    """
    from sap_rfc_pure import ABAPRuntimeError
    # Simulate the exact server message saprfclib surfaces when the
    # embedded RFCPING fails after the LOGON authenticated.  Our
    # intercept keys on the "LOGON authenticated but the function call
    # embedded" prefix.
    exc = ABAPRuntimeError(
        "the wRFC LOGON authenticated but the function call embedded "
        "in it failed: Name or password is incorrect (repeat logon)"
    )
    node, creds, call = _call_get_connection_with_wsrfc(monkeypatch, exc)
    with pytest.raises(RuntimeError) as ei:
        call()
    msg = str(ei.value)
    # Intercepted + reclassified — distinct from the transport-failure
    # "wsRFC dial failed" wording.
    assert "wsRFC LOGON authenticated" in msg
    assert "embedded RFCPING was rejected" in msg
    # Names the Disable-wsRFC remedy as RECOMMENDED (lab-verified).
    assert "Disable wsRFC" in msg
    assert "RECOMMENDED" in msg
    # Names the honest list of contributing factors (not a single
    # root cause — the CODVN=H hypothesis was disconfirmed by a
    # 2026-12-14 lab screenshot where the user had CODVN=H populated).
    assert "password_expiration_time" in msg or "expiration" in msg.lower()
    assert "SECURITY POLICY" in msg or "SU01" in msg
    # Still names the fail-closed posture — no auto-fallback.
    assert "btp_tls_certifi_238" in msg or "downgrade" in msg.lower()
    # Stamped on the node so the GUI still surfaces it.
    assert "ABAPRuntimeError" in node.wsrfc_last_dial_error


def test_get_connection_wsrfc_forces_logon_via_get_attributes(monkeypatch):
    """PR 5h follow-up — saprfclib defers the wsRFC LOGON to the first
    function call (``_ensure_ws_session`` fires on ping / get_attributes
    / call).  SAPMAP must force the deferred LOGON at the dial seam so
    embedded-RFCPING errors surface with wsRFC context, not downstream
    at ping_verbose where the operator can't tell transport from
    credential."""
    seen = {"open": False, "get_attributes": False}

    class _LoggingConn:
        def __init__(self, sdk_path=None, **params):
            self.params = params
        def open(self):
            seen["open"] = True
        def get_attributes(self):
            seen["get_attributes"] = True
            return {"sysId": "S4H"}
        def close(self):
            pass
        def __enter__(self): return self
        def __exit__(self, *a): return False

    node = SAPNode(sid="S4H", ip="192.168.2.209")
    from sapmap_models import InstanceInfo, Credentials
    node.instances = [InstanceInfo(hostname="s4hanadev", instance_nr="00",
                                    ports={3300: "gateway", 8000: "icm_https"})]
    node.wsrfc_available = True
    node.wsrfc_opt_in = True
    node.wsrfc_info = {"scheme": "wss", "host": "192.168.2.209",
                        "port": 8000, "path": "/sap/bc/rfc"}
    creds = Credentials(username="SAPMAP00", password="x", client="001",
                        instance_nr="00")
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _LoggingConn)
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _LoggingConn)
    sapmap_rfc._get_connection(node, creds)
    assert seen["open"], "wsRFC eager-dial must call open()"
    assert seen["get_attributes"], \
        "wsRFC eager-dial must call get_attributes() to force the deferred LOGON"


def test_get_connection_wsrfc_disabled_clears_stale_last_dial_error(monkeypatch):
    """Review finding #5/#7 regression guard — when the operator flips
    ``wsrfc_disabled=True`` and the dispatcher takes LEGACY, any stale
    ``wsrfc_last_dial_error`` from an earlier wsRFC failure should be
    cleared.  Otherwise the GUI red row sticks around forever."""
    node = SAPNode(sid="S4H", ip="192.168.2.209")
    from sapmap_models import InstanceInfo, Credentials
    node.instances = [InstanceInfo(hostname="h", instance_nr="00",
                                   ports={3300: "gateway", 8000: "icm_https"})]
    node.wsrfc_available = True
    node.wsrfc_info = {"scheme": "wss", "host": "192.168.2.209", "port": 8000,
                       "path": "/sap/bc/rfc"}
    # Flip the operator-opt-out:
    node.wsrfc_disabled = True
    node.wsrfc_last_dial_error = "SSLError: CERTIFICATE_VERIFY_FAILED (from prior wsRFC attempt)"
    creds = Credentials(username="SAPMAP00", password="x", client="001",
                        instance_nr="00")
    # The classic CPIC backend is the one that will fire now; make it a no-op.
    class _OkConn:
        def __init__(self, sdk_path=None, **params): pass
        def open(self): return
        def close(self): return
        def __enter__(self): return self
        def __exit__(self, *a): return False
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend", lambda: _OkConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend", lambda: _OkConn)
    sapmap_rfc._get_connection(node, creds)
    assert node.wsrfc_last_dial_error == "", \
        "LEGACY-branch after wsrfc_disabled=True must clear the stale wsRFC error"


# ---------------------------------------------------------------------------
# (8) Review-finding regression guards: scripting + MCP parity
# ---------------------------------------------------------------------------

def test_scripting_accepts_wsrfc_disabled():
    """Review finding #9 regression guard — the scripting dispatcher
    must forward ``step['wsrfc_disabled']`` to the REST endpoint."""
    import sapmap_script as _script
    # Build a scripted set_wsrfc_override step with wsrfc_disabled
    step = {"action": "set_wsrfc_override",
            "target": "S4H",
            "wsrfc_override": "",
            "wsrfc_disabled": True}
    method, path, body, _ = _script._map_step(step)
    assert body.get("wsrfc_disabled") is True


def test_mcp_configure_system_accepts_wsrfc_disabled():
    """Review finding #9 regression guard — MCP configure_system must
    accept and forward ``wsrfc_disabled``."""
    src = (Path(__file__).resolve().parent.parent / "modules" / "mcp" /
           "sapmap_mcp_server.py").read_text()
    # Parameter declared on the tool
    assert "wsrfc_disabled: str = \"\"" in src
    # Forwarded to the REST endpoint
    assert '"wsrfc_disabled": d' in src


def test_scripting_still_accepts_wsrfc_tls_verify():
    """Regression: PR 5f's new wsrfc_disabled branch must NOT drop the
    existing wsrfc_tls_verify forwarding."""
    import sapmap_script as _script
    step = {"action": "set_wsrfc_override",
            "target": "S4H",
            "wsrfc_override": "wss://proxy:443/alt",
            "wsrfc_tls_verify": False}
    method, path, body, _ = _script._map_step(step)
    assert body.get("wsrfc_tls_verify") is False
    assert body.get("wsrfc_override") == "wss://proxy:443/alt"
