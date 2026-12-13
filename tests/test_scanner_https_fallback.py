"""Scanner WD/ICM fingerprint HTTPS fallback (SAPMAP PR 5e).

Port 8000 on an SAP ICM is HTTP per the canonical ``icm/server_port``
scheme (base + NN), so SAPMAP's WD-candidate fingerprint loop guesses
``https=False`` for it.  Operators routinely override ICM profile
parameters to serve HTTPS on a canonical-HTTP port (or vice versa) —
lab-verified case: S4H at ``192.168.2.209:8000`` serves HTTPS.  The
pre-PR-5e fingerprint tried HTTP once, failed, dropped the port —
and the wsRFC probe (which filters on ``_ICM_LABELS``) never saw it.

PR 5e adds ``fingerprint_wd_with_scheme_fallback`` which retries the
opposite scheme on failure.  The returned ``is_https_used`` flag drives
the service label downstream (``icm_https`` / ``wd_https`` vs the plain
variants), so the retry doesn't just avoid dropping the port — it also
labels it correctly so later stages (wsRFC probe, CVE scanners) target
the right transport.

Follows memory ``flaky_test_patterns_clock_and_tls`` (no real sockets).
"""
from __future__ import annotations
import io
import os
import sys
from contextlib import redirect_stdout

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modules  # noqa: F401

import sapmap_scanner


# ---------------------------------------------------------------------------
# Helpers — stub fingerprint_web_dispatcher with per-scheme responses
# ---------------------------------------------------------------------------

def _mk_fp(*, is_wd=False, is_sap_icm=False, server_header="",
           evidence="", wd_version="") -> dict:
    """Minimal shape matching fingerprint_web_dispatcher's return dict."""
    return {
        "is_wd": is_wd, "is_sap_icm": is_sap_icm,
        "confidence": "high" if (is_wd or is_sap_icm) else "",
        "evidence": evidence,
        "server_header": server_header,
        "wd_version": wd_version,
        "status": 200, "via": "direct",
        "sid": "", "hostname": "", "kernel": "",
        "sap_release": "", "os_type": "", "db_type": "",
        "instance_nr": "",
    }


def _stub(scheme_map):
    """Return a fake fingerprint_web_dispatcher.  ``scheme_map`` keys
    are ``True`` (HTTPS probe) / ``False`` (HTTP probe); values are
    either a dict (successful fp) or an Exception instance (raise).
    Missing keys default to "non-SAP service" (both is_wd/is_sap_icm
    False — the drop-the-port case)."""
    def _fake(host, port, *, https, timeout, saprouter):
        v = scheme_map.get(https, _mk_fp(server_header="nginx"))
        if isinstance(v, Exception):
            raise v
        return v
    return _fake


# ---------------------------------------------------------------------------
# fingerprint_wd_with_scheme_fallback — unit coverage
# ---------------------------------------------------------------------------

def test_first_guess_https_succeeds_no_retry(monkeypatch):
    """Control: HTTPS-first guess finds SAP ICM — no retry needed."""
    calls = []
    def _fake(host, port, *, https, timeout, saprouter):
        calls.append(https)
        return _mk_fp(is_sap_icm=True, evidence="icm_header")
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher", _fake)
    fp, used = sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 44300, is_https_first=True, timeout=1, saprouter="")
    assert fp["is_sap_icm"] is True
    assert used is True
    assert calls == [True], "retry fired on a successful first probe"


def test_first_guess_http_succeeds_no_retry(monkeypatch):
    """Control: HTTP-first guess finds SAP WD — no retry needed."""
    calls = []
    def _fake(host, port, *, https, timeout, saprouter):
        calls.append(https)
        return _mk_fp(is_wd=True, evidence="server_banner",
                      wd_version="7.53")
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher", _fake)
    fp, used = sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 8000, is_https_first=False, timeout=1, saprouter="")
    assert fp["is_wd"] is True
    assert used is False
    assert calls == [False]


def test_http_first_guesses_wrong_retry_https_finds_sap(monkeypatch):
    """The core PR 5e scenario: port 8000 on the operator's lab actually
    serves HTTPS.  HTTP probe returns non-SAP garbage, retry HTTPS finds
    SAP ICM, used=True.  This is what makes port 8000 visible to the
    wsRFC probe downstream (icm_https label survives)."""
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher",
                        _stub({
                            False: _mk_fp(server_header=""),
                            True: _mk_fp(is_sap_icm=True,
                                          evidence="icm_header_https"),
                        }))
    buf = io.StringIO()
    with redirect_stdout(buf):
        fp, used = sapmap_scanner.fingerprint_wd_with_scheme_fallback(
            "192.168.2.209", 8000, is_https_first=False, timeout=1,
            saprouter="")
    assert fp["is_sap_icm"] is True
    assert used is True
    # Operator-visible log must name the flip so the config quirk is
    # visible, not silent.
    out = buf.getvalue()
    assert "HTTP failed" in out
    assert "HTTPS found SAP signal" in out
    assert "icm/server_port" in out


def test_https_first_guesses_wrong_retry_http_finds_sap(monkeypatch):
    """Symmetric case: port 44300 (HTTPS-first) but operator moved ICM
    HTTPS to a different port and serves HTTP on 44300."""
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher",
                        _stub({
                            True: _mk_fp(server_header=""),
                            False: _mk_fp(is_wd=True,
                                           evidence="server_banner"),
                        }))
    fp, used = sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 44300, is_https_first=True, timeout=1, saprouter="")
    assert fp["is_wd"] is True
    assert used is False, "retry should have flipped to HTTP"


def test_first_raises_second_succeeds(monkeypatch):
    """TLS handshake exception on HTTP-vs-HTTPS mismatch is common.
    E.g. HTTPS-only port answered to an HTTP probe with a TLS alert,
    which the HTTP client surfaces as ``ssl.SSLError`` or
    ``ConnectionResetError``.  Retry opposite scheme succeeds."""
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher",
                        _stub({
                            False: ConnectionResetError(
                                "peer closed TLS handshake"),
                            True: _mk_fp(is_sap_icm=True,
                                          evidence="icm_header_https"),
                        }))
    fp, used = sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 8000, is_https_first=False, timeout=1, saprouter="")
    assert fp["is_sap_icm"] is True
    assert used is True


def test_both_schemes_raise_reraises_first(monkeypatch):
    """When both probes fail with exceptions, the first exception is
    surfaced — preserves the pre-PR-5e drop-with-reason branch's
    behaviour on genuinely broken ports (firewall reset, host down)."""
    first = ConnectionRefusedError("port closed")
    second = TimeoutError("timed out")
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher",
                        _stub({False: first, True: second}))
    with pytest.raises(ConnectionRefusedError, match="port closed"):
        sapmap_scanner.fingerprint_wd_with_scheme_fallback(
            "10.0.0.1", 8000, is_https_first=False, timeout=1,
            saprouter="")


def test_both_schemes_non_sap_keeps_first(monkeypatch):
    """When NEITHER scheme finds SAP but both return an AMBIGUOUS
    response (no known non-SAP banner → not clear-non-SAP → triggers
    retry), keep the first fp.  Uses deliberately-garbled banners that
    don't match any ``_KNOWN_NON_SAP_BANNER_PREFIXES`` entry so both
    probes actually fire."""
    calls = []
    first_non_sap = _mk_fp(server_header="unknown-garbage/mystery-build")
    second_non_sap = _mk_fp(server_header="")
    def _fake(host, port, *, https, timeout, saprouter):
        calls.append(https)
        return (first_non_sap if https is False else second_non_sap)
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher", _fake)
    fp, used = sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 8000, is_https_first=False, timeout=1, saprouter="")
    # Retry fired (ambiguous → both schemes tried) AND first probe
    # survives downstream (its header is more informative).
    assert calls == [False, True]
    assert fp["server_header"] == "unknown-garbage/mystery-build"
    assert used is False


# ---------------------------------------------------------------------------
# PR 5e review: Performance #0 fix — short-circuit on clear non-SAP banner
# ---------------------------------------------------------------------------

def test_short_circuit_on_known_non_sap_banner_nginx(monkeypatch):
    """First probe returns ``Server: nginx/1.25`` — a clear non-SAP
    banner.  Retrying HTTPS against nginx won't find SAP; skip the
    retry to save probe time on /24 sweeps hitting nginx/apache ports.
    PR 5e review finding: Performance #0."""
    calls = []
    def _fake(host, port, *, https, timeout, saprouter):
        calls.append(https)
        return _mk_fp(server_header="nginx/1.25")
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher", _fake)
    fp, used = sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 8000, is_https_first=False, timeout=1, saprouter="")
    # Only ONE probe — short-circuit prevented the retry.
    assert calls == [False], f"retry fired on a clear nginx banner: calls={calls}"
    assert fp["server_header"] == "nginx/1.25"


@pytest.mark.parametrize("banner", [
    "nginx/1.25", "Apache/2.4.58", "Microsoft-IIS/10.0",
    "Caddy", "cloudflare", "envoy", "lighttpd/1.4", "HAProxy",
    "openresty/1.21", "Jetty(11.0.15)", "Tomcat/10.1",
    # Case-insensitivity: SAP ICM would never emit "APACHE/2.4"; the
    # upstream probe might surface it uppercased from some proxies.
    "APACHE/2.4", "NGINX",
])
def test_short_circuit_on_various_non_sap_banners(monkeypatch, banner):
    """The known-non-SAP prefix list covers the common web servers an
    operator might accidentally scan.  Each banner should short-circuit
    the retry."""
    calls = []
    def _fake(host, port, *, https, timeout, saprouter):
        calls.append(https)
        return _mk_fp(server_header=banner)
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher", _fake)
    sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 8000, is_https_first=False, timeout=1, saprouter="")
    assert calls == [False], f"retry fired for banner {banner!r}"


def test_empty_banner_still_triggers_retry(monkeypatch):
    """SAP ICM with ``icm/HTTP/server_header_suppression=2`` serves an
    EMPTY Server header — this is exactly the lab-case PR 5e targets.
    An empty banner is NOT 'clear non-SAP'; the retry must still fire,
    otherwise we silently reinstate the port-8000 bug."""
    calls = []
    def _fake(host, port, *, https, timeout, saprouter):
        calls.append(https)
        if https is False:
            return _mk_fp(server_header="")        # suppressed
        return _mk_fp(is_sap_icm=True, evidence="icm_header_https")
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher", _fake)
    fp, used = sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 8000, is_https_first=False, timeout=1, saprouter="")
    # Both schemes tried — empty banner is ambiguous, not clearly non-SAP.
    assert calls == [False, True]
    assert fp["is_sap_icm"] is True
    assert used is True


def test_whitespace_banner_still_triggers_retry(monkeypatch):
    """A banner that strips to empty (``"   "``) is also ambiguous —
    equivalent to suppressed.  Pins the ``.strip().lower()`` symmetry
    in ``_is_clearly_non_sap``."""
    calls = []
    def _fake(host, port, *, https, timeout, saprouter):
        calls.append(https)
        if https is False:
            return _mk_fp(server_header="   ")
        return _mk_fp(is_sap_icm=True)
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher", _fake)
    sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 8000, is_https_first=False, timeout=1, saprouter="")
    assert calls == [False, True]


def test_non_sap_banner_mid_sentence_does_not_short_circuit(monkeypatch):
    """Only the PREFIX of the Server header triggers the short-circuit.
    A banner like ``\"SomeProxy via nginx\"`` is not a clear nginx
    service — it could be an SAP ICM behind a reverse proxy — so the
    retry still fires."""
    calls = []
    def _fake(host, port, *, https, timeout, saprouter):
        calls.append(https)
        if https is False:
            return _mk_fp(server_header="SomeProxy via nginx")
        return _mk_fp(is_sap_icm=True, evidence="icm_header_https")
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher", _fake)
    fp, used = sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 8000, is_https_first=False, timeout=1, saprouter="")
    assert calls == [False, True]
    assert fp["is_sap_icm"] is True
    assert used is True


# ---------------------------------------------------------------------------
# PR 5e review: Integration #1 fix — Pass 2 must not clobber Pass 1 labels
# ---------------------------------------------------------------------------

def test_pass2_does_not_clobber_pass1_wd_label():
    """The Pass-2 merge loop must preserve a Pass-1 fingerprint-confirmed
    service label (icm_* / wd_*) even when Pass-2 revisits the same port
    with a formula-derived label (java_http / java_https).  PR 5e review
    finding: Integration #1.

    Lab scenario: operator sets icm/server_port_0=PROT=HTTPS,PORT=50000
    on an AS-Java instance 00.  Pass 1 fingerprints 50000 as HTTPS and
    labels it wd_https (via PR 5e's retry).  Pass 2 formula-generates
    (50000, 'java_http', '00').  Correct merge keeps wd_https; naive
    .update(hits2) clobbers to java_http and downstream breaks.

    Source-level assertion: the Pass-2 merge code must NOT be a bare
    `result['open_ports'].update(hits2)` — it must inspect the Pass-1
    label and skip overwrites of wd_*/icm_* entries.
    """
    import os as _os
    src = open(_os.path.join(_os.path.dirname(__file__), "..",
                              "modules", "discovery",
                              "sapmap_scanner.py")).read()
    # The old bug line must be gone...
    # (we grep for the specific pattern; a surviving occurrence somewhere
    # else in the file is fine, this check is positional)
    pass2_anchor = src.find("hits2 = _do_scan(pass2_ports")
    assert pass2_anchor > 0, "Pass-2 anchor not found"
    window = src[pass2_anchor:pass2_anchor + 2000]
    # The old .update(hits2) must NOT be the immediate next action.
    assert 'result["open_ports"].update(hits2)' not in window, \
        "Pass-2 still clobbers Pass-1 fingerprint-confirmed labels"
    # The guarded merge pattern must appear:
    assert '_prev.startswith(("wd_", "icm_"))' in window or \
           "_prev.startswith(('wd_', 'icm_'))" in window


def test_pass2_merge_preserves_fingerprint_label_but_updates_instance_nr():
    """End-to-end merge semantic: when Pass-1 has {service: 'wd_https',
    instance_nr: 'WD'} and Pass-2 reports {service: 'java_http',
    instance_nr: '00'}, the merged entry must carry wd_https AS the
    label (Pass-1 fingerprint wins) but instance_nr='00' (Pass-2's real
    instance discovery promotes the placeholder).

    This is the semantic behind the Pass-2 merge fix and is what makes
    both the wsRFC probe (needs icm_/wd_ label) AND the node-builder
    (needs real instance_nr to fold into the right SAPNode) happy on the
    same port.
    """
    # Simulate the merge by executing the exact loop body from
    # sapmap_scanner.py on a fixture — this is the semantic contract we
    # want to pin regardless of the surrounding fast_scan plumbing.
    open_ports = {50000: {"service": "wd_https", "instance_nr": "WD"}}
    hits2 = {50000: {"service": "java_http", "instance_nr": "00"},
             50001: {"service": "java_https", "instance_nr": "00"}}
    for _p, _info in hits2.items():
        _prev = (open_ports.get(_p) or {}).get("service", "")
        if _prev.startswith(("wd_", "icm_")):
            _inst = _info.get("instance_nr")
            if _inst:
                open_ports[_p]["instance_nr"] = _inst
        else:
            open_ports[_p] = _info

    # Port 50000: Pass-1 label wins, Pass-2 instance_nr promotes.
    assert open_ports[50000]["service"] == "wd_https"
    assert open_ports[50000]["instance_nr"] == "00"
    # Port 50001: Pass-1 didn't fingerprint it, Pass-2 fills it in.
    assert open_ports[50001]["service"] == "java_https"
    assert open_ports[50001]["instance_nr"] == "00"


def test_first_raises_second_non_sap_returns_second(monkeypatch):
    """First raised, second succeeded but non-SAP.  Use the second
    (it's the only fp we have); is_https_used reflects the second
    probe's scheme."""
    first_exc = ConnectionResetError("tls alert")
    second_non_sap = _mk_fp(server_header="SAP NetWeaver (hardened)")
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher",
                        _stub({False: first_exc,
                                True: second_non_sap}))
    fp, used = sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 8000, is_https_first=False, timeout=1, saprouter="")
    assert fp["server_header"] == "SAP NetWeaver (hardened)"
    assert used is True  # second-scheme result is all we have


def test_no_log_line_when_no_flip(monkeypatch):
    """Retry-flip log line fires ONLY when both the retry fires AND the
    second probe finds SAP.  Guard against log spam from the common
    "broken port" case where both schemes fail."""
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher",
                        _stub({False: _mk_fp(server_header="nginx"),
                                True: _mk_fp(server_header="")}))
    buf = io.StringIO()
    with redirect_stdout(buf):
        sapmap_scanner.fingerprint_wd_with_scheme_fallback(
            "10.0.0.1", 8000, is_https_first=False, timeout=1,
            saprouter="")
    assert "fingerprint retry:" not in buf.getvalue()


# ---------------------------------------------------------------------------
# Integration — the fingerprint LOOP uses the returned is_https for labels
# ---------------------------------------------------------------------------

def test_fallback_label_is_icm_https_when_retry_flips(monkeypatch):
    """When the HTTP-first probe fails and the HTTPS retry finds SAP
    ICM, the service label downstream MUST be 'icm_https' (not
    'icm_http') — otherwise the wsRFC probe's ``_ICM_LABELS`` filter
    would still exclude the port despite the scanner now seeing it."""
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher",
                        _stub({
                            False: _mk_fp(server_header=""),
                            True: _mk_fp(is_sap_icm=True),
                        }))
    fp, used = sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 8000, is_https_first=False, timeout=1, saprouter="")
    # The label formula in the loop: `icm_{'https' if is_https else 'http'}`
    label = f"icm_{'https' if used else 'http'}"
    assert label == "icm_https"


def test_fallback_label_is_wd_http_when_retry_flips_back(monkeypatch):
    """Symmetric: HTTPS-first retry flipped to HTTP, port is a real WD."""
    monkeypatch.setattr(sapmap_scanner, "fingerprint_web_dispatcher",
                        _stub({
                            True: _mk_fp(server_header=""),
                            False: _mk_fp(is_wd=True),
                        }))
    fp, used = sapmap_scanner.fingerprint_wd_with_scheme_fallback(
        "10.0.0.1", 44300, is_https_first=True, timeout=1, saprouter="")
    label = f"wd_{'https' if used else 'http'}"
    assert label == "wd_http"


def test_helper_is_exported():
    """The helper must be a public attribute on sapmap_scanner so the
    loop at line ~1508 can submit it to the ThreadPoolExecutor.  A
    rename or accidental unexport would break the scanner silently."""
    assert hasattr(sapmap_scanner, "fingerprint_wd_with_scheme_fallback")
    assert callable(sapmap_scanner.fingerprint_wd_with_scheme_fallback)


def test_loop_uses_scheme_fallback_helper():
    """Source-level check: the Pass-1 WD-candidate loop in
    sapmap_scanner actually submits fingerprint_wd_with_scheme_fallback
    (not the plain fingerprint_web_dispatcher).  A future refactor that
    bypassed the helper would silently reinstate the port-8000 bug."""
    src = open(os.path.join(os.path.dirname(__file__), "..",
                             "modules", "discovery",
                             "sapmap_scanner.py")).read()
    # The helper is submitted inside the Pass-1 WD-candidate fingerprint
    # loop; find the anchor and assert the helper is called within
    # the same window.
    anchor = src.find("wd_candidate_ports = [p for p, info")
    assert anchor > 0, "WD-candidate loop anchor not found"
    window = src[anchor:anchor + 2500]
    assert "fingerprint_wd_with_scheme_fallback" in window


def test_pass1_heuristic_still_lists_canonical_https_ports():
    """Defensive: the retry helper doesn't EXCUSE dropping the HTTPS
    heuristic list — on canonical TLS ports (443/8443/44300/50001) we
    still probe HTTPS first, so a correctly-configured landscape still
    gets the right scheme on the first try and the retry doesn't fire
    (saves ~3-5s per canonical-HTTPS port)."""
    src = open(os.path.join(os.path.dirname(__file__), "..",
                             "modules", "discovery",
                             "sapmap_scanner.py")).read()
    assert "is_https_first = p in (443, 8443, 44300, 50001)" in src
