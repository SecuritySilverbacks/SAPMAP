"""Issue #268 — stored XSS from a crafted .sapmap import.

Root cause: values embedded into SINGLE-QUOTED JS strings inside inline
HTML event handlers — e.g. ``onclick="focusFindingNode('${escHtml(x)}')"``
— were escaped with escHtml/_escapeHtml.  Those entity-encode " < > & (and
'), but the browser HTML-DECODES an attribute value BEFORE the JS is
compiled, so an entity-escaped apostrophe decodes back to ' and breaks out
of the string literal.  A crafted .sapmap can carry a finding node / SAP
node SID / connection name / host containing ' and reach ~80 such sinks on
import.

Fix (two layers):
  1. Output encoding — a new escJsq() helper (escHtml ∘ escJsStr) applied at
     EVERY single-quoted inline-handler sink.  escJsStr backslash-escapes
     the JS-string metacharacters (', \\, line terminators) so the value is
     inert data; escHtml then protects the HTML attribute.  For legitimate
     SAP identifiers escJsStr is a no-op, so output is byte-identical.
  2. Input sanitisation — sapmap_findings.load_snapshot coerces each loaded
     record (id -> int for the unquoted dismissFinding(${id}) sink,
     severity -> known label, fields type-normalised) at the trust boundary.

These tests pin both layers and a DURABLE source invariant: no in-handler
single-quoted sink may use raw escHtml/_escapeHtml again.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile

import pytest

import modules  # noqa: F401  (registers subpackage paths)
import sapmap_findings
from sapmap_models import SAPMAPState


# ---------------------------------------------------------------------------
# Layer 0 — input-side identifier containment (the primary completeness fix)
# ---------------------------------------------------------------------------
# A crafted .sapmap must not be able to carry an HTML/JS-breakout character
# in any identifier that reaches a GUI render sink.  SAPMAPState.from_dict
# strips them at the trust boundary (issue #268), so completeness does not
# depend on output-encoding every one of ~200 sinks.

_UNSAFE = set("'\"\\<>`\r\n\t\x00")


def _assert_clean(value, where):
    assert isinstance(value, str), f"{where}: not a str ({value!r})"
    bad = _UNSAFE & set(value)
    assert not bad, f"{where}: unsafe char(s) {bad} survived in {value!r}"


def _crafted_state_dict():
    payload = "x');alert(1);//\"<img>`\r\n"       # every breakout char
    return {
        "version": "1.0",
        "nodes": {
            payload: {
                "sid": payload, "hostname": "h<x>'\"", "ip": "1.2.3.4'",
                "reported_ip": "5.6.7.8\"",
                "tms_destinations": [{
                    "source_sid": "S'", "target_sid": "T`",
                    "target_host": "th<", "domain": "dom'\""}],
                "dbcon_edges": [{
                    "source_sid": "S'", "con_name": "C\");y//",
                    "host": "h'", "target_sid": "T<"}],
            },
            "S4H": {"sid": "S4H", "hostname": "s4hanadev.lab",
                    "ip": "10.0.0.1"},   # legitimate — must survive intact
        },
        "connections": [{
            "source_sid": "X'", "destination_name": "D');alert(1)//",
            "target_sid": "T\"", "source_host": "sh`"}],
        "trust_relations": [{
            "trusting_sid": "A'", "issuer_sid": "B\""}],
        "scc_nodes": {"sccH'": {
            "host": "sccH'", "ha_shadow_host": "peer`"}},
        "btp_subaccounts": {"uuid'<>": {
            "uuid": "uuid'<>", "display_name": "N\"", "region": "eu10'",
            "subdomain": "sub`", "destinations": [], "findings": [],
            "position": {}}},
        "host_control_nodes": {"hc\"host": {"host": "hc\"host"}},
    }


def test_imported_identifiers_are_stripped_of_breakout_chars():
    state = SAPMAPState.from_dict(_crafted_state_dict())

    # node keys + fields
    for key, node in state.nodes.items():
        _assert_clean(key, "node key")
        _assert_clean(node.sid, "node.sid")
        _assert_clean(node.hostname, "node.hostname")
        _assert_clean(node.ip, "node.ip")
        for t in node.tms_destinations:
            for a in ("source_sid", "target_sid", "target_host", "domain"):
                _assert_clean(getattr(t, a), f"tms.{a}")
        for e in node.dbcon_edges:
            for a in ("source_sid", "con_name", "host", "target_sid"):
                _assert_clean(getattr(e, a), f"dbcon.{a}")

    for c in state.connections:
        for a in ("source_sid", "destination_name", "target_sid",
                  "source_host"):
            _assert_clean(getattr(c, a), f"conn.{a}")

    for r in state.trust_relations:
        _assert_clean(r.trusting_sid, "trust.trusting_sid")
        _assert_clean(r.issuer_sid, "trust.issuer_sid")

    for key, sn in state.scc_nodes.items():
        _assert_clean(key, "scc key")
        _assert_clean(sn.host, "scc.host")
        _assert_clean(sn.ha_shadow_host, "scc.ha_shadow_host")

    for key, sub in state.btp_subaccounts.items():
        _assert_clean(key, "btp key")
        _assert_clean(sub.uuid, "btp.uuid")
        _assert_clean(sub.region, "btp.region")
        _assert_clean(sub.display_name, "btp.display_name")

    for key, hc in state.host_control_nodes.items():
        _assert_clean(key, "hostctl key")
        _assert_clean(hc.host, "hostctl.host")


def test_legit_identifiers_survive_unchanged():
    """No-op on real engagement data: a clean node must be byte-identical."""
    state = SAPMAPState.from_dict(_crafted_state_dict())
    assert "S4H" in state.nodes
    n = state.nodes["S4H"]
    assert n.sid == "S4H"
    assert n.hostname == "s4hanadev.lab"
    assert n.ip == "10.0.0.1"


def test_to_dict_roundtrip_is_clean_for_the_gui():
    """The JSON the GUI actually receives (/api/state -> to_dict) carries no
    breakout char in a node sid key or field."""
    state = SAPMAPState.from_dict(_crafted_state_dict())
    d = state.to_dict()
    for key, node_d in d.get("nodes", {}).items():
        _assert_clean(key, "to_dict node key")
        _assert_clean(node_d.get("sid", ""), "to_dict node.sid")


# ---------------------------------------------------------------------------
# Layer 2 — load_snapshot input sanitisation (pure Python)
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _clean_findings():
    sapmap_findings.clear()
    yield
    sapmap_findings.clear()


def test_non_int_id_coerced_to_int():
    """id is interpolated UNQUOTED into onclick="dismissFinding(${id})";
    a string id would be a script-injection sink."""
    sapmap_findings.load_snapshot([
        {"id": "1);alert(1);//", "severity": "HIGH", "node": "S4H",
         "msg": "x"}])
    snap = sapmap_findings.snapshot()
    assert len(snap) == 1
    assert isinstance(snap[0]["id"], int)
    assert snap[0]["id"] == 0          # unparseable -> 0, never the payload


def test_numeric_string_id_preserved_as_int():
    sapmap_findings.load_snapshot([{"id": "42", "severity": "INFO",
                                     "node": "S4H", "msg": "x"}])
    assert sapmap_findings.snapshot()[0]["id"] == 42


def test_unknown_severity_falls_back_to_info():
    sapmap_findings.load_snapshot([
        {"id": 1, "severity": "<script>", "node": "S4H", "msg": "x"}])
    assert sapmap_findings.snapshot()[0]["severity"] == "INFO"


def test_lowercase_severity_normalised():
    sapmap_findings.load_snapshot([
        {"id": 1, "severity": "critical", "node": "S4H", "msg": "x"}])
    assert sapmap_findings.snapshot()[0]["severity"] == "CRITICAL"


def test_xss_node_is_preserved_verbatim_for_the_client_to_escape():
    """The node value is NOT stripped here — escJsq handles safety at
    render — but it must survive as data (incl. pseudo-SIDs like BTP:)."""
    payload = "');alert(1);//"
    sapmap_findings.load_snapshot([
        {"id": 1, "severity": "HIGH", "node": payload, "msg": "m"},
        {"id": 2, "severity": "HIGH", "node": "BTP:", "msg": "m"}])
    snap = sapmap_findings.snapshot()
    assert snap[0]["node"] == payload
    assert snap[1]["node"] == "BTP:"


def test_non_dict_records_dropped():
    sapmap_findings.load_snapshot([
        {"id": 1, "severity": "INFO", "node": "S4H", "msg": "ok"},
        "not-a-dict", 42, None])
    snap = sapmap_findings.snapshot()
    assert len(snap) == 1 and snap[0]["node"] == "S4H"


def test_bad_types_coerced():
    sapmap_findings.load_snapshot([{
        "id": 1, "severity": "INFO", "node": 123, "msg": None,
        "ts": "not-a-number", "attack_techniques": "T1190",
        "compliance_tags": {"x": 1}, "meta": "nope", "remediation": "nope"}])
    r = sapmap_findings.snapshot()[0]
    assert r["node"] == "123"
    assert r["msg"] == ""
    assert r["ts"] == 0.0
    assert r["attack_techniques"] == []     # non-list -> []
    assert r["compliance_tags"] == []       # non-list -> []
    assert r["meta"] == {}                   # non-dict -> {}
    assert r["remediation"] == {}


def test_length_caps_applied():
    sapmap_findings.load_snapshot([{
        "id": 1, "severity": "INFO", "node": "N" * 500,
        "msg": "M" * 10000, "cve": "C" * 500}])
    r = sapmap_findings.snapshot()[0]
    assert len(r["node"]) == 128
    assert len(r["msg"]) == 4000
    assert len(r["cve"]) == 64


def test_next_id_anchored_past_max():
    sapmap_findings.load_snapshot([
        {"id": 7, "severity": "INFO", "node": "S4H", "msg": "a"},
        {"id": 3, "severity": "INFO", "node": "S4H", "msg": "b"}])
    rec = sapmap_findings.emit_finding("INFO", "S4H", "new one")
    assert rec is not None and rec["id"] == 8


def test_empty_records_clears_buffer():
    sapmap_findings.load_snapshot([
        {"id": 1, "severity": "INFO", "node": "S4H", "msg": "a"}])
    sapmap_findings.load_snapshot([])
    assert sapmap_findings.snapshot() == []


def test_unknown_keys_preserved():
    sapmap_findings.load_snapshot([{
        "id": 1, "severity": "INFO", "node": "S4H", "msg": "a",
        "custom_future_field": "keep-me"}])
    assert sapmap_findings.snapshot()[0]["custom_future_field"] == "keep-me"


# ---------------------------------------------------------------------------
# Layer 1 — render-side output encoding (source invariant + JS behaviour)
# ---------------------------------------------------------------------------

# Three styles that put an escHtml/_escapeHtml value into a JS context
# inside an inline handler — all are the #268 class and must use escJsq:
#   R1 at-quote template:  onclick="fn('${escHtml(x)}')"
#   R2 mid-string template: onclick="fn('a/${escHtml(x)}/b')"
#   R3 string concatenation: onclick="fn(\'' + escHtml(x) + '\')"
_SINK_RES = {
    "at-quote template": re.compile(
        r"""'\$\{(?:escHtml|_escapeHtml)\("""),
    "mid-string template in handler": re.compile(
        r"""on[a-zA-Z]+="[^"]*\$\{(?:escHtml|_escapeHtml)\("""),
    "concat in handler": re.compile(
        r"""on[a-zA-Z]+="[^"]*'\s*\+\s*(?:escHtml|_escapeHtml)\("""),
    # build-a-call-string-with-&#39;-delimiters then inject into onclick
    # (e.g. openCall = "fn(&#39;" + escHtml(x) + "&#39;)"): the browser
    # decodes &#39; -> ' before compiling the handler, so escHtml's value
    # breaks out just the same.  escJsq is required here too.
    "entity-quote build-then-inject": re.compile(
        r"""&#39;"\s*\+\s*(?:escHtml|_escapeHtml)\("""
        r"""|(?:escHtml|_escapeHtml)\([^)]*\)\s*\+\s*"&#39;"""),
}


def _rendered_html() -> str:
    import sapmap_html
    return sapmap_html.get_html()


def test_no_raw_esc_INLINE_in_handler_any_style():
    """DURABLE INVARIANT (inline calls): a raw escHtml/_escapeHtml call
    placed DIRECTLY in a JS string inside an inline event handler must be
    escJsq instead.  Covers the four inline embedding styles in _SINK_RES
    (at-quote / mid-string / concat / entity-quote build-then-inject).  It
    does NOT catch a value escaped into a VARIABLE first — that indirection
    is guarded separately by test_no_esc_variable_interpolated_in_handler.
    escHtml stays correct for HTML text and data-* attribute contexts,
    which these patterns do not match."""
    html = _rendered_html()
    problems = []
    for name, rx in _SINK_RES.items():
        hits = list(rx.finditer(html))
        if hits:
            ctx = [html[m.start():m.start() + 90] for m in hits[:4]]
            problems.append(
                f"[{name}] {len(hits)} sink(s):\n    "
                + "\n    ".join(ctx))
    assert not problems, (
        "inline-handler sink(s) still use raw escHtml/_escapeHtml — wrap "
        "in escJsq():\n" + "\n".join(problems))


# A bare ${ident} interpolated inside a single-line inline handler.
_HANDLER_VAR_INTERP_RE = re.compile(
    r"""on[a-zA-Z]+="[^"]*\$\{\s*([A-Za-z_]\w*)\s*\}""")
# A variable assigned from a bare (non-escJsq) HTML escaper.
_ESC_VAR_ASSIGN_RE = re.compile(
    r"""(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:escHtml|_escapeHtml)\(""")


def test_no_esc_variable_interpolated_in_handler():
    """DURABLE INVARIANT (variable indirection): the #268 class can also be
    reintroduced WITHOUT an inline escHtml call, by escaping into a variable
    (``const x = escHtml(sid)``) and then interpolating that bare ``${x}``
    inside an inline handler — the entity-encoded quote still decodes and
    breaks out.  The inline-call invariant above cannot see this, so guard
    it directly: no variable assigned from raw escHtml/_escapeHtml may be
    interpolated as ``${var}`` inside an inline handler.  (escHtml-assigned
    variables are fine for HTML TEXT contexts, which this does not match;
    handler values must come from escJsq/instKey or a literal.)"""
    html = _rendered_html()
    esc_vars = set(_ESC_VAR_ASSIGN_RE.findall(html))
    offenders = []
    for m in _HANDLER_VAR_INTERP_RE.finditer(html):
        var = m.group(1)
        if var in esc_vars:
            offenders.append(html[m.start():m.start() + 100])
    assert not offenders, (
        "escHtml/_escapeHtml-assigned variable(s) interpolated into an "
        "inline handler — assign via escJsq instead:\n  "
        + "\n  ".join(offenders[:5]))


def test_escjsq_sinks_present():
    """Positive check: the conversion actually happened (guards against the
    invariant passing vacuously if the sinks were deleted)."""
    html = _rendered_html()
    assert "${escJsq(" in html
    assert "function escJsStr(" in html
    assert "function escJsq(" in html


def _extract_js_fn(blob: str, name: str) -> str:
    m = re.search(r"function %s\(s\)\s*\{.*?\n\}" % re.escape(name),
                  blob, re.DOTALL)
    assert m, f"could not extract {name} from rendered JS"
    return m.group(0)


def test_escjsq_neutralises_breakout_payloads_in_node():
    """Functional proof via node (skipped if node is unavailable): feed
    breakout payloads through the REAL escJsq, reconstruct the onclick the
    template produces, HTML-decode it as a browser would, eval it, and
    assert (a) no injected alert fires and (b) the legit sink receives the
    exact original value for benign inputs."""
    if not shutil.which("node"):
        pytest.skip("node not available")
    import sapmap_html
    scripts = re.findall(r"<script[^>]*>(.*?)</script>",
                         sapmap_html.get_html(), re.DOTALL)
    blob = "\n".join(scripts)
    harness = (
        _extract_js_fn(blob, "escHtml") + "\n"
        + _extract_js_fn(blob, "escJsStr") + "\n"
        + _extract_js_fn(blob, "escJsq") + "\n"
        + r"""
let fired = 0;
globalThis.sink = function (v) { globalThis.__arg = v; };
globalThis.alert = function () { fired++; };
const payloads = [
  "');alert(1);//",
  "'-alert(1)-'",
  String.fromCharCode(92) + "');alert(1);//",
  "</script><img src=x onerror=alert(1)>",
  "normalSID", "BTP:", "host:3200",
];
for (const p of payloads) {
  const attr = "sink('" + escJsq(p) + "')";
  const decoded = attr
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'");
  globalThis.__arg = undefined;
  try { (0, eval)(decoded); } catch (e) {}
  // benign values must round-trip exactly (no behaviour change)
  if (["normalSID", "BTP:", "host:3200"].includes(p)
      && globalThis.__arg !== p) {
    console.log("ARG-MISMATCH", JSON.stringify(p),
                JSON.stringify(globalThis.__arg));
    fired += 100;
  }
}
console.log(fired === 0 ? "PASS" : "FAIL:" + fired);
""")
    tf = tempfile.NamedTemporaryFile(suffix=".js", mode="w", delete=False)
    tf.write(harness)
    tf.close()
    import os
    try:
        r = subprocess.run(["node", tf.name], capture_output=True, text=True)
    finally:
        try:
            os.unlink(tf.name)
        except OSError:
            pass
    assert r.returncode == 0, f"node run failed:\n{r.stderr[:600]}"
    assert r.stdout.strip() == "PASS", (
        f"escJsq failed to neutralise a payload or altered a benign value:\n"
        f"{r.stdout}\n{r.stderr[:400]}")
