"""Chain-compatibility audit for wsRFC (issue #305 PR 4).

Pins the cross-cutting invariants that make the wiki's chain
compatibility matrix hold:

  1. No SAPMAP primitive uses ``CALL FUNCTION ... DESTINATION 'BACK'``
     (RFC callback — forbidden by the wsRFC capability floor).  The
     check is a case-insensitive, whitespace-robust regex — ABAP
     keywords are case-insensitive and multi-line builders are common.
  2. No SAPMAP primitive uses tRFC / bgRFC (``IN BACKGROUND TASK`` /
     ``IN BACKGROUND UNIT``).  Same regex robustness as invariant #1.
  3. Every modules/ file that constructs a backend ``RFCConnection``
     either goes through ``sapmap_rfc._get_connection`` or is on an
     explicit KNOWN_BYPASS allow-list.  Dynamic scan — a newly
     introduced bypass is caught automatically.
  4. ``_get_connection`` SNC-strip + SAProuter-strip is SEMANTIC:
     tests capture the backend-received kwargs and assert no
     ``snc_*`` / ``saprouter`` keys reach the wsRFC call — not just
     that the operator-facing warn text is printed.
  5. The WebSocket-RFC UCON-scenario separation is DOCUMENTED in
     either ``CLAUDE.md`` or the public wiki page — the test FAILS if
     neither carries the note, so a regression that strips the
     documentation is caught in CI.

Follows memory `flaky_test_patterns_clock_and_tls` (no real sockets)
and `wsrfc_305_detection` (module-object monkeypatch form).
"""
from __future__ import annotations
import io
import os
import re
import sys
from contextlib import redirect_stdout

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modules  # noqa: F401

import sapmap_rfc
from sapmap_models import SAPNode, Credentials, InstanceInfo

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
MODULES_ROOT = os.path.join(REPO_ROOT, "modules")

# Files that are allowed to construct a backend RFCConnection directly
# WITHOUT routing through sapmap_rfc._get_connection.  Each entry is
# ``(relative_path, reason)`` — a reviewer must read the reason and
# weigh whether the bypass is still defensible when adding a new row.
#
# Both current bypasses are documented in the wiki chain-compat matrix
# as BLOCKED rows; operators needing wsRFC parity use the HTTP leg or
# a CPIC fallback.  A future PR that routes either through
# ``_get_connection`` must DELETE the entry here and flip the wiki row.
KNOWN_BYPASS = {
    # cleanup_destinations is dormant / future-caller code at the
    # time of the PR 4 audit; the bypass exists but has no callers
    # in the current tree.  Flag in the matrix so a future caller
    # isn't surprised on wsRFC-only targets.
    #
    # PR 5c removed ``modules/exploitation/sap_ticket_propagate.py``
    # from this list: ``rfc_replay_ticket`` now accepts a
    # ``wsrfc_params`` kwarg that the orchestrator resolves via
    # ``sapmap_rfc._wsrfc_resolve_route`` — the Credentials dataclass
    # still doesn't model mysapsso2 cookies, but the seam consumes
    # route-resolver output directly, so the invariant "every authed
    # RFC call either goes through _get_connection OR engages the
    # shared route resolver" holds.  The dynamic scan below treats
    # ``_wsrfc_resolve_route(`` as a second acceptable seam-engagement
    # pattern alongside ``_get_connection(``.
    "modules/ops/sapmap_cleanup.py":
        "engagement-finalization SM59 cleanup; currently has no "
        "callers (dormant); pre-dates the PR 2 seam",
}


def _iter_py_files(root: str):
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


# ---------------------------------------------------------------------------
# 1. No DESTINATION 'BACK' anywhere in modules/
# ---------------------------------------------------------------------------

# Case-insensitive, whitespace-robust (ABAP is keyword-case-insensitive
# and multi-line f-string builders routinely break across newlines).
_RE_DESTINATION_BACK = re.compile(
    r"\bDESTINATION\s+['\"]BACK['\"]",
    re.IGNORECASE | re.DOTALL,
)


def test_no_destination_back_in_modules():
    """wsRFC capability floor: no RFC callbacks.  A new ABAP body that
    introduces ``DESTINATION 'BACK'`` would silently flip every chain
    that routes it over wsRFC to broken.  The regex tolerates lowercase
    keywords, double-space, newline-wrap, and either quote style."""
    offenders = []
    for path in _iter_py_files(MODULES_ROOT):
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if _RE_DESTINATION_BACK.search(text):
            offenders.append(os.path.relpath(path, REPO_ROOT))
    assert not offenders, (
        "DESTINATION 'BACK' found in: " + ", ".join(offenders) +
        " — wsRFC does not allow RFC callbacks, see wiki WebSocket-RFC "
        "chain compatibility matrix invariant #2."
    )


# ---------------------------------------------------------------------------
# 2. No tRFC / bgRFC anywhere in modules/
# ---------------------------------------------------------------------------

# Catches both ABAP tRFC (``IN BACKGROUND TASK``) and bgRFC
# (``IN BACKGROUND UNIT``).  Whitespace-robust (newline or tab between
# tokens) and case-insensitive.
_RE_BACKGROUND_TASK_OR_UNIT = re.compile(
    r"\bIN\s+BACKGROUND\s+(TASK|UNIT)\b",
    re.IGNORECASE | re.DOTALL,
)


def test_no_trfc_background_task_in_modules():
    """wsRFC capability floor: no tRFC / bgRFC.  ``IN BACKGROUND TASK``
    is tRFC; ``IN BACKGROUND UNIT`` is bgRFC.  Both are blocked over
    wsRFC."""
    offenders = []
    for path in _iter_py_files(MODULES_ROOT):
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        m = _RE_BACKGROUND_TASK_OR_UNIT.search(text)
        if m:
            offenders.append(
                f"{os.path.relpath(path, REPO_ROOT)}:{m.group(0)!r}"
            )
    assert not offenders, (
        "'IN BACKGROUND TASK/UNIT' found in: " + ", ".join(offenders) +
        " — tRFC / bgRFC are incompatible with wsRFC transport."
    )


# ---------------------------------------------------------------------------
# 3. Dynamic scan: every modules/ file that builds a backend
#    RFCConnection either uses _get_connection or is a KNOWN_BYPASS
# ---------------------------------------------------------------------------

# A "backend RFCConnection construction" is identified by import of
# the pyrfc / sap_rfc_pure backend AND a call-shape ``RFCConnection(``
# with a hostname / ashost kwarg.  We exclude the dataclass
# ``sapmap_models.RFCConnection`` (used as a graph-edge model) by
# filtering on the ``from sapmap_models import ... RFCConnection`` /
# ``RFCConn as RFCConnection`` import patterns — the dataclass model
# is constructed WITHOUT ``ashost=``.
_RE_BACKEND_CTOR = re.compile(
    r"\bRFCConnection\s*\(\s*(?:[^)]*\b)?ashost\s*=",
    re.DOTALL,
)
_RE_GET_CONNECTION_CALL = re.compile(
    r"\b_get_connection\s*\(",
)

# PR 5c (#305): a caller that cannot use ``_get_connection(node, creds)``
# directly (e.g. ``rfc_replay_ticket`` which layers a mysapsso2 cookie
# the ``Credentials`` dataclass doesn't model) is still considered to
# engage the wsRFC transport seam when it consults
# ``sapmap_rfc._wsrfc_resolve_route`` — the PR-5a helper that owns the
# route-vs-asymmetry decision.  Treat both call shapes as acceptable
# seam engagement for the dynamic-scan invariant.
_RE_WSRFC_RESOLVE_ROUTE_CALL = re.compile(
    r"\b_wsrfc_resolve_route\s*\(",
)


_RE_CLASS_RFCCONNECTION = re.compile(r"^class\s+RFCConnection\b", re.MULTILINE)


def test_every_backend_rfcconnection_routes_through_get_connection():
    """Dynamic scan — a new file that builds an authenticated RFC
    connection directly, bypassing the PR 2 wsRFC seam, must be
    added to KNOWN_BYPASS with a reason, or the invariant fires."""
    violators = []
    for path in _iter_py_files(MODULES_ROOT):
        rel = os.path.relpath(path, REPO_ROOT)
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if not _RE_BACKEND_CTOR.search(text):
            continue
        if _RE_CLASS_RFCCONNECTION.search(text):
            continue  # Backend definition file itself (sap_rfc_ctypes / sap_rfc_pure)
        if _RE_GET_CONNECTION_CALL.search(text):
            continue  # File does route through the seam
        if _RE_WSRFC_RESOLVE_ROUTE_CALL.search(text):
            continue  # File engages the route resolver directly (PR 5c)
        if rel in KNOWN_BYPASS:
            continue  # Documented allow-list
        violators.append(rel)
    assert not violators, (
        "File(s) build a backend RFCConnection(ashost=...) WITHOUT "
        "routing through sapmap_rfc._get_connection: "
        + ", ".join(violators) +
        " — add to KNOWN_BYPASS (with a reason) and flag in the wiki "
        "chain compatibility matrix as BLOCKED, OR refactor to use "
        "_get_connection."
    )


# ---------------------------------------------------------------------------
# 3b. Named WORKS-chain entry files call _get_connection (not just mention it)
# ---------------------------------------------------------------------------

CHAIN_ENTRY_FILES_THAT_MUST_CALL_GET_CONNECTION = [
    ("modules/discovery/sapmap_rfc.py",
     "SXPG / BAPI / RFC_READ_TABLE / RFC_PING / BAPI_USER_GET_DETAIL / "
     "retrieve_rfc_connections (all core sapmap_rfc primitives)"),
    ("modules/data_extraction/sapmap_secstore.py",
     "SSFS SecStore decryption (RSECTAB mining)"),
    ("modules/data_extraction/sap_oa2c.py",
     "OA2C OAuth2 profile mining"),
    ("modules/data_extraction/sap_tms_probe.py",
     "TMS topology discovery"),
    ("modules/data_extraction/sap_dbcon_probe.py",
     "DBCON pivot — RFC discovery leg"),
    ("modules/postex/sapmap_ucon.py",
     "UCON status probe + POC disable"),
    ("modules/exploitation/sap_tms_propagate.py",
     "TMS/CTS pivot (source leg)"),
    ("modules/exploitation/sap_ransapware.py",
     "RanSAPware ABAP table encryption / popup"),
    ("modules/postex/sapmap_lpe.py",
     "Direct SAP_ALL LPE (BAPI_USER_PROFILES_ASSIGN)"),
    ("modules/postex/sapmap_evasion_baseline.py",
     "Tier-1 OPSEC evasion baseline (RSAU_* reads)"),
    ("modules/postex/sapmap_evasion_tier3.py",
     "Tier-3 OPSEC evasion (TH_CHANGE_PARAMETER, RSAU_* writes)"),
    ("modules/discovery/sapmap_telemetry.py",
     "Tier-1 audit-posture telemetry probe"),
    ("modules/exploitation/sap_http_via_dest.py",
     "HTTP-via-destination (ABAP CL_HTTP_CLIENT through SM59 G/H)"),
]


@pytest.mark.parametrize("rel_path,chain", [
    (rp, cn) for (rp, cn) in CHAIN_ENTRY_FILES_THAT_MUST_CALL_GET_CONNECTION
])
def test_named_chain_entry_file_calls_get_connection(rel_path: str, chain: str):
    """Each named WORKS chain in the wiki matrix must CALL (not just
    mention) ``_get_connection``.  Call-shape match (``_get_connection(``)
    — a stray import or comment does NOT satisfy."""
    path = os.path.join(REPO_ROOT, rel_path)
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    assert _RE_GET_CONNECTION_CALL.search(text), (
        f"{rel_path} ({chain}) does NOT CALL _get_connection — "
        f"the wsRFC transport seam depends on every authenticated-RFC "
        f"entry opening the connection via sapmap_rfc._get_connection. "
        f"See wiki WebSocket-RFC chain compatibility matrix invariant #1."
    )


# ---------------------------------------------------------------------------
# 4. rfc_replay_ticket is pinned as the known BLOCKED bypass
# ---------------------------------------------------------------------------

def test_rfc_replay_ticket_engages_wsrfc_seam():
    """PR 5c: ``rfc_replay_ticket`` now accepts a ``wsrfc_params`` kwarg
    and the orchestrator (``propagate_via_forged_ticket``) resolves the
    route via ``_wsrfc_resolve_route`` — the invariant "every authed
    RFC call engages the shared seam" holds through the route resolver
    even though Credentials still can't model the mysapsso2 cookie.
    A regression that removed the engagement would silently reintroduce
    the PR-4-era bypass."""
    path = os.path.join(REPO_ROOT, "modules/exploitation/sap_ticket_propagate.py")
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    assert "wsrfc_params" in text, (
        "rfc_replay_ticket lost its wsrfc_params kwarg — the mysapsso2 "
        "ticket replay would silently bypass wsRFC-only targets again."
    )
    assert "_wsrfc_resolve_route" in text, (
        "propagate_via_forged_ticket lost its _wsrfc_resolve_route call "
        "— the route decision is no longer being made in the ticket "
        "orchestrator, so wsRFC-only targets will fall through to the "
        "classic-CPIC dial that cannot reach them."
    )


def test_sap_ticket_propagate_not_in_known_bypass():
    """Companion guard: ``sap_ticket_propagate.py`` must NOT be in the
    KNOWN_BYPASS allow-list — PR 5c engaged the seam, re-adding the
    file would hide a regression on a caller that reintroduced the
    bypass."""
    assert "modules/exploitation/sap_ticket_propagate.py" not in KNOWN_BYPASS, (
        "KNOWN_BYPASS re-added sap_ticket_propagate.py — if a refactor "
        "reintroduced the direct RFCConnection construction, revert it "
        "and update the wiki chain compatibility matrix to flip the "
        "WORKS row back to BLOCKED."
    )


def test_sapmap_cleanup_is_still_in_known_bypass():
    """cleanup_destinations in modules/ops/sapmap_cleanup.py is the
    second wsRFC-seam bypass today (documented in the wiki PARTIAL /
    BLOCKED section).  A future PR that routes it through
    _get_connection must update the matrix + KNOWN_BYPASS."""
    assert "modules/ops/sapmap_cleanup.py" in KNOWN_BYPASS, (
        "KNOWN_BYPASS lost its sapmap_cleanup.py entry — if "
        "cleanup_destinations now routes through _get_connection, "
        "update the wiki chain compatibility matrix."
    )


# ---------------------------------------------------------------------------
# 5. SNC-strip + SAProuter-strip are SEMANTIC (capture kwargs,
#    assert no snc_*/saprouter keys reach the backend)
# ---------------------------------------------------------------------------

def _mk_wsrfc_node(sid: str = "S4H") -> SAPNode:
    n = SAPNode(sid=sid, ip="10.0.0.1")
    n.instances = [InstanceInfo(instance_nr="00", hostname="10.0.0.1")]
    n.wsrfc_available = True
    n.wsrfc_info = {"host": "10.0.0.1", "port": 8000,
                    "path": "/sap/bc/rfc", "scheme": "wss"}
    # PR 5g — wsRFC is opt-in; this helper exists to exercise wsRFC-branch
    # behaviour, so enable it.
    n.wsrfc_opt_in = True
    return n


class _CapturingFakeRFCConn:
    """Fake backend that captures the kwargs ``_get_connection`` passes
    so tests can assert strip semantics — not just the warn stdout."""

    last_kwargs: dict = {}

    def __init__(self, *_, **kwargs):
        type(self).last_kwargs = dict(kwargs)
        self._kwargs = kwargs

    def open(self):
        return True

    def close(self):
        return None

    def ping(self):
        return True

    def call(self, *_a, **_kw):
        return {}

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False


def test_snc_params_are_stripped_from_wsrfc_backend_call(monkeypatch):
    """Semantic test: the backend-level call MUST NOT receive any
    ``snc_*`` kwargs when wsRFC is active.  Prints the warn text as
    well (operator-facing), but the semantic assertion is on the
    captured kwargs."""
    node = _mk_wsrfc_node()
    node.snc_partnername = "p/secude:CN=S4H"

    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_snc_params_for",
                        lambda _n: {"snc_mode": "1", "snc_qop": "9",
                                    "snc_lib": "/opt/cryptolib",
                                    "snc_myname": "p/secude:CN=client",
                                    "snc_partnername": "p/secude:CN=S4H"})

    buf = io.StringIO()
    with redirect_stdout(buf):
        sapmap_rfc._get_connection(node, Credentials(username="x", password="y"))
    out = buf.getvalue()
    assert "SNC params configured but WSRFC endpoint takes precedence" in out

    captured = _CapturingFakeRFCConn.last_kwargs
    leaked_snc = [k for k in captured if k.startswith("snc_")]
    assert not leaked_snc, (
        f"SNC params LEAKED into the wsRFC backend call: {leaked_snc} — "
        f"_get_connection must strip them (SNC-strip branch of "
        f"_wsrfc_resolve_route route=='wsrfc')."
    )
    # wsRFC kwargs ARE expected in the strip case
    assert "wshost" in captured
    assert "ws_path" in captured


def test_saprouter_is_stripped_from_wsrfc_backend_call(monkeypatch):
    """Semantic test: the backend-level call MUST NOT receive a
    ``saprouter`` kwarg when wsRFC is active."""
    node = _mk_wsrfc_node()
    node.saprouter = "/H/router/S/3299/H/"

    _CapturingFakeRFCConn.last_kwargs = {}
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _CapturingFakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _CapturingFakeRFCConn)

    buf = io.StringIO()
    with redirect_stdout(buf):
        sapmap_rfc._get_connection(node, Credentials(username="x", password="y"))
    out = buf.getvalue()
    assert "SAProuter configured but WSRFC endpoint uses HTTP CONNECT" in out

    captured = _CapturingFakeRFCConn.last_kwargs
    assert "saprouter" not in captured, (
        "saprouter LEAKED into the wsRFC backend call — "
        "_get_connection must strip it (SAProuter-strip branch of "
        "_wsrfc_resolve_route route=='wsrfc')."
    )
    assert "wshost" in captured


# ---------------------------------------------------------------------------
# 6. UCON-scenario separation is documented — FAIL (not skip) if neither
#    CLAUDE.md nor the wiki page carry the note
# ---------------------------------------------------------------------------

def test_ucon_scenario_separation_is_documented():
    """The single most important operational note for anyone using
    wsRFC as a pivot: UCON has a separate scenario for the WebSocket
    transport.  Must be documented somewhere canonical.  FAILS (not
    skips) so a regression that strips the note surfaces in CI."""
    locations = []
    # CLAUDE.md is the first canonical surface.
    for rel in ("CLAUDE.md",):
        path = os.path.join(REPO_ROOT, rel)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if "UCON" in text and "wsRFC" in text:
            locations.append(rel)
    # Wiki page (if the repo-adjacent clone is present — won't be in
    # CI, so purely a bonus signal).
    wiki_candidates = [
        "/private/tmp/claude-501/s/237663122402/scratchpad/SAPMAP.wiki/WebSocket-RFC.md",
    ]
    for wp in wiki_candidates:
        if os.path.exists(wp):
            with open(wp, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            if "UCON" in text and "wsRFC" in text:
                locations.append(wp)

    assert locations, (
        "UCON/wsRFC scenario-separation note NOT found in CLAUDE.md "
        "or the wiki — this is the most important operational caveat "
        "for anyone using wsRFC as a pivot transport.  Restore it."
    )
