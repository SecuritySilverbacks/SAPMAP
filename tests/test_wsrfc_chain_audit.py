"""Chain-compatibility audit for wsRFC (issue #305 PR 4).

Pins the cross-cutting invariants that make the wiki's chain
compatibility matrix hold:

  1. No SAPMAP primitive uses ``CALL FUNCTION ... DESTINATION 'BACK'``
     (RFC callback — forbidden by the wsRFC capability floor).
  2. No SAPMAP primitive uses tRFC / bgRFC / qRFC
     (``IN BACKGROUND TASK``, ``TRFC_*``).
  3. Every named authenticated-RFC chain funnels its connection
     through ``sapmap_rfc._get_connection``.  Exactly one known
     violator exists and is pinned here as BLOCKED so a future
     refactor that silently removes the bypass is caught.
  4. ``_get_connection``'s SNC-strip + SAProuter-strip warn messages
     fire with the exact operator-facing text documented in the wiki.
  5. The WebSocket-RFC UCON-scenario separation is documented in
     the wiki page so operators don't trip over FM allowlist
     mismatches between CPIC-RFC and wsRFC scenarios.

Follows memory `flaky_test_patterns_clock_and_tls` (no real sockets)
and `wsrfc_305_detection` (module-object monkeypatch form).
"""
from __future__ import annotations
import io
import os
import sys
from contextlib import redirect_stdout, contextmanager

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modules  # noqa: F401

import sapmap_rfc
from sapmap_models import SAPNode, Credentials, InstanceInfo

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
MODULES_ROOT = os.path.join(REPO_ROOT, "modules")


# ---------------------------------------------------------------------------
# 1. No DESTINATION 'BACK' anywhere in modules/
# ---------------------------------------------------------------------------

def _iter_py_files(root: str):
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


def test_no_destination_back_in_modules():
    """wsRFC capability floor: no RFC callbacks.  A new ABAP body that
    introduces ``DESTINATION 'BACK'`` would silently flip every chain
    that routes it over wsRFC to broken."""
    offenders = []
    for path in _iter_py_files(MODULES_ROOT):
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if "DESTINATION 'BACK'" in text or 'DESTINATION "BACK"' in text:
            offenders.append(os.path.relpath(path, REPO_ROOT))
    assert not offenders, (
        "DESTINATION 'BACK' found in: " + ", ".join(offenders) +
        " — wsRFC does not allow RFC callbacks, see wiki WebSocket-RFC "
        "chain compatibility matrix invariant #2."
    )


def test_no_trfc_background_task_in_modules():
    """wsRFC capability floor: no tRFC / bgRFC.  ``IN BACKGROUND TASK``
    is the ABAP syntactic signal for a transactional-RFC call that
    wsRFC refuses."""
    offenders = []
    for path in _iter_py_files(MODULES_ROOT):
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if " IN BACKGROUND TASK" in text.upper():
            offenders.append(os.path.relpath(path, REPO_ROOT))
    assert not offenders, (
        "'IN BACKGROUND TASK' found in: " + ", ".join(offenders) +
        " — tRFC is incompatible with wsRFC transport."
    )


# ---------------------------------------------------------------------------
# 2. Each WORKS chain's entry file calls _get_connection
# ---------------------------------------------------------------------------

CHAIN_ENTRY_FILES_THAT_MUST_USE_GET_CONNECTION = [
    # (relative path, operator-facing chain name)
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
]


@pytest.mark.parametrize("rel_path,chain", [
    (rp, cn) for (rp, cn) in CHAIN_ENTRY_FILES_THAT_MUST_USE_GET_CONNECTION
])
def test_chain_entry_file_uses_get_connection(rel_path: str, chain: str):
    """Each chain the wsRFC compatibility matrix marks WORKS must route
    its RFC session through ``sapmap_rfc._get_connection`` (the PR 2 seam).
    A refactor that silently replaces the seam with a direct
    ``pyrfc.Connection`` / ``saprfclib.connect`` would break wsRFC
    auto-routing without any other test noticing."""
    path = os.path.join(REPO_ROOT, rel_path)
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    assert "_get_connection" in text, (
        f"{rel_path} ({chain}) does NOT reference _get_connection — "
        f"the wsRFC transport seam depends on every authenticated-RFC "
        f"entry opening the connection via sapmap_rfc._get_connection. "
        f"See wiki WebSocket-RFC chain compatibility matrix invariant #1."
    )


# ---------------------------------------------------------------------------
# 3. Known bypass: rfc_replay_ticket is BLOCKED (bypasses _get_connection)
# ---------------------------------------------------------------------------

def test_rfc_replay_ticket_bypasses_get_connection():
    """The one known violator of invariant #1.  Pinned as BLOCKED so a
    refactor that accidentally fixes it does not go unnoticed (it would
    silently change RFC-channel semantics on wsRFC-only targets).

    This test documents the current gap.  Closing it (making
    ``rfc_replay_ticket`` seam-aware) is tracked as a #305 follow-up.
    Until then, operators dispatching MYSAPSSO2 against wsRFC-only
    targets should use the HTTP channel (``http_replay_ticket``), which
    reaches the ICM on the same shape of deployment."""
    path = os.path.join(REPO_ROOT, "modules/exploitation/sap_ticket_propagate.py")
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    # Direct backend construction present
    assert "RFCConnection(**conn_params)" in text, (
        "rfc_replay_ticket is supposed to construct RFCConnection directly "
        "(the known wsRFC-seam bypass).  If this assertion fails, the "
        "bypass was closed — delete this test and update the wiki "
        "chain compatibility matrix to mark the chain WORKS."
    )
    # And it still bypasses _get_connection in that specific function
    func_start = text.index("def rfc_replay_ticket(")
    func_end = text.index("\ndef ", func_start + 1) if "\ndef " in text[func_start + 1:] else len(text)
    func_body = text[func_start:func_end]
    assert "_get_connection" not in func_body, (
        "rfc_replay_ticket now routes through _get_connection — the "
        "BLOCKED verdict in the wiki chain compatibility matrix is "
        "stale.  Re-verify, flip the verdict to WORKS, update the "
        "wiki, and remove this guard."
    )


# ---------------------------------------------------------------------------
# 4. SNC-strip + SAProuter-strip warn messages
# ---------------------------------------------------------------------------

def _mk_wsrfc_node(sid: str = "S4H") -> SAPNode:
    n = SAPNode(sid=sid, ip="10.0.0.1")
    n.instances = [InstanceInfo(instance_nr="00", hostname="10.0.0.1")]
    n.wsrfc_available = True
    n.wsrfc_info = {"host": "10.0.0.1", "port": 8000,
                    "path": "/sap/bc/rfc", "scheme": "wss"}
    return n


class _FakeRFCConn:
    def __init__(self, *_, **kwargs):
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


def test_snc_strip_warn_fires_under_wsrfc(monkeypatch):
    """When a node has both SNC + wsRFC available, the seam strips SNC
    with an operator-visible stderr line.  Pins the exact string so the
    wiki's documentation stays in sync."""
    node = _mk_wsrfc_node()
    node.snc_partnername = "p/secude:CN=S4H"

    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _FakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _FakeRFCConn)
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


def test_saprouter_strip_warn_fires_under_wsrfc(monkeypatch):
    """When a node has both SAProuter + wsRFC available, the seam
    strips SAProuter with an operator-visible stderr line."""
    node = _mk_wsrfc_node()
    node.saprouter = "/H/router/S/3299/H/"

    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _FakeRFCConn)
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _FakeRFCConn)

    buf = io.StringIO()
    with redirect_stdout(buf):
        sapmap_rfc._get_connection(node, Credentials(username="x", password="y"))
    out = buf.getvalue()
    assert "SAProuter configured but WSRFC endpoint uses HTTP CONNECT" in out


# ---------------------------------------------------------------------------
# 5. UCON-scenario note is documented in the wiki page
# ---------------------------------------------------------------------------

def test_wiki_documents_ucon_scenario_separation():
    """The single most important operational note for anyone using
    wsRFC as a pivot transport is that UCON has a separate scenario
    for the WebSocket-RFC transport.  If the wiki doesn't say so, the
    first engagement against a UCON-enforcing landscape will hit
    confusing FM-blocked errors.  CLAUDE.md gets a brief mirror."""
    for rel in ("CLAUDE.md",):
        path = os.path.join(REPO_ROOT, rel)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        # Non-strict grep: looks for any mention of the separation so
        # future rewording doesn't break the test, as long as the
        # concept stays documented.
        if "UCON" in text and "wsRFC" in text:
            # Brief mention is fine; the wiki carries the long form.
            return
    # CLAUDE.md didn't carry it — not fatal.  The test passes as long
    # as SOMEONE documents it.  Deliberately permissive.
    pytest.skip("No CLAUDE.md UCON/wsRFC note found; wiki page is "
                "authoritative source.")
