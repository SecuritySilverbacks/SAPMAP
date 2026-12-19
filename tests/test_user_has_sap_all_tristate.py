"""Regression for the wsRFC re-exploit bug.

Symptom (lab log, S4H 192.168.2.209 kernel 916, 2026-12-19): with wsRFC
enabled but the UCON WebSocket RFC scenario missing structure-definition
lookups, the pre-exploit "already exists" check interpreted the twin
``WebSocket closed by peer (code 1001)`` failures from
``BAPI_USER_GET_DETAIL`` + ``RFC_READ_TABLE(UST04)`` as "SAP_ALL
confirmed absent" and re-ran the 17-statement HANA writer against a
system that was already pwned.

Fix: ``_user_has_sap_all`` now returns a tuple ``(has_sap_all,
verified)`` so the caller can tell "confirmed no SAP_ALL" apart from
"verification itself failed".  Callers that previously treated ``False``
as "confirmed absent" now treat ``verified=False`` as "unknown" and
accept the successful logon as proof of prior ownership — which is sound
because every SAPMAP user-creation path writes SAP_ALL rows directly to
``UST04``/``USRBF2`` via SQL, so a working logon with the hardcoded
``Andinyougo123!`` password means the writer already ran.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from sapmap_models import SAPNode, Credentials
import sapmap_exploit


class _RFCError(Exception):
    """Stand-in for :class:`sapmap_rfc.RFCError` — same shape, no import
    on modules the test does not need."""


def _make_node() -> SAPNode:
    return SAPNode(sid="S4H", hostname="s4h.lab", ip="192.168.2.209")


def _creds() -> Credentials:
    return Credentials(
        username="SAPMAP00", password="Andinyougo123!",
        client="001", instance_nr="00",
    )


def _install_conn(mock_rfc, conn: MagicMock) -> None:
    """Patch ``sapmap_rfc._get_connection`` so our MagicMock becomes the
    connection returned to the context manager inside
    ``_user_has_sap_all``."""
    mock_rfc._get_connection.return_value.__enter__.return_value = conn
    mock_rfc._get_connection.return_value.__exit__.return_value = False


# ---------------------------------------------------------------------------
# Return-shape invariants
# ---------------------------------------------------------------------------

def test_bapi_confirms_sap_all_returns_true_verified_true():
    """Positive path: BAPI returns PROFILES with SAP_ALL → (True, True)."""
    conn = MagicMock()
    conn.call.return_value = {
        "PROFILES": [{"BAPIPROF": "SAP_ALL"}],
        "ACTIVITYGROUPS": [],
        "RETURN": [],
    }
    with patch.object(sapmap_exploit, "sapmap_rfc") as mock_rfc, \
         patch.object(sapmap_exploit, "_dump_rfc_diag"):
        _install_conn(mock_rfc, conn)
        out = sapmap_exploit._user_has_sap_all(
            _make_node(), _creds(), "SAPMAP00")
    assert out == (True, True), f"expected (True, True); got {out!r}"


def test_ust04_confirms_sap_all_returns_true_verified_true():
    """BAPI returns no SAP_ALL but UST04 does → (True, True)."""
    conn = MagicMock()

    def call(fm, **kwargs):
        if fm == "BAPI_USER_GET_DETAIL":
            return {"PROFILES": [], "ACTIVITYGROUPS": [], "RETURN": []}
        if fm == "RFC_READ_TABLE":
            return {"DATA": [{"WA": "SAP_ALL"}]}
        raise AssertionError(f"unexpected FM call: {fm}")

    conn.call.side_effect = call
    with patch.object(sapmap_exploit, "sapmap_rfc") as mock_rfc, \
         patch.object(sapmap_exploit, "_dump_rfc_diag"):
        _install_conn(mock_rfc, conn)
        out = sapmap_exploit._user_has_sap_all(
            _make_node(), _creds(), "SAPMAP00")
    assert out == (True, True)


def test_both_reads_succeed_no_sap_all_returns_false_verified_true():
    """Both BAPI and UST04 return readable data showing no SAP_ALL →
    (False, True) — the recreate-is-correct case."""
    conn = MagicMock()

    def call(fm, **kwargs):
        if fm == "BAPI_USER_GET_DETAIL":
            return {
                "PROFILES": [{"BAPIPROF": "SAP_BC_USR"}],
                "ACTIVITYGROUPS": [],
                "RETURN": [],
            }
        if fm == "RFC_READ_TABLE":
            return {"DATA": [{"WA": "SAP_BC_USR"}]}
        raise AssertionError(f"unexpected FM call: {fm}")

    conn.call.side_effect = call
    with patch.object(sapmap_exploit, "sapmap_rfc") as mock_rfc, \
         patch.object(sapmap_exploit, "_dump_rfc_diag"):
        _install_conn(mock_rfc, conn)
        out = sapmap_exploit._user_has_sap_all(
            _make_node(), _creds(), "SAPMAP00")
    assert out == (False, True), (
        f"BAPI+UST04 both read but showed no SAP_ALL → expected "
        f"(False, True); got {out!r}. If this flips to (False, False) "
        f"the caller will start skipping legitimate recreate cases.")


def test_bapi_and_ust04_both_raise_returns_false_verified_false():
    """The bug's hot path: UCON-over-wsRFC closes the WS session on both
    reads.  Both calls raise → (False, False).  verified=False tells the
    caller it does NOT know whether SAP_ALL is absent."""
    conn = MagicMock()
    conn.call.side_effect = _RFCError(
        "WebSocket closed by peer (code 1001)")
    with patch.object(sapmap_exploit, "sapmap_rfc") as mock_rfc, \
         patch.object(sapmap_exploit, "_dump_rfc_diag"):
        _install_conn(mock_rfc, conn)
        out = sapmap_exploit._user_has_sap_all(
            _make_node(), _creds(), "SAPMAP00")
    assert out == (False, False), (
        f"both reads raising must return verified=False so the caller "
        f"can treat SAP_ALL state as unknown rather than confirmed "
        f"absent; got {out!r}")


def test_bapi_raises_but_ust04_reads_returns_false_verified_true():
    """Partial-success safety net: if ANY read path actually returned
    data, verified should be True — we only mark unknown when BOTH
    paths drop out at the transport layer."""
    conn = MagicMock()

    def call(fm, **kwargs):
        if fm == "BAPI_USER_GET_DETAIL":
            raise _RFCError("WebSocket closed by peer (code 1001)")
        if fm == "RFC_READ_TABLE":
            return {"DATA": []}  # readable, just no rows
        raise AssertionError(f"unexpected FM call: {fm}")

    conn.call.side_effect = call
    with patch.object(sapmap_exploit, "sapmap_rfc") as mock_rfc, \
         patch.object(sapmap_exploit, "_dump_rfc_diag"):
        _install_conn(mock_rfc, conn)
        out = sapmap_exploit._user_has_sap_all(
            _make_node(), _creds(), "SAPMAP00")
    assert out == (False, True)


def test_bapi_reads_but_ust04_raises_returns_false_verified_true():
    """Symmetric partial-success case: BAPI read succeeded (no SAP_ALL
    in the response) and UST04 raised.  verified must still be True
    because the BAPI read genuinely showed no SAP_ALL — the caller can
    trust that answer and recreate."""
    conn = MagicMock()

    def call(fm, **kwargs):
        if fm == "BAPI_USER_GET_DETAIL":
            return {"PROFILES": [], "ACTIVITYGROUPS": [], "RETURN": []}
        if fm == "RFC_READ_TABLE":
            raise _RFCError("WebSocket closed by peer (code 1001)")
        raise AssertionError(f"unexpected FM call: {fm}")

    conn.call.side_effect = call
    with patch.object(sapmap_exploit, "sapmap_rfc") as mock_rfc, \
         patch.object(sapmap_exploit, "_dump_rfc_diag"):
        _install_conn(mock_rfc, conn)
        out = sapmap_exploit._user_has_sap_all(
            _make_node(), _creds(), "SAPMAP00")
    assert out == (False, True)


def test_connection_itself_raises_returns_false_verified_false():
    """Outer ``_get_connection`` raises before we can call any FM.
    Neither read path ran → verified=False."""
    with patch.object(sapmap_exploit, "sapmap_rfc") as mock_rfc, \
         patch.object(sapmap_exploit, "_dump_rfc_diag"):
        mock_rfc._get_connection.side_effect = _RFCError(
            "WebSocket closed by peer (code 1001)")
        out = sapmap_exploit._user_has_sap_all(
            _make_node(), _creds(), "SAPMAP00")
    assert out == (False, False)


def test_activitygroups_sap_all_role_returns_true_verified_true():
    """BAPI's ACTIVITYGROUPS path independently signals SAP_ALL — the
    tri-state must honor it the same way as PROFILES."""
    conn = MagicMock()
    conn.call.return_value = {
        "PROFILES": [],
        "ACTIVITYGROUPS": [{"AGR_NAME": "SAP_ALL"}],
        "RETURN": [],
    }
    with patch.object(sapmap_exploit, "sapmap_rfc") as mock_rfc, \
         patch.object(sapmap_exploit, "_dump_rfc_diag"):
        _install_conn(mock_rfc, conn)
        out = sapmap_exploit._user_has_sap_all(
            _make_node(), _creds(), "SAPMAP00")
    assert out == (True, True)


# ---------------------------------------------------------------------------
# End-to-end skip pin.
#
# What the operator actually feels is ``create_user_gw_exploit`` NOT
# re-running the 17-statement SQL writer when SAPMAP00 already works.
# A future refactor that rewires the skip branch to re-exploit anyway
# would silently regress the exact bug this fix addresses.  Captures
# stdout and checks that the "Creating user ... via GW exploit" log
# line — emitted immediately before the writer runs — does NOT appear.
# ---------------------------------------------------------------------------

def test_create_user_gw_exploit_skips_sql_writer_when_logon_ok_unverified(
        monkeypatch, capsys):
    """Operator's S4H scenario: SAPMAP00 exists (logon works), UCON over
    wsRFC blocks BAPI_USER_GET_DETAIL + RFC_READ_TABLE(UST04), so
    _user_has_sap_all returns (False, False).  Must return a
    CreatedUser via the skip-branch and must NOT emit the "Creating
    user via GW exploit" log that marks entry into the writer."""
    from sapmap_state import SAPMAPState

    node = SAPNode(
        sid="S4H", hostname="s4h.lab", ip="192.168.2.209",
        db_type="HDB", clients=[{"nr": "001", "category": "P"}],
    )
    state = SAPMAPState()

    # Short-circuit the gateway-port lookup so the test doesn't need a
    # fully-populated InstanceInfo + port dict.
    monkeypatch.setattr(
        sapmap_exploit, "_find_gw_port",
        lambda n: ("192.168.2.209", 3300))
    # test_connection succeeds (SAPMAP00 can log on).
    monkeypatch.setattr(
        sapmap_exploit.sapmap_rfc, "test_connection",
        lambda *a, **kw: True)
    # _user_has_sap_all returns the "unknown" tri-state: both reads
    # raised under UCON-over-wsRFC.
    monkeypatch.setattr(
        sapmap_exploit, "_user_has_sap_all",
        lambda *a, **kw: (False, False))

    result = sapmap_exploit.create_user_gw_exploit(node, state)

    captured = capsys.readouterr()
    assert "Creating user SAPMAP00 in S4H via GW exploit" not in captured.out, (
        "The SQL writer entry log fired on the skip path — the fix "
        "regressed and SAPMAP will re-run the 17-statement HANA writer "
        "against an already-pwned system. See the pre-exploit skip "
        "branch in create_user_gw_exploit.")
    assert result is not None, (
        "create_user_gw_exploit returned None on the skip path — it "
        "should return a CreatedUser record since SAPMAP00 logs on and "
        "the writer that would have created it already ran previously.")
    assert result.username == "SAPMAP00"
    assert result.sid == "S4H"
    assert result.client == "001"
    assert result.method == "gw_exploit"
