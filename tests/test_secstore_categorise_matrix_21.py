"""Categoriser matrix pin for issue #21 close-out.

``modules/data_extraction/sapmap_secstore.py:categorise_entry`` is an
ORDERED cascade of regex / substring checks (RFC → DBCON → CTS →
SMTP → HMAC → OAuth2 → PSE → ``other``).  Issue #21's remaining
items each add a new category rule (SMTP tightening, PSE PIN wiring,
BASIC/GRAPH, SOAP RUNTIME, broadened HMAC).  Any new regex placed
above an existing branch can silently steal matches from that branch
— the GUI badge and downstream consumer would just quietly route to
the wrong code path.

This matrix pins every (ident, expected_category, expected_fields)
tuple we care about across ALL eight current categories plus
near-miss negatives.  Later PRs (#22+ of this stack) EXTEND the
matrix — they never silently loosen it.  If a new regex flips an
existing case, the test fails at CI before the merge lands.

Shape of each row: (ident, expected_category, expected_extras).
``expected_extras`` is a dict of sub-fields the categoriser must
stamp alongside ``category`` (e.g. ``dest_name`` for rfc entries,
``client_uuid`` for oauth2_client).  Pass ``None`` when the row has
no extras to assert.

Add rows for new categories as issue #21 PRs land — do not weaken
existing rows unless the semantics genuinely change.
"""
from __future__ import annotations

import pytest

from sapmap_secstore import categorise_entry


CATEGORISER_MATRIX = [
    # -- RFC (with user @ SID) ---------------------------------------
    ("/RFC/BACKUP@PRD",
     "rfc",
     {"rfc_user": "BACKUP", "target_sid": "PRD", "rfc_client": ""}),
    ("/RFC/BACKUP@PRDCLNT100",
     "rfc",
     {"rfc_user": "BACKUP", "target_sid": "PRD", "rfc_client": "100"}),
    ("/RFC/MY_USER@A4HCLNT001",
     "rfc",
     {"rfc_user": "MY_USER", "target_sid": "A4H", "rfc_client": "001"}),

    # -- RFC (bare destination, no user@SID) -------------------------
    ("/RFC/MY_CUSTOM_DEST",
     "rfc",
     {"dest_name": "MY_CUSTOM_DEST", "rfc_user": "", "target_sid": ""}),
    ("/RFC/PRD",
     "rfc",
     {"dest_name": "PRD", "target_sid": "PRD"}),

    # -- DBCON -------------------------------------------------------
    ("/DBCON/HANA_PRD",
     "db",
     None),
    ("/DBCON/SYBASE_SM",
     "db",
     None),

    # -- CTS ---------------------------------------------------------
    ("/CTS/TMSADM@DEVCLNT000",
     "cts",
     None),
    ("/CTS/PROFILE",
     "cts",
     None),

    # -- SMTP (compiled regex — issue #21 PR 1) ----------------------
    # Pin the full set the PR 1 tightened regex must catch, plus the
    # negative-regression row that was a false-positive under the
    # pre-PR-1 'SMTP' substring match (MY_RFC_SMTP_BRIDGE correctly
    # falls through to 'other' now).
    ("BC_SX_SMTP",
     "smtp",
     {"smtp_node_id": "", "smtp_is_oauth": False}),
    ("100 BC_SX_SMTP",
     "smtp",
     {"mandt": "100", "smtp_node_id": ""}),
    ("BC_SX_SMTP_PROD01",
     "smtp",
     {"smtp_node_id": "PROD01", "smtp_is_oauth": False}),
    ("/SMTP/CUSTOM_NODE",
     "smtp",
     {"smtp_node_id": "CUSTOM_NODE"}),
    ("/SAPSMTP/TEST",
     "smtp",
     {"smtp_node_id": "TEST"}),
    ("/BC/XOAUTH2/O365_GRAPH/SECRET_01",
     "smtp",
     {"smtp_is_oauth": True}),  # was 'other' pre-PR-1
    # Negative regression — the pre-PR-1 ``'SMTP' in ident.upper()``
    # substring claimed this as 'smtp'.  The compiled regex must NOT.
    ("MY_RFC_SMTP_BRIDGE",
     "other",
     None),

    # -- HMAC signing keys (issue #21 PR 5: broadened) ---------------
    # Legacy /HMAC_INDEP/ still stamps ns=HMAC_INDEP; PR 5 adds the
    # application-specific namespaces.
    ("/HMAC_INDEP/MY_KEY",
     "hmac",
     {"hmac_namespace": "HMAC_INDEP"}),
    ("/SMD/HMAC_SECRET",
     "hmac",
     {"hmac_namespace": "SMD"}),
    ("/SIGNALL/HMAC_KEY",
     "hmac",
     {"hmac_namespace": "SIGNALL"}),
    ("/ZSEC/HMAC_CUSTOM",
     "hmac",
     {"hmac_namespace": "ZSEC"}),
    # Catch-all /XYZ/HMAC_* for customer namespaces not in the hint
    # dictionary — stamps category='hmac' + hmac_app_hint=''.
    ("/XYZ/HMAC_FOO",
     "hmac",
     {"hmac_namespace": "XYZ", "hmac_app_hint": ""}),

    # -- OAuth2 client secret (OA2C_CS) ------------------------------
    ("/OA2C/CS_abcdef0123456789abcdef0123456789_01",
     "oauth2_client",
     {"client_uuid": "abcdef0123456789abcdef0123456789",
      "secret_seq": "01"}),
    ("/OA2C/CS_FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF_42",
     "oauth2_client",
     {"client_uuid": "ffffffffffffffffffffffffffffffff",
      "secret_seq": "42"}),

    # -- PSE / STRUST PIN -------------------------------------------
    ("/STRUST_PSE_PIN/SAPSSLS",
     "pse",
     None),
    ("/STRUST_PSE_PIN/ANONYM",
     "pse",
     None),

    # -- MANDT-prefixed idents (client-scoped) ----------------------
    ("100 /RFC/USER@PRD",
     "rfc",
     {"mandt": "100", "rfc_user": "USER", "target_sid": "PRD"}),
    ("000 /DBCON/HANA_SYSTEM",
     "db",
     {"mandt": "000"}),
    ("___ /CTS/PROFILE",
     "cts",
     {"mandt": ""}),   # cross-client prefix '___' strips to empty

    # -- 'other' catchalls — anchor the Tier 2/3 open items ----------
    # These MUST stay in 'other' until the matching issue #21 PR
    # lands.  Flipping them to a new category on an earlier PR is
    # how a silent categoriser-cascade regression would present —
    # the matrix fails loudly instead of letting it ship.
    # Issue #21 PR 4 — /SOAP RUNTIME/, /WSP_, /SRT/ categorised.
    ("/SOAP RUNTIME/MY_PROXY/LP_DEFAULT",
     "soap_consumer",
     {"soap_proxy_name": "MY_PROXY", "soap_logical_port": "LP_DEFAULT"}),
    ("/WSP_SOAP_RUNTIME",
     "soap_consumer",
     {"soap_proxy_name": "SOAP_RUNTIME", "soap_logical_port": ""}),
    ("/SRT/CTR_1234",
     "soap_consumer",
     {"soap_proxy_name": "CTR_1234", "soap_logical_port": ""}),
    # Negative regression — /SOAPUI/ (no slash separator into runtime)
    # must stay 'other'.
    ("/SOAPUI/RESULT",
     "other",
     None),
    # Issue #21 PR 3 — /SEC/BASIC/ + /GRAPH/ now categorised.
    ("/SEC/BASIC/MY_APP/USER1",
     "basic",
     {"basic_app_id": "MY_APP", "basic_user_id": "USER1"}),
    ("/SEC/BASIC/BARE_APP",
     "basic",
     {"basic_app_id": "BARE_APP", "basic_user_id": ""}),
    ("/GRAPH/contoso.onmicrosoft.com",
     "graph",
     {"graph_tenant": "contoso.onmicrosoft.com", "graph_client_id": ""}),
    ("/GRAPH/contoso.onmicrosoft.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
     "graph",
     {"graph_tenant": "contoso.onmicrosoft.com",
      "graph_client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}),
    # Negative regression — MY_SEC_BASIC_RELAY is custom and must
    # NOT be stolen by the /SEC/BASIC/ regex.
    ("MY_SEC_BASIC_RELAY",
     "other",
     None),
    ("/SEC/OTHER/APP",   # /SEC/ prefix but not /SEC/BASIC/ — must stay other
     "other",
     None),
    # (/SMD/HMAC_SECRET and /ZSEC/HMAC_CUSTOM now categorised as
    # 'hmac' per PR 5 — see the broader matrix rows above.)

    # -- hard negatives (must ALWAYS be 'other') ---------------------
    ("/IDOC/MY_CHANNEL",
     "other",
     None),
    ("/WHATEVER/NEW_NAMESPACE",
     "other",
     None),
    ("",
     "other",
     None),
]


@pytest.mark.parametrize("ident, expected_category, expected_extras",
                         CATEGORISER_MATRIX,
                         ids=lambda v: str(v)[:60])
def test_categorise_entry_matrix(ident, expected_category, expected_extras):
    """Pins a wide matrix of real-world SecStore idents to their
    categoriser verdicts so later PRs cannot silently steal matches
    across the ordered cascade in ``categorise_entry``."""
    entry = {"ident": ident, "password": "redacted"}
    out = categorise_entry(entry)

    assert out["category"] == expected_category, (
        f"ident {ident!r} categorised as {out['category']!r}, "
        f"expected {expected_category!r}; the categoriser cascade "
        f"may have silently reclaimed this ident — re-check regex "
        f"ordering in modules/data_extraction/sapmap_secstore.py:1805")

    if expected_extras:
        for key, value in expected_extras.items():
            assert out.get(key) == value, (
                f"ident {ident!r} extras mismatch on {key!r}: "
                f"got {out.get(key)!r}, expected {value!r}")


def test_categorise_entry_stamps_mandt_and_ident_clean():
    """categorise_entry must always stamp both 'mandt' and
    'ident_clean' — downstream consumers (rfc pairing, oa2c lookup)
    read these without re-parsing the raw ident."""
    out = categorise_entry({"ident": "100 /RFC/USER@PRD"})
    assert out["mandt"] == "100"
    assert out["ident_clean"] == "/RFC/USER@PRD"

    out = categorise_entry({"ident": "/DBCON/HANA_SYSTEM"})
    assert out["mandt"] == ""
    assert out["ident_clean"] == "/DBCON/HANA_SYSTEM"


def test_categorise_entry_returns_entry_in_place():
    """The categoriser mutates the entry dict and returns it for
    call-chaining. Both references point to the same object."""
    entry = {"ident": "/DBCON/MY_DB"}
    out = categorise_entry(entry)
    assert out is entry
    assert entry["category"] == "db"


def test_categorise_entry_empty_dict_does_not_raise():
    """A missing 'ident' key defaults to '' and categorises as
    'other' — the categoriser never throws on malformed input."""
    out = categorise_entry({})
    assert out["category"] == "other"


def test_categorise_entry_catchall_always_wins_when_no_regex_hits():
    """A genuinely unknown ident must land in 'other' (not in an
    earlier category by false-positive).  Pin for the catchall at
    line ~1883 — if a future regex is too greedy and claims this
    unregistered-shape ident, the test fails."""
    out = categorise_entry({"ident": "/BRAND_NEW/WEIRD_SHAPE/12345"})
    assert out["category"] == "other"
