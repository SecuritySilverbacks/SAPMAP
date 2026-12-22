"""Pure-backend ping_verbose() must tag the WAS-7.00 RFCPING-reply
ValueError with a stable err_key.

saprfclib 0.2.5's ``Connection.ping()`` raises
``ValueError("RFCPING response missing return-code TLV 0x0420")`` when
the server's standalone RFCPING reply doesn't carry tag 0x0420.  This
is a kernel-700 / NetWeaver-7.00 wire-shape incompatibility (saprfclib
is only live-verified against kernels 793 and 916 per its own METADATA
"What works" matrix; 7.00 was never exercised).  The LOGON embeds its
own RFCPING parsed by a more forgiving walker in
``session._handle_logon_response``, so reaching the standalone ping
means the session already READY'd — i.e. the credentials
authenticated.

Prior to the fix this bubbled up as the generic ``except Exception``
branch's ``err_key=type(e).__name__`` ("ValueError"), which callers
could not reasonably whitelist without string-matching the message.
Now ``ping_verbose`` catches ``ValueError`` specifically and returns
``err_key="RFC_PING_PARSE_ERROR"``, giving
``sapmap_rfc.test_connection`` a stable key to whitelist (see
tests/test_test_connection_surfaces_error.py for that layer).
"""

from __future__ import annotations

from unittest.mock import MagicMock

from sap_rfc_pure import RFCConnection


def _bare_connection(fake_inner_conn):
    """Build an RFCConnection with ``_conn`` pre-wired to the fake,
    bypassing ``__init__``'s real logon so the test is pure-unit."""
    rfc = object.__new__(RFCConnection)
    rfc._conn = fake_inner_conn
    return rfc


def test_ping_verbose_tags_value_error_as_rfc_ping_parse_error():
    """The exact error string saprfclib 0.2.5 raises on a WAS 7.00
    RFCPING reply must come back as (False, "RFC_PING_PARSE_ERROR", msg).
    """
    inner = MagicMock()
    inner.ping.side_effect = ValueError(
        "RFCPING response missing return-code TLV 0x0420"
    )
    rfc = _bare_connection(inner)

    ok, err_key, err_msg = rfc.ping_verbose()

    assert ok is False
    assert err_key == "RFC_PING_PARSE_ERROR"
    assert "0x0420" in err_msg


def test_ping_verbose_ok_path_still_returns_empty_keys():
    """Backward-compat pin — the success path returns (True, "", "")."""
    inner = MagicMock()
    inner.ping.return_value = True
    rfc = _bare_connection(inner)

    assert rfc.ping_verbose() == (True, "", "")


def test_ping_verbose_other_exception_keeps_generic_classname_key():
    """Negative pin — non-ValueError exceptions must still land in the
    generic ``except Exception`` branch with err_key=type(e).__name__.
    This guards against the new ValueError handler accidentally
    swallowing unrelated errors (e.g. a transport RuntimeError).
    """
    inner = MagicMock()
    inner.ping.side_effect = RuntimeError("transport closed")
    rfc = _bare_connection(inner)

    ok, err_key, err_msg = rfc.ping_verbose()

    assert ok is False
    assert err_key == "RuntimeError"
    assert "transport closed" in err_msg


def test_ping_verbose_closed_handle_returns_invalid_handle_key():
    """Backward-compat pin for the None-conn early-return — unchanged
    but worth covering since the ValueError branch sits just above it.
    """
    rfc = object.__new__(RFCConnection)
    rfc._conn = None

    ok, err_key, err_msg = rfc.ping_verbose()
    assert ok is False
    assert err_key == "RFC_INVALID_HANDLE"
    assert err_msg
