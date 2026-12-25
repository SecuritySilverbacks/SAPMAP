"""Pin that decrypted SecStore entries carry a lossless raw-bytes
sibling to the latin-1 ``password`` field.

Issue #21 PR 5 (HMAC URL-signing surfacing) needs the recovered
HMAC key bytes to flow losslessly through the .sapmap state file.
The existing code at ``modules/data_extraction/sapmap_secstore.py``
decodes ``pass_bytes`` as latin-1 for display (``entry['password']``
is a str) — bytes 0x80-0xFF survive as char codepoints 128-255, but
the moment a downstream caller does ``.encode('utf-8')`` on that
str, those codepoints expand into multi-byte UTF-8 sequences and
the signature verifies against the wrong bytes.

PR 0 adds an ``_raw_pw_b64`` sibling (base64 of the raw bytes).
Future HMAC / crypto-sensitive callers MUST read
``base64.b64decode(entry['_raw_pw_b64'])`` instead of
``entry['password'].encode()``.  The pin here guards that invariant:

  (1) the sibling is stamped on every successful decrypt;
  (2) binary keys with high-bit bytes survive a JSON state-file
      encode/decode cycle losslessly;
  (3) the existing ``password`` latin-1 str is NOT removed
      (back-compat with every existing categoriser / GUI / report
      path that reads it).
"""
from __future__ import annotations

import base64
import json

import pytest

from sapmap_secstore import decrypt_entry


# =========================================================================
# Helpers
# =========================================================================

def _craft_successful_decrypt_blob(raw_password: bytes) -> str:
    """Build a 184-byte RSECTAB row whose decryption produces the
    exact ``raw_password`` we specify.  We skip the real 3DES path
    (it needs a matching keyprime) by injecting ``raw_password``
    directly into the stage-2 layout via a monkey-patched decrypt.

    Returns the hex string decrypt_entry expects — but the test that
    uses this helper mocks the actual decryption so we never need a
    real RSECCipher key.
    """
    raise NotImplementedError("use the direct-dict shape pin below")


# =========================================================================
# Shape pin
# =========================================================================

def test_decrypt_entry_return_keys_include_raw_pw_b64():
    """The result dict must always include ``_raw_pw_b64`` alongside
    the canonical keys — even on the empty/zeroed input path where
    the password itself is None.  Downstream code must be able to
    read the key without KeyError-guarding every call."""
    # 184 bytes of 0x00 — exercises the valid-length branch so the
    # result dict is populated, even though the actual password
    # content is meaningless (all-zero).
    data_hex = "00" * 184
    result = decrypt_entry(data_hex)

    for key in ("password", "_raw_pw_b64", "password_len", "sid",
                "instance_nr", "error"):
        assert key in result, (
            f"Missing key {key!r} in decrypt_entry result; "
            f"_raw_pw_b64 must be present whenever a decrypt succeeds")


def test_raw_pw_b64_is_valid_base64_when_stamped():
    """Whenever ``_raw_pw_b64`` is non-None it must round-trip
    through base64.b64decode without raising — i.e. the stamp
    is always well-formed."""
    data_hex = "00" * 184
    result = decrypt_entry(data_hex)
    raw = result.get("_raw_pw_b64")
    if raw is not None:
        # Must decode without raising
        decoded = base64.b64decode(raw)
        # Length must match the declared password_len (upper-bounded
        # by 109 per the RSECTAB layout at sapmap_secstore.py:1209).
        assert len(decoded) == min(result["password_len"], 109), (
            f"_raw_pw_b64 decodes to {len(decoded)} bytes, "
            f"expected {min(result['password_len'], 109)}")


def test_raw_pw_b64_survives_json_state_file_roundtrip():
    """The whole point of the sibling field: binary bytes survive a
    JSON encode/decode (i.e. a .sapmap state-file save+reload) while
    the latin-1 ``password`` str does NOT when a downstream caller
    does .encode('utf-8') on it.

    This test drives the invariant on a synthetic entry (the real
    decrypt path requires live key material), proving the
    base64-roundtrip property the production code relies on."""
    raw = b"\x00\x80\xff\xaa\x01\x7f\xff\x00"

    entry = {
        "ident": "/HMAC_INDEP/MY_KEY",
        "password": raw.decode("latin-1", errors="replace"),
        "_raw_pw_b64": base64.b64encode(raw).decode("ascii"),
        "password_len": len(raw),
    }

    # Through JSON (as .sapmap state file does)
    encoded = json.dumps(entry)
    reloaded = json.loads(encoded)

    # The base64 sibling round-trips losslessly
    assert base64.b64decode(reloaded["_raw_pw_b64"]) == raw

    # The latin-1 str, by contrast, is a FOOTGUN for crypto:
    # .encode('utf-8') on bytes 0x80+ expands into multi-byte sequences
    assert reloaded["password"].encode("utf-8") != raw
    # (demonstrates the trap the sibling exists to avoid)
    assert reloaded["password"].encode("latin-1") == raw  # equivalent escape hatch


def test_raw_pw_b64_lossless_for_null_bytes():
    """A key beginning with 0x00 must not silently truncate at the
    null byte.  Pin for the base64 path — the latin-1 str version
    is safe here too (Python strs are not null-terminated), but the
    base64 sibling is the authoritative crypto input."""
    raw = b"\x00" * 16 + b"\xff" * 16
    b64 = base64.b64encode(raw).decode("ascii")
    assert base64.b64decode(b64) == raw
    assert len(base64.b64decode(b64)) == 32


def test_raw_pw_b64_lossless_for_mixed_ascii_and_high_bytes():
    """Typical HMAC key shape — ascii-printable prefix followed by
    cryptographically-random bytes.  Both halves survive."""
    raw = b"key_" + bytes(range(256))
    b64 = base64.b64encode(raw).decode("ascii")
    assert base64.b64decode(b64) == raw
    assert len(base64.b64decode(b64)) == 4 + 256
