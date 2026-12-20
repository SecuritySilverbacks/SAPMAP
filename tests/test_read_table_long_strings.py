#!/usr/bin/env python3
"""Regression tests for sapmap_rfc.read_table's long-strings path.

Operator-surfaced bug: with ``long_strings=True`` and
``USE_ET_DATA_4_RETURN='X'`` some S/4 kernels populate ET_DATA but
leave the FIELDS metadata table empty.  read_table used to parse the
WA against an empty column list, returning a list of empty dicts —
visible downstream as "rows exist but every BNAME / EXTID / TYPE is
missing".  USREXTID on S4H was the canonical victim because no other
column-name-aware caller used the long_strings flag.

Fix: fall back to the caller's requested ``fields`` as the column
ordering when the kernel returns no FIELDS metadata.
"""
from __future__ import annotations

from contextlib import contextmanager
from unittest.mock import MagicMock


@contextmanager
def _fake_conn(rfc_result):
    """Yield a fake _get_connection() context whose .call() returns
    the given RFC_READ_TABLE result dict."""
    conn = MagicMock()
    conn.call.return_value = rfc_result
    @contextmanager
    def _ctx(*_a, **_kw):
        yield conn
    yield _ctx


def _node():
    from sapmap_models import SAPNode, InstanceInfo
    n = SAPNode(sid="S4H", ip="10.0.0.5", hostname="s4h",
                 system_type="ABAP")
    n.instances.append(InstanceInfo(instance_nr="00", ip="10.0.0.5",
                                     ports={3300: "gateway"}))
    return n


def test_read_table_long_strings_recovers_when_kernel_omits_fields_meta(
        monkeypatch):
    """Real S/4 quirk: ET_DATA populated, FIELDS empty.  read_table
    should fall back to the caller's requested fields as the column
    ordering and produce populated row dicts."""
    import sapmap_rfc
    rfc_result = {
        "FIELDS":  [],                  # <-- empty metadata
        "ET_DATA": [
            {"WA": "001|DDIC|testuser@example.com|DN|000"},
            {"WA": "001|JORIS|jvdv@example.com|DN|000"},
        ],
    }
    with _fake_conn(rfc_result) as ctx_factory:
        monkeypatch.setattr(sapmap_rfc, "_get_connection", ctx_factory)
        rows = sapmap_rfc.read_table(
            _node(), "USREXTID",
            fields=["MANDT", "BNAME", "EXTID", "TYPE", "SEQNO"],
            long_strings=True)
    assert len(rows) == 2
    assert rows[0]["MANDT"] == "001"
    assert rows[0]["BNAME"] == "DDIC"
    assert rows[0]["EXTID"] == "testuser@example.com"
    assert rows[0]["TYPE"] == "DN"
    assert rows[0]["SEQNO"] == "000"
    assert rows[1]["BNAME"] == "JORIS"


def test_read_table_long_strings_honours_kernel_fields_when_present(
        monkeypatch):
    """When FIELDS IS populated by the kernel, we keep using it (the
    kernel might have reordered our request).  Confirms the fallback
    doesn't override valid metadata."""
    import sapmap_rfc
    rfc_result = {
        # Kernel returned fields in a different order than requested.
        "FIELDS":  [{"FIELDNAME": "BNAME", "OFFSET": 0, "LENGTH": 12},
                    {"FIELDNAME": "EXTID", "OFFSET": 0, "LENGTH": 1024},
                    {"FIELDNAME": "TYPE",  "OFFSET": 0, "LENGTH": 1}],
        "ET_DATA": [{"WA": "DDIC|testuser@example.com|DN"}],
    }
    with _fake_conn(rfc_result) as ctx_factory:
        monkeypatch.setattr(sapmap_rfc, "_get_connection", ctx_factory)
        rows = sapmap_rfc.read_table(
            _node(), "USREXTID",
            fields=["MANDT", "BNAME", "EXTID", "TYPE", "SEQNO"],
            long_strings=True)
    assert len(rows) == 1
    assert rows[0]["BNAME"] == "DDIC"
    assert rows[0]["EXTID"] == "testuser@example.com"
    assert rows[0]["TYPE"] == "DN"


def test_read_table_typed_struct_rows_still_work(monkeypatch):
    """Some S/4 patches return ET_DATA as typed-struct rows (column
    name → value) instead of delimited WA.  Ensure that path still
    matches even with empty FIELDS metadata."""
    import sapmap_rfc
    rfc_result = {
        "FIELDS":  [],
        "ET_DATA": [
            {"MANDT": "001", "BNAME": "DDIC",
             "EXTID": "testuser@example.com",
             "TYPE": "DN", "SEQNO": "000"},
        ],
    }
    with _fake_conn(rfc_result) as ctx_factory:
        monkeypatch.setattr(sapmap_rfc, "_get_connection", ctx_factory)
        rows = sapmap_rfc.read_table(
            _node(), "USREXTID",
            fields=["MANDT", "BNAME", "EXTID", "TYPE", "SEQNO"],
            long_strings=True)
    assert len(rows) == 1
    assert rows[0]["BNAME"] == "DDIC"


def test_read_table_typed_struct_lowercase_keys(monkeypatch):
    """Regression for the S4H operator bug: kernel returned ET_DATA
    rows as typed structs with lowercase column names — our case-
    sensitive lookup missed them and emitted empty dicts.  The fix
    normalises lookup to uppercase before comparing."""
    import sapmap_rfc
    rfc_result = {
        "FIELDS":  [],
        "ET_DATA": [
            {"mandt": "001", "bname": "DDIC",
             "extid": "testuser@example.com",
             "type":  "DN", "seqno": "000"},
            {"mandt": "001", "bname": "JORIS",
             "extid": "joris@example.com",
             "type":  "LD", "seqno": "000"},
        ],
    }
    with _fake_conn(rfc_result) as ctx_factory:
        monkeypatch.setattr(sapmap_rfc, "_get_connection", ctx_factory)
        rows = sapmap_rfc.read_table(
            _node(), "USREXTID",
            fields=["MANDT", "BNAME", "EXTID", "TYPE", "SEQNO"],
            long_strings=True)
    assert len(rows) == 2
    assert rows[0]["BNAME"] == "DDIC"
    assert rows[0]["EXTID"] == "testuser@example.com"
    assert rows[0]["TYPE"] == "DN"
    assert rows[1]["BNAME"] == "JORIS"
    assert rows[1]["TYPE"] == "LD"


def test_read_table_where_splits_at_word_boundary(monkeypatch):
    """Operator-surfaced bug: capability analyser AGR_1251 reads with
    8+ OR-joined role names produced OPTION_NOT_VALID / "A Boolean
    expression …".  Cause: read_table sliced the WHERE clause at
    exactly 72 chars, breaking a role-name token in half.  ABAP
    concatenates the OPTIONS rows and sees garbage.

    Fix asserts every emitted OPTIONS row ends at a whitespace
    boundary so no token gets split across rows."""
    import sapmap_rfc
    captured = {}
    def _capture(*_args, **params):
        captured.update(params)
        return {"FIELDS": [], "DATA": []}
    class _C:
        call = staticmethod(_capture)
    from contextlib import contextmanager
    @contextmanager
    def _ctx(*a, **kw): yield _C()
    monkeypatch.setattr(sapmap_rfc, "_get_connection", _ctx)
    where = " OR ".join(
        f"AGR_NAME = 'SAP_BC_BASIS_ADMINISTRATOR_{i}'" for i in range(6))
    sapmap_rfc.read_table(
        _node(), "AGR_1251", fields=["AGR_NAME", "OBJECT"],
        where=where, max_rows=100)
    opts = captured.get("OPTIONS") or []
    assert opts, "OPTIONS should be populated for non-empty WHERE"
    # Each row ≤ 72 chars
    for row in opts:
        assert len(row["TEXT"]) <= 72, \
            f"row exceeds 72 chars: {row['TEXT']!r}"
    # No mid-token split — no row ends with an unbalanced quote or
    # partial role name.  Concatenating rows back with spaces must
    # reproduce the original clause (modulo whitespace normalisation).
    joined = " ".join(r["TEXT"] for r in opts)
    # Every role name from the original clause is present intact
    for i in range(6):
        role = f"SAP_BC_BASIS_ADMINISTRATOR_{i}"
        assert role in joined, \
            f"role {role!r} split across OPTIONS rows: {joined!r}"


def test_read_table_where_hard_split_when_no_whitespace(monkeypatch):
    """Degenerate case: a single token >72 chars.  Hard-split at 72
    is the only option — assert we still emit rows and don't hang."""
    import sapmap_rfc
    captured = {}
    def _capture(*_args, **params):
        captured.update(params); return {"FIELDS": [], "DATA": []}
    class _C: call = staticmethod(_capture)
    from contextlib import contextmanager
    @contextmanager
    def _ctx(*a, **kw): yield _C()
    monkeypatch.setattr(sapmap_rfc, "_get_connection", _ctx)
    huge = "A" * 200   # 200-char token, no whitespace
    sapmap_rfc.read_table(_node(), "T", fields=["F"],
                           where=huge, max_rows=1)
    opts = captured["OPTIONS"]
    assert len(opts) == 3   # 200 / 72 = 2.78 → 3 rows
    for row in opts[:-1]:
        assert len(row["TEXT"]) == 72
    assert "".join(r["TEXT"] for r in opts) == huge


def test_read_table_typed_struct_with_wa_present_but_no_delim(monkeypatch):
    """Edge case: kernel returns BOTH a WA (empty / non-delimited) and
    typed-struct keys.  Parser should prefer the typed-struct payload
    so the columns get populated correctly."""
    import sapmap_rfc
    rfc_result = {
        "FIELDS":  [],
        "ET_DATA": [
            {"WA": "", "BNAME": "DDIC", "EXTID": "x",
             "TYPE": "DN", "MANDT": "001", "SEQNO": "0"},
        ],
    }
    with _fake_conn(rfc_result) as ctx_factory:
        monkeypatch.setattr(sapmap_rfc, "_get_connection", ctx_factory)
        rows = sapmap_rfc.read_table(
            _node(), "USREXTID",
            fields=["MANDT", "BNAME", "EXTID", "TYPE", "SEQNO"],
            long_strings=True)
    assert rows[0]["BNAME"] == "DDIC"


# --- Issue #343: USR02 / DATA_BUFFER_EXCEEDED ------------------------

def test_read_table_parses_line_keyed_et_data(monkeypatch):
    """Issue #343 / S4H kernel 916: ET_DATA WA is named LINE (STRING
    line type), not WA.  The parser must treat LINE as a delimited-WA
    alternative so USR02 reads come back populated instead of silently
    emitting empty dicts."""
    import sapmap_rfc
    # Realistic USR02 shape: full-width BCODE (16 hex), PASSCODE (40)
    rfc_result = {
        "FIELDS": [
            {"FIELDNAME": "MANDT",         "OFFSET": 0, "LENGTH": 3},
            {"FIELDNAME": "BNAME",         "OFFSET": 0, "LENGTH": 12},
            {"FIELDNAME": "BCODE",         "OFFSET": 0, "LENGTH": 16},
            {"FIELDNAME": "PASSCODE",      "OFFSET": 0, "LENGTH": 40},
            {"FIELDNAME": "PWDSALTEDHASH", "OFFSET": 0, "LENGTH": 255},
            {"FIELDNAME": "CODVN",         "OFFSET": 0, "LENGTH": 1},
            {"FIELDNAME": "USTYP",         "OFFSET": 0, "LENGTH": 1},
            {"FIELDNAME": "UFLAG",         "OFFSET": 0, "LENGTH": 2},
        ],
        "ET_DATA": [
            {"LINE": "001|GO_IN|C76AB3A59599FE3A|"
                     "CF017A9A4F1F53ED69CEDC773072B1B24A063A63|"
                     "|G|S|0"},
            {"LINE": "001|DDIC|0000000000000000|"
                     "0000000000000000000000000000000000000000|"
                     "{x-isSHA512, 15000}abc|H|B|0"},
        ],
    }
    with _fake_conn(rfc_result) as ctx_factory:
        monkeypatch.setattr(sapmap_rfc, "_get_connection", ctx_factory)
        rows = sapmap_rfc.read_table(
            _node(), "USR02",
            fields=["MANDT", "BNAME", "BCODE", "PASSCODE",
                    "PWDSALTEDHASH", "CODVN", "USTYP", "UFLAG"],
            long_strings=True)
    assert len(rows) == 2
    # Full-width RAW fields — 16 chars for BCODE (RAW 8 → hex 16),
    # 40 chars for PASSCODE (RAW 20 → hex 40).
    assert rows[0]["BNAME"] == "GO_IN"
    assert rows[0]["BCODE"] == "C76AB3A59599FE3A"
    assert len(rows[0]["BCODE"]) == 16
    assert rows[0]["PASSCODE"] == "CF017A9A4F1F53ED69CEDC773072B1B24A063A63"
    assert len(rows[0]["PASSCODE"]) == 40
    assert rows[0]["CODVN"] == "G"
    assert rows[1]["BNAME"] == "DDIC"
    assert rows[1]["PWDSALTEDHASH"].startswith("{x-isSHA512")


def test_read_table_parses_lowercase_line_key(monkeypatch):
    """pyrfc binding variant that lowercases the ET_DATA key.  Parser
    must still match it case-insensitively."""
    import sapmap_rfc
    rfc_result = {
        "FIELDS": [],
        "ET_DATA": [{"line": "001|DDIC|AAAA|BBBB"}],
    }
    with _fake_conn(rfc_result) as ctx_factory:
        monkeypatch.setattr(sapmap_rfc, "_get_connection", ctx_factory)
        rows = sapmap_rfc.read_table(
            _node(), "USR02",
            fields=["MANDT", "BNAME", "BCODE", "PASSCODE"],
            long_strings=True)
    assert rows[0]["BNAME"] == "DDIC"
    assert rows[0]["BCODE"] == "AAAA"


def test_read_table_retries_with_long_strings_on_data_buffer_exceeded(
        monkeypatch):
    """Issue #343: when the classic DATA path trips DATA_BUFFER_EXCEEDED
    (the request's serialised row width exceeds the kernel's 512-byte
    WA buffer), read_table should auto-retry once with
    USE_ET_DATA_4_RETURN='X' instead of silently returning []."""
    import sapmap_rfc
    calls = {"n": 0, "params_history": []}

    class _DataBufferExceeded(Exception):
        key = "DATA_BUFFER_EXCEEDED"
        message = "Data buffer exceeded"

    def _call(*_args, **params):
        calls["n"] += 1
        calls["params_history"].append(dict(params))
        if calls["n"] == 1:
            # First call: no USE_ET_DATA_4_RETURN → kernel throws
            assert "USE_ET_DATA_4_RETURN" not in params
            raise _DataBufferExceeded()
        # Second call: should carry the flag
        assert params.get("USE_ET_DATA_4_RETURN") == "X"
        return {
            "FIELDS": [],
            "ET_DATA": [{"LINE": "001|DDIC|AAAAAAAAAAAAAAAA"}],
        }

    class _C:
        call = staticmethod(_call)
    from contextlib import contextmanager
    @contextmanager
    def _ctx(*a, **kw):
        yield _C()
    monkeypatch.setattr(sapmap_rfc, "_get_connection", _ctx)
    rows = sapmap_rfc.read_table(
        _node(), "USR02",
        fields=["MANDT", "BNAME", "BCODE"],
        max_rows=9999)
    assert calls["n"] == 2, "read_table should auto-retry exactly once"
    assert len(rows) == 1
    assert rows[0]["BNAME"] == "DDIC"
    assert rows[0]["BCODE"] == "AAAAAAAAAAAAAAAA"


def test_read_table_long_strings_does_not_retry_on_data_buffer_exceeded(
        monkeypatch):
    """If the caller already set long_strings=True and the kernel STILL
    raises DATA_BUFFER_EXCEEDED (pathological WHERE clause, or a very
    old kernel that doesn't honour the flag), we must NOT loop
    forever — one attempt is enough."""
    import sapmap_rfc
    calls = {"n": 0}

    class _DataBufferExceeded(Exception):
        key = "DATA_BUFFER_EXCEEDED"

    def _call(*_args, **_params):
        calls["n"] += 1
        raise _DataBufferExceeded()

    class _C:
        call = staticmethod(_call)
    from contextlib import contextmanager
    @contextmanager
    def _ctx(*a, **kw):
        yield _C()
    monkeypatch.setattr(sapmap_rfc, "_get_connection", _ctx)
    rows = sapmap_rfc.read_table(
        _node(), "USR02",
        fields=["MANDT", "BNAME", "BCODE"],
        long_strings=True, quiet=True)
    assert calls["n"] == 1
    assert rows == []


def test_download_password_hashes_uses_long_strings(monkeypatch):
    """download_password_hashes Method 2 must request long_strings=True
    so modern S/4 kernels return full BCODE / PASSCODE instead of the
    half-width RAW-to-CHAR truncation."""
    import sapmap_rfc
    captured_calls = []

    def _fake_read_table(_node, _table, fields=None, **kwargs):
        captured_calls.append({"table": _table, "fields": fields,
                                "kwargs": kwargs})
        # Return realistic kernel-916 full-width shape
        return [
            {"MANDT": "001", "BNAME": "DDIC",
             "BCODE":    "0000000000000000",      # 16 chars → full
             "PASSCODE": "0" * 40,                # 40 chars → full
             "PWDSALTEDHASH": "{x-isSHA512}xyz",
             "CODVN": "H", "USTYP": "B", "UFLAG": "0"},
        ]

    # Force Method 2 (no SXPG DB CLI available)
    monkeypatch.setattr(sapmap_rfc, "_download_hashes_via_sxpg",
                        lambda *a, **kw: None)
    monkeypatch.setattr(sapmap_rfc, "read_table", _fake_read_table)

    node = _node()
    node.db_type = ""
    rows = sapmap_rfc.download_password_hashes(node)

    assert rows, "should return hash rows"
    assert rows[0]["BNAME"] == "DDIC"
    # The call Method 2 makes must include long_strings=True
    usr02_call = next(c for c in captured_calls if c["table"] == "USR02")
    assert usr02_call["kwargs"].get("long_strings") is True, \
        f"Method 2 should set long_strings=True; got {usr02_call['kwargs']}"
    # And the fix classifies these full-width rows as "full" quality
    assert rows[0]["hash_quality"] == "full"


def test_download_password_hashes_half_quality_on_legacy_kernel(
        monkeypatch):
    """When the kernel ignores USE_ET_DATA_4_RETURN and still truncates
    BCODE/PASSCODE to half-width, download_password_hashes should flag
    the result as hash_quality='half' so the cracker picks 7701/7801
    instead of 7700/7800."""
    import sapmap_rfc

    def _fake_read_table(_node, _table, fields=None, **_kwargs):
        return [
            {"MANDT": "001", "BNAME": "DDIC",
             "BCODE":    "C76AB3A5",          # 8 chars → half-width
             "PASSCODE": "C" * 20,            # 20 chars → half-width
             "PWDSALTEDHASH": "",
             "CODVN": "G", "USTYP": "A", "UFLAG": "0"},
        ]

    monkeypatch.setattr(sapmap_rfc, "_download_hashes_via_sxpg",
                        lambda *a, **kw: None)
    monkeypatch.setattr(sapmap_rfc, "read_table", _fake_read_table)
    node = _node()
    node.db_type = ""
    rows = sapmap_rfc.download_password_hashes(node)
    assert rows[0]["hash_quality"] == "half"
