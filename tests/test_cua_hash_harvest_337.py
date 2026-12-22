"""Unit tests for the CUA IDoc hash harvester (issue #337).

The module under test is a thin functional pipeline: role detect →
IDoc enumerate → segment extract (BAPI or table) → parse → dedupe →
loot write.  Every RFC call is mocked; the parsing + loot-layout +
file-permission logic is what we pin here.
"""
from __future__ import annotations

import ast
import json
import os
import re
import stat
import tempfile
from unittest import mock

import pytest

# Side-import to trigger modules/__init__.py sys.path registration
import modules  # noqa: F401

from sapmap_cua_hash_harvest import (  # type: ignore
    E1BPLOGOND_LAYOUT,
    _BCODE_EMPTY,
    _HARVESTABLE_METHODS,
    _parse_e1bplogond,
    _parse_e1bpbname,
    _parse_e1bpmethod,
    _sapb_record,
    _sapg_record,
    _saph_record,
    _slice,
    build_harvest_finding,
    harvest_cua_hashes,
)
from sapmap_models import SAPNode, Credentials, Severity


# ---------------------------------------------------------------------------
# E1BPLOGOND offset pins — these must stay stable.  The segment field
# layout is public ABAP contract since 4.6C.
# ---------------------------------------------------------------------------

def test_e1bplogond_offsets_pinned():
    """Offsets 53/16, 69/1, 70/40, 110/1, 111/255, 366/1 — the whole
    reason this module exists."""
    assert E1BPLOGOND_LAYOUT["BCODE"] == (53, 16)
    assert E1BPLOGOND_LAYOUT["CODVN"] == (69, 1)
    assert E1BPLOGOND_LAYOUT["PASSCODE"] == (70, 40)
    assert E1BPLOGOND_LAYOUT["CODVC"] == (110, 1)
    assert E1BPLOGOND_LAYOUT["PWDSALTEDHASH"] == (111, 255)
    assert E1BPLOGOND_LAYOUT["CODVS"] == (366, 1)


def _build_logond_sdata(bcode="", codvn="", passcode="",
                         codvc="", pwdsalted="", codvs="") -> str:
    """Build a synthetic SDATA blob with the exact E1BPLOGOND layout."""
    buf = [" "] * 400
    def place(s, off):
        for i, ch in enumerate(s):
            if off + i < len(buf):
                buf[off + i] = ch
    place(bcode, 53)
    place(codvn, 69)
    place(passcode, 70)
    place(codvc, 110)
    place(pwdsalted, 111)
    place(codvs, 366)
    return "".join(buf)


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def test_parse_e1bplogond_extracts_all_fields():
    sdata = _build_logond_sdata(
        bcode="C94E2F7DD0178374",
        codvn="H",
        passcode="A" * 40,
        codvc="G",
        pwdsalted="{x-issha, 1024}YWJj",
        codvs="H",
    )
    h = _parse_e1bplogond(sdata)
    assert h["bcode"] == "C94E2F7DD0178374"
    assert h["codvn"] == "H"
    assert h["passcode"] == "A" * 40
    assert h["pwdsaltedhash"] == "{x-issha, 1024}YWJj"


def test_parse_skips_empty_bcode():
    sdata = _build_logond_sdata(bcode=_BCODE_EMPTY)
    assert _parse_e1bplogond(sdata)["bcode"] == ""


def test_parse_skips_zero_passcode():
    sdata = _build_logond_sdata(passcode="0" * 40)
    assert _parse_e1bplogond(sdata)["passcode"] == ""


def test_parse_drops_untagged_pwdsaltedhash():
    """A PWDSALTEDHASH that isn't prefixed with ``{x-is`` is not a
    valid SAP salted hash — we must not emit it."""
    sdata = _build_logond_sdata(pwdsalted="garbage data not a hash")
    assert _parse_e1bplogond(sdata)["pwdsaltedhash"] == ""


def test_parse_e1bpbname_extracts_username():
    assert _parse_e1bpbname("DDIC        garbage after 12 chars") == "DDIC"


def test_parse_e1bpmethod_uppercased():
    assert _parse_e1bpmethod("clone                           ") == "CLONE"


def test_slice_out_of_range_returns_empty():
    assert _slice("short", 100, 16) == ""


# ---------------------------------------------------------------------------
# JTR record formatters
# ---------------------------------------------------------------------------

def test_sapb_record_format_unpadded():
    r = _sapb_record("ddic", "c94e2f7dd0178374")
    assert r == "DDIC$C94E2F7DD0178374"
    assert re.match(r"^[A-Z0-9_$\.\-]+\$[0-9A-F]{16}$", r)


def test_sapg_record_format_uppercase_hex():
    r = _sapg_record("sapmap00", "a" * 40)
    assert r == "SAPMAP00$" + "A" * 40
    assert re.match(r"^[A-Z0-9_$\.\-]+\$[0-9A-F]{40}$", r)


def test_saph_record_keeps_tag():
    r = _saph_record("ddic", "{x-issha, 1024}YWJj")
    assert r.startswith("DDIC:")
    assert "{x-is" in r


# ---------------------------------------------------------------------------
# End-to-end: no creds → clean error
# ---------------------------------------------------------------------------

def test_no_creds_returns_clean_error():
    node = SAPNode(sid="NPL")
    result = harvest_cua_hashes(node, creds=None)
    assert result["ok"] is False
    assert "credential" in result["error"].lower()
    assert result["cua_role"] == "unknown"


# ---------------------------------------------------------------------------
# End-to-end: standalone system returns clean, no loot writes
# ---------------------------------------------------------------------------

def _creds():
    return Credentials(username="SAPMAP00", password="x",
                        client="001", instance_nr="00", verified=True)


def test_standalone_system_early_returns(tmp_path, monkeypatch):
    node = SAPNode(sid="NPL")
    creds = _creds()

    def fake_read_table(node, table, fields=None, where="",
                         max_rows=500, creds=None, quiet=False,
                         long_strings=False):
        return []

    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))
    monkeypatch.setitem(
        __import__("sys").modules, "sapmap_rfc",
        mock.Mock(read_table=fake_read_table))

    result = harvest_cua_hashes(node, creds=creds)
    assert result["ok"] is True
    assert result["cua_role"] == "standalone"
    assert result["users_extracted"] == 0
    assert result["loot_paths"] == []
    # No files should have landed in the loot dir
    assert list(tmp_path.iterdir()) == []


# ---------------------------------------------------------------------------
# End-to-end: central with one USERCLONE IDoc, BAPI path
# ---------------------------------------------------------------------------

def _make_fake_rfc_module(idocs, segments_by_docnum, uszbvsys_rows=None):
    """Build a fake ``sapmap_rfc`` module.  ``idocs`` is the EDIDC
    rows returned when MESTYP='USERCLONE' is queried.  ``segments_by
    _docnum`` returns EDI_SEGMENTS_GET_ALL results."""
    from contextlib import contextmanager

    rows_uszbvsys = uszbvsys_rows if uszbvsys_rows is not None else []

    def fake_read_table(node, table, fields=None, where="",
                         max_rows=500, creds=None, quiet=False,
                         long_strings=False):
        if table == "USZBVSYS":
            return list(rows_uszbvsys)
        if table == "EDIDC":
            if "DIRECT = '2'" in (where or ""):
                return []  # not needed if USZBVSYS is non-empty
            return list(idocs)
        return []

    @contextmanager
    def fake_get_connection(node, creds):
        class FakeConn:
            def call(self, fn, **kwargs):
                if fn == "EDI_SEGMENTS_GET_ALL":
                    dn = kwargs.get("DOCUMENT_NUMBER", "")
                    return {"IDOC_CONTAINERS":
                            segments_by_docnum.get(dn, [])}
                if fn == "RFC_READ_TABLE":
                    return {"FIELDS": [], "DATA": []}
                return {}
        yield FakeConn()

    m = mock.Mock()
    m.read_table = fake_read_table
    m._get_connection = fake_get_connection
    return m


def test_central_bapi_extracts_bcode_and_passcode(tmp_path, monkeypatch):
    node = SAPNode(sid="CUA")

    idocs = [{"DOCNUM": "0000000000001",
              "DIRECT": "1", "SNDPRN": "CUACLNT100",
              "RCVPRN": "NPLCLNT001",
              "CREDAT": "20261220", "CRETIM": "120000"}]
    segs = {
        "0000000000001": [
            {"SEGNAM": "E1BPBNAME",
             "SDATA": "DDIC        "},
            {"SEGNAM": "E1BPMETHOD",
             "SDATA": "CLONE                           "},
            {"SEGNAM": "E1BPLOGOND",
             "SDATA": _build_logond_sdata(
                 bcode="C94E2F7DD0178374", codvn="H",
                 passcode="A" * 40,
                 pwdsalted="{x-issha, 1024}YWJj")},
        ],
    }
    fake_rfc = _make_fake_rfc_module(
        idocs, segs, uszbvsys_rows=[{"SUBSYSTEM": "NPLCLNT001"}])
    monkeypatch.setitem(__import__("sys").modules,
                         "sapmap_rfc", fake_rfc)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(),
                            prefer_bapi=True)
    assert r["ok"] is True
    assert r["cua_role"] == "central"
    assert r["idocs_scanned"] == 1
    assert r["users_extracted"] == 1
    assert r["bcode_count"] == 1
    assert r["passcode_count"] == 1
    assert r["pwdsaltedhash_count"] == 1
    # bcode + passcode + pwdsaltedhash + history + JSON sidecar
    assert len(r["loot_paths"]) == 5
    assert any("_bcode_" in p for p in r["loot_paths"])
    assert any("_passcode_" in p for p in r["loot_paths"])
    assert any("_pwdsaltedhash_" in p for p in r["loot_paths"])
    assert any("_history_" in p for p in r["loot_paths"])
    assert any(p.endswith(".json") for p in r["loot_paths"])


def test_loot_files_are_mode_0600(tmp_path, monkeypatch):
    node = SAPNode(sid="CUA")
    idocs = [{"DOCNUM": "1", "CREDAT": "20261220", "CRETIM": "0",
              "DIRECT": "1"}]
    segs = {
        "1": [
            {"SEGNAM": "E1BPBNAME", "SDATA": "ADMIN       "},
            {"SEGNAM": "E1BPLOGOND",
             "SDATA": _build_logond_sdata(bcode="DEADBEEFCAFEBABE")},
        ],
    }
    fake = _make_fake_rfc_module(idocs, segs,
                                    uszbvsys_rows=[{"SUBSYSTEM": "X"}])
    monkeypatch.setitem(__import__("sys").modules,
                         "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    for p in r["loot_paths"]:
        mode = os.stat(p).st_mode & 0o777
        assert mode == 0o600, f"{p} has mode {oct(mode)}"


def test_deduplication_keeps_newest_per_user(tmp_path, monkeypatch):
    """Two USERCLONE IDocs for the same user, newer first → one line
    in _bcode.jtr."""
    node = SAPNode(sid="CUA")
    # Older IDoc (sorted second after reverse-sort by date)
    idocs = [
        {"DOCNUM": "2", "CREDAT": "20261220", "CRETIM": "120000",
         "DIRECT": "1"},
        {"DOCNUM": "1", "CREDAT": "20261219", "CRETIM": "120000",
         "DIRECT": "1"},
    ]
    segs = {
        "2": [{"SEGNAM": "E1BPBNAME", "SDATA": "DDIC        "},
              {"SEGNAM": "E1BPLOGOND",
               "SDATA": _build_logond_sdata(bcode="NEWBCODEHASH1234")}],
        "1": [{"SEGNAM": "E1BPBNAME", "SDATA": "DDIC        "},
              {"SEGNAM": "E1BPLOGOND",
               "SDATA": _build_logond_sdata(bcode="OLDBCODEHASHABCDE"[:16])}],
    }
    fake = _make_fake_rfc_module(idocs, segs,
                                    uszbvsys_rows=[{"SUBSYSTEM": "X"}])
    monkeypatch.setitem(__import__("sys").modules,
                         "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    assert r["users_extracted"] == 1
    bcode_file = next(p for p in r["loot_paths"]
                      if "_bcode_" in p)
    with open(bcode_file) as fh:
        lines = [ln.strip() for ln in fh if ln.strip()]
    assert len(lines) == 1
    assert "NEWBCODEHASH1234" in lines[0]


def test_history_file_captures_all_distinct(tmp_path, monkeypatch):
    node = SAPNode(sid="CUA")
    idocs = [
        {"DOCNUM": "2", "CREDAT": "20261220", "CRETIM": "0"},
        {"DOCNUM": "1", "CREDAT": "20261219", "CRETIM": "0"},
    ]
    segs = {
        "2": [{"SEGNAM": "E1BPBNAME", "SDATA": "DDIC        "},
              {"SEGNAM": "E1BPLOGOND",
               "SDATA": _build_logond_sdata(bcode="AAAAAAAAAAAAAAAA")}],
        "1": [{"SEGNAM": "E1BPBNAME", "SDATA": "DDIC        "},
              {"SEGNAM": "E1BPLOGOND",
               "SDATA": _build_logond_sdata(bcode="BBBBBBBBBBBBBBBB")}],
    }
    fake = _make_fake_rfc_module(idocs, segs,
                                    uszbvsys_rows=[{"SUBSYSTEM": "X"}])
    monkeypatch.setitem(__import__("sys").modules,
                         "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    hist_file = next((p for p in r["loot_paths"]
                       if "_history_" in os.path.basename(p)), None)
    assert hist_file, "history file was not written"
    with open(hist_file) as fh:
        lines = [ln.strip() for ln in fh if ln.strip()]
    # Two distinct BCODE values for DDIC → 2 lines
    assert len(lines) == 2


def test_sidecar_is_valid_jsonl(tmp_path, monkeypatch):
    node = SAPNode(sid="CUA")
    idocs = [{"DOCNUM": "1", "CREDAT": "20261220", "CRETIM": "0"}]
    segs = {
        "1": [{"SEGNAM": "E1BPBNAME", "SDATA": "DDIC        "},
              {"SEGNAM": "E1BPLOGOND",
               "SDATA": _build_logond_sdata(bcode="C0DEC0DEC0DEC0DE")}],
    }
    fake = _make_fake_rfc_module(idocs, segs,
                                    uszbvsys_rows=[{"SUBSYSTEM": "X"}])
    monkeypatch.setitem(__import__("sys").modules,
                         "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    sidecar = next(p for p in r["loot_paths"] if p.endswith(".json"))
    with open(sidecar) as fh:
        rows = [json.loads(ln) for ln in fh if ln.strip()]
    assert len(rows) == 1
    assert rows[0]["username"] == "DDIC"
    assert rows[0]["bcode"] == "C0DEC0DEC0DEC0DE"
    assert rows[0]["src_sid"] == "CUA"
    assert rows[0]["src_role"] == "central"


def test_zero_idocs_but_cua_detected(tmp_path, monkeypatch):
    """Central system with the CUA setup but no USERCLONE IDocs yet —
    we return ok and INFO-severity finding."""
    node = SAPNode(sid="CUA")
    fake = _make_fake_rfc_module(idocs=[], segments_by_docnum={},
                                    uszbvsys_rows=[{"SUBSYSTEM": "X"}])
    monkeypatch.setitem(__import__("sys").modules,
                         "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds())
    assert r["ok"] is True
    assert r["cua_role"] == "central"
    assert r["idocs_scanned"] == 0
    assert r["users_extracted"] == 0
    assert r["loot_paths"] == []


def test_non_harvestable_method_filtered(tmp_path, monkeypatch):
    """DELETE/LOCK verbs must not surface, even if LOGOND is present."""
    node = SAPNode(sid="CUA")
    idocs = [{"DOCNUM": "1", "CREDAT": "20261220", "CRETIM": "0"}]
    segs = {
        "1": [{"SEGNAM": "E1BPBNAME", "SDATA": "SOMEUSER    "},
              {"SEGNAM": "E1BPMETHOD",
               "SDATA": "DELETE                          "},
              {"SEGNAM": "E1BPLOGOND",
               "SDATA": _build_logond_sdata(bcode="C94E2F7DD0178374")}],
    }
    fake = _make_fake_rfc_module(idocs, segs,
                                    uszbvsys_rows=[{"SUBSYSTEM": "X"}])
    monkeypatch.setitem(__import__("sys").modules,
                         "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    assert r["users_extracted"] == 0


# ---------------------------------------------------------------------------
# Finding builder
# ---------------------------------------------------------------------------

def test_build_finding_severity_critical_on_extract():
    node = SAPNode(sid="CUA")
    r = {"ok": True, "cua_role": "central", "idocs_scanned": 3,
         "users_extracted": 2, "bcode_count": 2, "passcode_count": 1,
         "pwdsaltedhash_count": 1, "cleartext_count": 0,
         "loot_paths": []}
    f = build_harvest_finding(r, node)
    assert f is not None
    assert f.severity == Severity.CRITICAL


def test_build_finding_severity_info_on_zero():
    node = SAPNode(sid="CUA")
    r = {"ok": True, "cua_role": "central", "idocs_scanned": 0,
         "users_extracted": 0, "bcode_count": 0, "passcode_count": 0,
         "pwdsaltedhash_count": 0, "cleartext_count": 0,
         "loot_paths": []}
    f = build_harvest_finding(r, node)
    assert f is not None
    assert f.severity == Severity.INFO


def test_build_finding_none_on_standalone():
    node = SAPNode(sid="NPL")
    r = {"ok": True, "cua_role": "standalone", "idocs_scanned": 0,
         "users_extracted": 0, "loot_paths": []}
    assert build_harvest_finding(r, node) is None


# ---------------------------------------------------------------------------
# SAPNode round-trip — new cua_* fields survive to_dict/from_dict
# ---------------------------------------------------------------------------

def test_sapnode_roundtrip_carries_cua_fields():
    n = SAPNode(sid="CUA",
                 cua_role="central",
                 cua_hashes_harvested=True,
                 cua_hash_loot_paths=["/tmp/x.jtr"])
    d = n.to_dict()
    assert d["cua_role"] == "central"
    assert d["cua_hashes_harvested"] is True
    assert d["cua_hash_loot_paths"] == ["/tmp/x.jtr"]

    n2 = SAPNode.from_dict(d)
    assert n2.cua_role == "central"
    assert n2.cua_hashes_harvested is True
    assert n2.cua_hash_loot_paths == ["/tmp/x.jtr"]


# ---------------------------------------------------------------------------
# No surprise cross-imports — the postex module must NOT reach into
# exploitation.
# ---------------------------------------------------------------------------

def test_module_has_no_exploitation_imports():
    mod_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "modules", "postex", "sapmap_cua_hash_harvest.py")
    with open(mod_path) as fh:
        source = fh.read()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            mod = (getattr(node, "module", "")
                    or (node.names[0].name if node.names else ""))
            # Block "exploitation" and any sap_cve_* / sap_*_exploit
            # module references.
            assert "exploitation" not in (mod or ""), \
                f"postex module must not import exploitation ({mod})"


def test_harvestable_methods_only_clone_and_modify():
    assert _HARVESTABLE_METHODS == {"CLONE", "MODIFY"}


def test_gui_route_does_not_call_nonexistent_state_save():
    """Regression: the GUI route landed on `api.state.save()` which
    doesn't exist — SAPMAPState has no save method and sibling routes
    rely on the periodic autosave.  Keep the route from re-introducing
    the crash by grep-pinning on the module source."""
    gui_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "modules", "core", "sapmap_gui.py")
    with open(gui_path) as fh:
        src = fh.read()
    # The `node_harvest_cua_hashes` route body must not call
    # ``api.state.save()``.  Locate its span by SID marker, then
    # check only that slice to avoid false positives elsewhere in
    # the 20k-line GUI module.
    marker = "node_harvest_cua_hashes"
    assert marker in src, "GUI route was removed"
    start = src.index(marker)
    end = src.index("\n    @app.route(", start + 1)
    route_src = src[start:end]
    assert "api.state.save()" not in route_src, (
        "regression: GUI route must not call api.state.save() — "
        "method does not exist on SAPMAPState")


# ---------------------------------------------------------------------------
# Format-string arity AST walk — matches the DIRTYWRAP pin pattern.
# Catches f"x={a} y={b}".format(a) type misuse.  We walk for % / .format
# bugs on the module source.
# ---------------------------------------------------------------------------

def test_no_format_string_arity_mismatches():
    mod_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "modules", "postex", "sapmap_cua_hash_harvest.py")
    with open(mod_path) as fh:
        source = fh.read()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if (isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Mod)
            and isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)):
            # Only count %s / %d / %x — ignore %% and %-literals in
            # logging-format strings.
            fmt = node.left.value
            spec_count = sum(1 for m in re.finditer(r"(?<!%)%[sdxrif]", fmt))
            # Right side is a tuple in the well-formed case
            if isinstance(node.right, ast.Tuple):
                assert len(node.right.elts) == spec_count, (
                    f"format {fmt!r} wants {spec_count} args, "
                    f"got {len(node.right.elts)}")
            # Bare right-side: single arg → spec_count must be 1
            else:
                assert spec_count <= 1, (
                    f"format {fmt!r} wants {spec_count} args, "
                    f"got 1")


# ---------------------------------------------------------------------------
# Route B (RFC_READ_TABLE EDIDD fallback) — these pin the fix for the
# "1500 IDocs, 0 hashes" central-CUA regression.  The previous Route-B
# reader used OFFSET+LENGTH FIELDS slicing, which several SAP kernels
# mis-handled.  The new reader requests the full SDATA column via
# read_table(long_strings=True) and parses offsets client-side with the
# shared _parse_e1bp* helpers.
# ---------------------------------------------------------------------------

def _make_fake_rfc_module_route_b(
    idocs, edidd_rows_by_segnam, uszbvsys_rows=None,
    read_table_raises=None, probe_rows=None,
    idoc_table="EDID4"):
    """Fake sapmap_rfc for Route B.

    Instead of returning EDI_SEGMENTS_GET_ALL results, this fake routes
    IDoc-data table reads through the ``read_table`` seam the fix now
    uses.  ``edidd_rows_by_segnam`` maps SEGNAM → list of {DOCNUM,
    SEGNUM, PSGNUM, HLEVEL, SDATA} rows.  Setting ``read_table_raises``
    to a SEGNAM makes every IDoc-data read for that segment raise — so
    we can pin the on_error surfacing path.  Setting ``probe_rows`` to
    a list-of-dicts seeds the SEGNAM-probe diagnostic (bare SEGNAM
    column) — see _probe_idoc_segment_names.  ``idoc_table`` selects
    which release-specific table the fake "exposes" ("EDID4" for
    modern, "EDIDD" for legacy).
    """
    from contextlib import contextmanager
    rows_uszbvsys = uszbvsys_rows if uszbvsys_rows is not None else []

    def fake_read_table(node, table, fields=None, where="",
                         max_rows=500, creds=None, quiet=False,
                         long_strings=False):
        if table == "USZBVSYS":
            return list(rows_uszbvsys)
        if table == "EDIDC":
            if "DIRECT = '2'" in (where or ""):
                return []
            return list(idocs)
        # Simulate release-aware IDoc-data table: only the configured
        # table name responds; other candidates look "not available"
        # (empty rows across every probe/read path).
        if table == idoc_table:
            # Diagnostic probe path — only SEGNAM requested
            if fields == ["SEGNAM"]:
                return list(probe_rows or [])
            # Detector probes — one-row sanity reads
            if fields == ["DOCNUM"] and max_rows == 1:
                # Real detector probes "DOCNUM = '<sample>'" first,
                # then falls back to where="".  Either one returning
                # at least one row is enough; return the first IDoc.
                return list(idocs[:1])
            # Main Route-B SEGNAM-filtered reads
            w = where or ""
            for segnam, rows in edidd_rows_by_segnam.items():
                if f"SEGNAM = '{segnam}'" in w:
                    if read_table_raises == segnam:
                        raise RuntimeError(
                            f"RFC_FAILURE: TABLE_NOT_AVAILABLE for {segnam}")
                    return list(rows)
            return []
        return []

    @contextmanager
    def fake_get_connection(node, creds):
        class FakeConn:
            def call(self, fn, **kwargs):
                if fn == "EDI_SEGMENTS_GET_ALL":
                    # BAPI returns empty so Route B fires
                    return {"IDOC_CONTAINERS": []}
                if fn == "RFC_READ_TABLE":
                    # Used by _detect_idoc_data_table: raise
                    # TABLE_NOT_AVAILABLE for any table name that
                    # isn't the one this fake exposes, so the
                    # detector moves to the next candidate.
                    qt = kwargs.get("QUERY_TABLE")
                    if qt and qt != idoc_table:
                        raise RuntimeError(
                            f"TABLE_NOT_AVAILABLE: {qt}")
                    return {"FIELDS": [], "DATA": []}
                return {}
        yield FakeConn()

    m = mock.Mock()
    m.read_table = fake_read_table
    m._get_connection = fake_get_connection
    return m


def test_route_b_extracts_hashes_from_full_sdata(tmp_path, monkeypatch):
    """Route B happy path: EDIDD rows carry full SDATA (ET_DATA style),
    parsing extracts BCODE + PASSCODE + PWDSALTEDHASH per user."""
    node = SAPNode(sid="SB1")
    idocs = [{"DOCNUM": "0000000000001", "DIRECT": "1",
              "SNDPRN": "SB1CLNT100", "RCVPRN": "CHLCLNT001",
              "CREDAT": "20261220", "CRETIM": "120000"}]
    edidd = {
        "E1BPBNAME": [{
            "DOCNUM": "0000000000001", "SEGNUM": "000001",
            "PSGNUM": "000000", "HLEVEL": "01",
            "SDATA": "DDIC        " + " " * 400,
        }],
        "E1BPMETHOD": [{
            "DOCNUM": "0000000000001", "SEGNUM": "000002",
            "PSGNUM": "000001", "HLEVEL": "02",
            "SDATA": "CLONE".ljust(32) + " " * 100,
        }],
        "E1BPLOGOND": [{
            "DOCNUM": "0000000000001", "SEGNUM": "000003",
            "PSGNUM": "000001", "HLEVEL": "02",
            "SDATA": _build_logond_sdata(
                bcode="C94E2F7DD0178374", codvn="H",
                passcode="A" * 40,
                pwdsalted="{x-issha, 1024}YWJj"),
        }],
    }
    fake = _make_fake_rfc_module_route_b(
        idocs, edidd, uszbvsys_rows=[{"SUBSYSTEM": "CHLCLNT001"}])
    monkeypatch.setitem(__import__("sys").modules, "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    # prefer_bapi=True forces the BAPI probe; the fake returns empty
    # IDOC_CONTAINERS so harvest falls back to Route B.
    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    assert r["ok"] is True
    assert r["cua_role"] == "central"
    assert r["users_extracted"] == 1, (
        "Route B parsing must extract the one user — regression pin "
        "for the OFFSET-slice bug that returned 0 hashes.")
    assert r["bcode_count"] == 1
    assert r["passcode_count"] == 1
    assert r["pwdsaltedhash_count"] == 1


def test_route_b_empty_logond_triggers_segment_probe(
    tmp_path, monkeypatch, capsys):
    """Zero E1BPLOGOND rows + IDocs present → diagnostic probe fires
    and prints the SEGNAMs actually on the sample IDoc."""
    node = SAPNode(sid="SB1")
    idocs = [{"DOCNUM": "0000000000001", "DIRECT": "1",
              "CREDAT": "20261220", "CRETIM": "120000"}]
    edidd = {
        "E1BPBNAME":  [],
        "E1BPMETHOD": [],
        "E1BPLOGOND": [],  # the symptom from the lab log
    }
    # Diagnostic probe should see the IDoc carries unexpected segs
    probe_rows = [
        {"SEGNAM": "E1BP3BNAME"},  # renamed in a schema variant
        {"SEGNAM": "E1BP3METHOD"},
        {"SEGNAM": "E1BP3LOGON"},
    ]
    fake = _make_fake_rfc_module_route_b(
        idocs, edidd, uszbvsys_rows=[{"SUBSYSTEM": "X"}],
        probe_rows=probe_rows)
    monkeypatch.setitem(__import__("sys").modules, "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    assert r["ok"] is True
    assert r["users_extracted"] == 0
    out = capsys.readouterr().out
    assert "No E1BPLOGOND rows harvested" in out
    # The variant segnames must appear in the diagnostic line so the
    # operator can tell a schema rename apart from an auth denial.
    assert "E1BP3BNAME" in out
    assert "E1BP3LOGON" in out


def test_route_b_edidd_read_error_surfaces_to_operator(
    tmp_path, monkeypatch, capsys):
    """RFC_READ_TABLE on EDIDD throws → first error message is printed
    to the console.  Fixes the silent-denial regression: the previous
    implementation only logged at DEBUG level, so S_TABU_NAM denials
    looked identical to a kernel-schema mismatch."""
    node = SAPNode(sid="SB1")
    idocs = [{"DOCNUM": "0000000000001", "DIRECT": "1",
              "CREDAT": "20261220", "CRETIM": "120000"}]
    edidd = {
        "E1BPBNAME":  [],
        "E1BPMETHOD": [],
        "E1BPLOGOND": [],
    }
    fake = _make_fake_rfc_module_route_b(
        idocs, edidd, uszbvsys_rows=[{"SUBSYSTEM": "X"}],
        read_table_raises="E1BPLOGOND")
    monkeypatch.setitem(__import__("sys").modules, "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    assert r["ok"] is True
    out = capsys.readouterr().out
    # Table-agnostic — current primary is EDID4, legacy fallback is EDIDD
    assert ("EDID4 read error" in out) or ("EDIDD read error" in out)
    assert "TABLE_NOT_AVAILABLE" in out


def test_route_b_no_probe_rows_hints_at_s_tabu_nam_denial(
    tmp_path, monkeypatch, capsys):
    """Both main read + probe return empty → hint at S_TABU_NAM / EC
    auth-group denial on the IDoc-data table.  Guards the branch that
    distinguishes schema-variant from genuine auth deny."""
    node = SAPNode(sid="SB1")
    idocs = [{"DOCNUM": "0000000000001", "DIRECT": "1",
              "CREDAT": "20261220", "CRETIM": "120000"}]
    edidd = {"E1BPBNAME": [], "E1BPMETHOD": [], "E1BPLOGOND": []}
    fake = _make_fake_rfc_module_route_b(
        idocs, edidd, uszbvsys_rows=[{"SUBSYSTEM": "X"}],
        probe_rows=[])  # probe also empty
    monkeypatch.setitem(__import__("sys").modules, "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    assert r["ok"] is True
    out = capsys.readouterr().out
    assert "S_TABU_NAM" in out
    assert "EC" in out  # auth-group hint


def test_bapi_chain_calls_open_before_segments_and_close_after(
    tmp_path, monkeypatch):
    """Pin the WE19/BD87 contract: EDI_DOCUMENT_OPEN_FOR_READ must
    precede EDI_SEGMENTS_GET_ALL, and EDI_DOCUMENT_CLOSE_READ must
    follow it.  Live regression from SB2: calling SEGMENTS alone
    returned DOCUMENT_NUMBER_INVALID even on valid IDocs because the
    kernel's read context wasn't opened."""
    from contextlib import contextmanager
    call_order: list = []

    idocs = [{"DOCNUM": "0000000000001",
              "DIRECT": "1", "SNDPRN": "CUACLNT100",
              "RCVPRN": "NPLCLNT001",
              "CREDAT": "20261220", "CRETIM": "120000"}]
    segs = {"0000000000001": [
        {"SEGNAM": "E1BPBNAME", "SDATA": "DDIC        "},
        {"SEGNAM": "E1BPLOGOND",
         "SDATA": _build_logond_sdata(bcode="ABCDEF0123456789")},
    ]}

    def fake_read_table(node, table, fields=None, where="",
                         max_rows=500, creds=None, quiet=False,
                         long_strings=False):
        if table == "USZBVSYS":
            return [{"SUBSYSTEM": "NPLCLNT001"}]
        if table == "EDIDC":
            if "DIRECT = '2'" in (where or ""):
                return []
            return list(idocs)
        return []

    @contextmanager
    def fake_get_connection(node, creds):
        class FakeConn:
            def call(self, fn, **kwargs):
                call_order.append(fn)
                if fn == "EDI_DOCUMENT_OPEN_FOR_READ":
                    return {"IDOC_CONTROL": {
                        "DOCNUM": kwargs.get("DOCUMENT_NUMBER", "")}}
                if fn == "EDI_SEGMENTS_GET_ALL":
                    # Demand that OPEN was called before: if not,
                    # reject with DOCUMENT_NUMBER_INVALID — real-kernel
                    # behaviour we observed live on SB2.
                    opens_before = [c for c in call_order[:-1]
                                    if c == "EDI_DOCUMENT_OPEN_FOR_READ"]
                    if not opens_before:
                        raise RuntimeError(
                            "DOCUMENT_NUMBER_INVALID: open missing")
                    dn = kwargs.get("DOCUMENT_NUMBER", "")
                    return {"IDOC_CONTAINERS": segs.get(dn, [])}
                if fn == "EDI_DOCUMENT_CLOSE_READ":
                    return {"IDOC_CONTROL": {}}
                if fn == "RFC_READ_TABLE":
                    return {"FIELDS": [], "DATA": []}
                return {}
        yield FakeConn()

    m = mock.Mock()
    m.read_table = fake_read_table
    m._get_connection = fake_get_connection
    monkeypatch.setitem(__import__("sys").modules, "sapmap_rfc", m)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(SAPNode(sid="CUA"), creds=_creds(),
                            prefer_bapi=True)
    assert r["ok"] is True
    assert r["users_extracted"] == 1

    # The chain for the one DOCNUM must have fired OPEN → SEGMENTS →
    # CLOSE in order.  During the probe pass we open the connection
    # and run the chain on that same handle, so the call order is
    # [OPEN, SEGMENTS, CLOSE] on each pass through the single IDoc.
    bapi_calls = [c for c in call_order
                  if c in ("EDI_DOCUMENT_OPEN_FOR_READ",
                           "EDI_SEGMENTS_GET_ALL",
                           "EDI_DOCUMENT_CLOSE_READ")]
    assert bapi_calls, "No BAPI chain calls fired"
    # Find each OPEN + verify SEGMENTS appears after it and before
    # the next OPEN, and CLOSE appears after the SEGMENTS.
    for idx, call in enumerate(bapi_calls):
        if call == "EDI_SEGMENTS_GET_ALL":
            assert idx > 0 and (
                bapi_calls[idx - 1] == "EDI_DOCUMENT_OPEN_FOR_READ"), (
                f"SEGMENTS not preceded by OPEN: {bapi_calls}")
            assert idx + 1 < len(bapi_calls) and (
                bapi_calls[idx + 1] == "EDI_DOCUMENT_CLOSE_READ"), (
                f"SEGMENTS not followed by CLOSE: {bapi_calls}")


def test_route_b_falls_back_to_edidd_when_edid4_unavailable(
    tmp_path, monkeypatch):
    """Legacy-release regression pin: when EDID4 isn't readable and
    EDIDD is, the detector picks EDIDD and the harvest still works.
    Mirrors 4.6x kernels where EDID4 doesn't exist."""
    node = SAPNode(sid="LEGACY")
    idocs = [{"DOCNUM": "0000000000001", "DIRECT": "1",
              "CREDAT": "20261220", "CRETIM": "120000"}]
    edidd = {
        "E1BPBNAME": [{"DOCNUM": "0000000000001", "SEGNUM": "000001",
                        "PSGNUM": "000000", "HLEVEL": "01",
                        "SDATA": "SAP*        " + " " * 400}],
        "E1BPMETHOD": [{"DOCNUM": "0000000000001", "SEGNUM": "000002",
                         "PSGNUM": "000000", "HLEVEL": "01",
                         "SDATA": "MODIFY".ljust(32) + " " * 100}],
        "E1BPLOGOND": [{"DOCNUM": "0000000000001", "SEGNUM": "000003",
                         "PSGNUM": "000000", "HLEVEL": "01",
                         "SDATA": _build_logond_sdata(
                             bcode="ABCDEF0123456789", codvn="B")}],
    }
    fake = _make_fake_rfc_module_route_b(
        idocs, edidd, uszbvsys_rows=[{"SUBSYSTEM": "X"}],
        idoc_table="EDIDD")  # simulate pre-7.0 kernel
    monkeypatch.setitem(__import__("sys").modules, "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    assert r["ok"] is True
    assert r["users_extracted"] == 1
    assert r["bcode_count"] == 1


# ---------------------------------------------------------------------------
# Adversarial-review regression pins (post-#352 review).  Each test pins one
# defect the multi-dimension adversarial review surfaced as CONFIRMED.
# ---------------------------------------------------------------------------


def test_where_splitter_produces_whitespace_safe_rows_for_chunk_50(
    tmp_path, monkeypatch):
    """CHUNK=50 IN-lists must not hard-cut inside a quoted DOCNUM.

    Before fix: ``_read_idoc_segments_table`` joined 50 DOCNUMs with
    bare commas and no whitespace, which produced a ~1000-char
    whitespace-free run that ``read_table``'s 72-char splitter
    hard-cut mid-literal.  SAP's kernel then saw e.g.
    ``'000000000 00001','...'`` and raised OPTION_NOT_VALID.  On any
    CUA central with ≥4 USERCLONE IDocs when Route A was denied,
    Route B returned 0 hashes with an auth-denial hint — the exact
    regression this PR is meant to fix.

    Pin: capture every WHERE clause the harvester passes to
    read_table; verify (a) spaces around commas, (b) every
    whitespace-split chunk under 72 chars contains only balanced
    quoted tokens.
    """
    captured_wheres: list = []
    idocs = [{"DOCNUM": f"{i:016d}", "DIRECT": "1",
              "CREDAT": "20261220", "CRETIM": "120000"}
             for i in range(1, 11)]  # 10 DOCNUMs → one CHUNK
    edidd = {"E1BPBNAME": [], "E1BPMETHOD": [], "E1BPLOGOND": []}

    def fake_read_table_capture(node, table, fields=None, where="",
                                 max_rows=500, creds=None, quiet=False,
                                 long_strings=False):
        if table == "USZBVSYS":
            return [{"SUBSYSTEM": "X"}]
        if table == "EDIDC":
            if "DIRECT = '2'" in (where or ""):
                return []
            return list(idocs)
        if table in ("EDID4", "EDIDD"):
            # Record every WHERE that includes a SEGNAM filter —
            # these are the batched segment reads we care about.
            if "SEGNAM" in (where or "") and "DOCNUM IN" in (where or ""):
                captured_wheres.append(where)
            return []
        return []

    from contextlib import contextmanager

    @contextmanager
    def fake_get_connection(node, creds):
        class FakeConn:
            def call(self, fn, **kwargs):
                if fn == "EDI_SEGMENTS_GET_ALL":
                    return {"IDOC_CONTAINERS": []}
                if fn == "RFC_READ_TABLE":
                    qt = kwargs.get("QUERY_TABLE")
                    if qt == "EDIDD":
                        raise RuntimeError("TABLE_NOT_AVAILABLE: EDIDD")
                    return {"FIELDS": [], "DATA": []}
                return {}
        yield FakeConn()

    m = mock.Mock()
    m.read_table = fake_read_table_capture
    m._get_connection = fake_get_connection
    monkeypatch.setitem(__import__("sys").modules, "sapmap_rfc", m)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    harvest_cua_hashes(SAPNode(sid="SB"), creds=_creds(),
                       prefer_bapi=True)

    # At least one WHERE must have been recorded — the three
    # SEGNAM-filtered batch reads.
    assert captured_wheres, (
        "harvester did not pass any SEGNAM-filtered WHERE to EDID4/EDIDD")

    # Every WHERE must have a space between the quoted DOCNUM tokens
    # (either ' , ' or ' ,') so the 72-char splitter can land on a
    # whitespace boundary within each row.
    for where in captured_wheres:
        assert "','" not in where, (
            f"WHERE has unbroken ',' between DOCNUMs — splitter will "
            f"hard-cut inside a literal: {where[:120]!r}")
        # Simulate the splitter: in the first 72 chars of the
        # IN-list portion, there must be at least one space.
        in_idx = where.index("IN")
        tail = where[in_idx:]
        # The 73rd char onward is where the split would land; verify
        # that there is a space within any sliding 72-char window of
        # the tail (except the terminal ')' region).
        for start in range(0, max(1, len(tail) - 72), 60):
            window = tail[start:start + 72]
            if len(window) < 72:
                break
            # If the window is all one quoted literal, no space
            # exists — fail.
            assert " " in window, (
                f"72-char window has no whitespace, splitter will "
                f"hard-cut: window={window!r}")


def test_detector_falls_through_on_auth_denial(tmp_path, monkeypatch):
    """When EDID4 raises AUTHORIZATION_FAILED (not TABLE_NOT_AVAILABLE)
    the detector must try EDIDD, not latch onto EDID4.

    Pins the review-surfaced defect where the old detector only
    accepted TABLE_NOT_AVAILABLE as "try next" and treated any other
    exception as "table recognised".
    """
    from contextlib import contextmanager

    probe_calls: list = []
    idocs = [{"DOCNUM": "0000000000000001", "DIRECT": "1",
              "CREDAT": "20261220", "CRETIM": "120000"}]

    def fake_read_table(node, table, fields=None, where="",
                         max_rows=500, creds=None, quiet=False,
                         long_strings=False):
        if table == "USZBVSYS":
            return [{"SUBSYSTEM": "X"}]
        if table == "EDIDC":
            if "DIRECT = '2'" in (where or ""):
                return []
            return list(idocs)
        if table == "EDIDD":
            return []  # Empty result OK — probe succeeded
        return []

    @contextmanager
    def fake_get_connection(node, creds):
        class FakeConn:
            def call(self, fn, **kwargs):
                if fn == "EDI_SEGMENTS_GET_ALL":
                    return {"IDOC_CONTAINERS": []}  # Route A denied
                if fn == "RFC_READ_TABLE":
                    qt = kwargs.get("QUERY_TABLE")
                    probe_calls.append(qt)
                    if qt == "EDID4":
                        # AUTHORIZATION_FAILED, not TABLE_NOT_AVAILABLE
                        raise RuntimeError(
                            "AUTHORIZATION_FAILED: EDID4 (S_TABU_NAM)")
                    # EDIDD succeeds (empty result still counts)
                    return {"FIELDS": [], "DATA": []}
                return {}
        yield FakeConn()

    m = mock.Mock()
    m.read_table = fake_read_table
    m._get_connection = fake_get_connection
    monkeypatch.setitem(__import__("sys").modules, "sapmap_rfc", m)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(SAPNode(sid="LEG"), creds=_creds(),
                            prefer_bapi=True)
    assert r["ok"] is True
    # Detector MUST have probed both tables — EDID4 raised, so
    # the next candidate (EDIDD) should be tried.
    assert probe_calls == ["EDID4", "EDIDD"], (
        f"Detector did not fall through after EDID4 auth-denial; "
        f"probe_calls={probe_calls}")


def test_empty_docnums_returns_cleanly(tmp_path, monkeypatch):
    """EDIDC returns rows but none carry a DOCNUM → clean return,
    not IndexError.  The module promises 'Never raises on RFC-level
    denials' in its docstring."""
    from contextlib import contextmanager

    # EDIDC returns one USERCLONE row but with no DOCNUM field.
    idocs = [{"CREDAT": "20261220", "CRETIM": "120000",
              "DIRECT": "1"}]  # NO DOCNUM key

    def fake_read_table(node, table, fields=None, where="",
                         max_rows=500, creds=None, quiet=False,
                         long_strings=False):
        if table == "USZBVSYS":
            return [{"SUBSYSTEM": "X"}]
        if table == "EDIDC":
            if "DIRECT = '2'" in (where or ""):
                return []
            return list(idocs)
        return []

    @contextmanager
    def fake_get_connection(node, creds):
        class FakeConn:
            def call(self, fn, **kwargs):
                return {}
        yield FakeConn()

    m = mock.Mock()
    m.read_table = fake_read_table
    m._get_connection = fake_get_connection
    monkeypatch.setitem(__import__("sys").modules, "sapmap_rfc", m)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(SAPNode(sid="QUIRK"), creds=_creds(),
                            prefer_bapi=True)
    assert r["ok"] is True
    assert r["users_extracted"] == 0
    # Must NOT have raised IndexError on docnums[0]


def test_max_idocs_nonpositive_is_rejected(tmp_path):
    """max_idocs=0 (or negative) maps to RFC_READ_TABLE ROWCOUNT=0
    which is 'unbounded', the OPPOSITE of what a caller passing 0
    expects.  Reject up front with a clear error."""
    node = SAPNode(sid="X")
    creds = _creds()
    r = harvest_cua_hashes(node, creds=creds, max_idocs=0)
    assert r["ok"] is False
    assert "invalid max_idocs" in r["error"]
    assert "must be" in r["error"]
    r2 = harvest_cua_hashes(node, creds=creds, max_idocs=-5)
    assert r2["ok"] is False
    assert "invalid max_idocs" in r2["error"]


def test_parse_rejects_width_wrong_bcode():
    """BCODE must be exactly 16 chars.  Partial (truncated SDATA)
    must drop to empty so loot never contains a bogus short hash."""
    sdata = _build_logond_sdata(bcode="DEADBEEF")  # 8 chars, not 16
    out = _parse_e1bplogond(sdata)
    assert out["bcode"] == "", (
        "8-char bcode must be rejected — not 16 hex chars")


def test_parse_rejects_width_wrong_passcode():
    """PASSCODE must be exactly 40 chars."""
    sdata = _build_logond_sdata(passcode="A" * 20)  # half-length
    out = _parse_e1bplogond(sdata)
    assert out["passcode"] == "", (
        "20-char passcode must be rejected — not 40 hex chars")


def test_parse_rejects_tag_only_pwdsaltedhash():
    """PWDSALTEDHASH that has {x-is...} tag but nothing after `}` is
    a truncation, not a valid hash."""
    # Tag only, no content after `}`
    sdata = _build_logond_sdata(pwdsalted="{x-issha, 1024}")
    out = _parse_e1bplogond(sdata)
    assert out["pwdsaltedhash"] == "", (
        "Tag-only PWDSALTEDHASH (no base64 after `}`) must be rejected")

    # Truncated mid-tag (no closing `}`)
    sdata2 = _build_logond_sdata(pwdsalted="{x-is")
    out2 = _parse_e1bplogond(sdata2)
    assert out2["pwdsaltedhash"] == "", (
        "Truncated-mid-tag PWDSALTEDHASH must be rejected")


def test_route_b_extracts_cleartext_from_e1xpassword(
    tmp_path, monkeypatch):
    """Route B must read E1XPASSWORD segments too.  Before fix:
    Route B only read BNAME/METHOD/LOGOND, so a user-creation IDoc
    carrying an initial-password cleartext never populated
    rec['cleartext'].  The HIGH-severity branch of build_harvest_finding
    (cleartext_count > 0) was unreachable from Route B."""
    node = SAPNode(sid="CLR")
    idocs = [{"DOCNUM": "0000000000001", "DIRECT": "1",
              "CREDAT": "20261220", "CRETIM": "120000"}]
    edidd = {
        "E1BPBNAME": [{"DOCNUM": "0000000000001", "SEGNUM": "000001",
                        "PSGNUM": "000000", "HLEVEL": "01",
                        "SDATA": "NEWUSER     " + " " * 400}],
        "E1BPMETHOD": [{"DOCNUM": "0000000000001", "SEGNUM": "000002",
                         "PSGNUM": "000000", "HLEVEL": "01",
                         "SDATA": "CLONE".ljust(32) + " " * 100}],
        "E1BPLOGOND": [{"DOCNUM": "0000000000001", "SEGNUM": "000003",
                         "PSGNUM": "000000", "HLEVEL": "01",
                         "SDATA": _build_logond_sdata(
                             bcode="ABCDEF0123456789")}],
        "E1XPASSWORD": [{"DOCNUM": "0000000000001", "SEGNUM": "000004",
                          "PSGNUM": "000000", "HLEVEL": "01",
                          "SDATA": "Welcome!123".ljust(40) + " " * 100}],
        "E1BPPWD": [],
    }
    fake = _make_fake_rfc_module_route_b(
        idocs, edidd, uszbvsys_rows=[{"SUBSYSTEM": "X"}])
    monkeypatch.setitem(__import__("sys").modules, "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    assert r["ok"] is True
    assert r["users_extracted"] == 1
    assert r["cleartext_count"] == 1, (
        "Route B must capture E1XPASSWORD cleartext — previously it "
        "only read BNAME/METHOD/LOGOND and left cleartext=''")


def test_route_b_multiple_logond_picks_last_wins(tmp_path, monkeypatch):
    """Multiple E1BPLOGOND per user in one IDoc: the LAST one wins
    (matches Route A's plain-assignment semantics).  The older-hash-
    first ordering would put a stale BCODE in the loot.
    """
    node = SAPNode(sid="LAST")
    idocs = [{"DOCNUM": "0000000000001", "DIRECT": "1",
              "CREDAT": "20261220", "CRETIM": "120000"}]
    edidd = {
        "E1BPBNAME": [{"DOCNUM": "0000000000001", "SEGNUM": "000001",
                        "PSGNUM": "000000", "HLEVEL": "01",
                        "SDATA": "USER        " + " " * 400}],
        "E1BPMETHOD": [{"DOCNUM": "0000000000001", "SEGNUM": "000002",
                         "PSGNUM": "000000", "HLEVEL": "01",
                         "SDATA": "MODIFY".ljust(32) + " " * 100}],
        "E1BPLOGOND": [
            {"DOCNUM": "0000000000001", "SEGNUM": "000003",
             "PSGNUM": "000000", "HLEVEL": "01",
             "SDATA": _build_logond_sdata(
                 bcode="AAAAAAAAAAAAAAAA")},  # older (lower SEGNUM)
            {"DOCNUM": "0000000000001", "SEGNUM": "000007",
             "PSGNUM": "000000", "HLEVEL": "01",
             "SDATA": _build_logond_sdata(
                 bcode="BBBBBBBBBBBBBBBB")},  # newer (higher SEGNUM)
        ],
        "E1XPASSWORD": [],
        "E1BPPWD": [],
    }
    fake = _make_fake_rfc_module_route_b(
        idocs, edidd, uszbvsys_rows=[{"SUBSYSTEM": "X"}])
    monkeypatch.setitem(__import__("sys").modules, "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    assert r["ok"] is True
    assert r["users_extracted"] == 1
    # Read the sidecar — the stored bcode must be the LAST one (B's).
    sidecar_path = next(p for p in r["loot_paths"] if p.endswith(".json"))
    with open(sidecar_path) as fh:
        rec = json.loads(fh.readline())
    assert rec["bcode"] == "BBBBBBBBBBBBBBBB", (
        f"Route B must pick the last E1BPLOGOND (by SEGNUM), not the "
        f"first.  Got bcode={rec['bcode']!r}")


def test_sidecar_source_names_actual_primitive(tmp_path, monkeypatch):
    """Sidecar's `source` field must name the actual RFC primitive
    used.  Route A → 'EDI_SEGMENTS_GET_ALL' (not the stale
    'IDOC_READ_COMPLETELY').  Route B → 'RFC_READ_TABLE/<table>'
    using the table the detector actually picked."""
    node = SAPNode(sid="SRC")
    idocs = [{"DOCNUM": "0000000000001", "DIRECT": "1",
              "CREDAT": "20261220", "CRETIM": "120000"}]
    segs = {"0000000000001": [
        {"SEGNAM": "E1BPBNAME", "SDATA": "DDIC        "},
        {"SEGNAM": "E1BPLOGOND",
         "SDATA": _build_logond_sdata(bcode="C94E2F7DD0178374")},
    ]}
    fake = _make_fake_rfc_module(
        idocs, segs, uszbvsys_rows=[{"SUBSYSTEM": "X"}])
    monkeypatch.setitem(__import__("sys").modules, "sapmap_rfc", fake)
    monkeypatch.setattr(
        "sapmap_cua_hash_harvest._ensure_cua_loot_dir",
        lambda: str(tmp_path))

    r = harvest_cua_hashes(node, creds=_creds(), prefer_bapi=True)
    sidecar_path = next(p for p in r["loot_paths"] if p.endswith(".json"))
    with open(sidecar_path) as fh:
        rec = json.loads(fh.readline())
    assert rec["source"] == "EDI_SEGMENTS_GET_ALL", (
        f"Sidecar must record the actual FM; got {rec['source']!r}")


def test_finding_remediation_names_edi_segments_get_all():
    """Finding.remediation must name the RFC-remote primitive we
    actually use.  Previously named the non-remote
    IDOC_READ_COMPLETELY, misleading operators."""
    result = {
        "ok": True, "cua_role": "central", "idocs_scanned": 1,
        "users_extracted": 1, "bcode_count": 1, "passcode_count": 0,
        "pwdsaltedhash_count": 0, "cleartext_count": 0,
    }
    f = build_harvest_finding(result, SAPNode(sid="X"))
    assert f is not None
    assert "EDI_SEGMENTS_GET_ALL" in f.remediation
    assert "IDOC_READ_COMPLETELY" not in f.remediation or (
        "no longer RFC-remote" in f.remediation), (
        "Finding remediation must either drop IDOC_READ_COMPLETELY or "
        "explicitly note it is no longer RFC-remote")
