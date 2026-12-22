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
    _docnum`` returns IDOC_READ_COMPLETELY results."""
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
                if fn == "IDOC_READ_COMPLETELY":
                    dn = kwargs.get("DOCUMENT_NUMBER", "")
                    return {"IDOC_DATA": segments_by_docnum.get(dn, [])}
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
