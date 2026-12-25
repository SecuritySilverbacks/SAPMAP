"""Pin that SAPMAP loot files land at mode 0600.

Defense-in-depth gap flagged in the 2026-11 codex security review:
``sapmap_secstore.save_loot`` used ``open(path, 'w')`` + the
operator's umask, typically shipping world-readable 0644 loot files
containing plaintext RFC passwords, DBCON credentials, OAuth2 client
secrets, HMAC signing keys, and (as of issue #21 PR 1+) SMTP /
SOAP / Basic / Graph bearer tokens.

Issue #21 PR 0 introduces ``modules/core/sapmap_loot_io.py`` as the
single chokepoint so every new issue #21 loot writer (SMTP, PSE,
BASIC, GRAPH, SOAP, HMAC) inherits the correct mode by construction
instead of requiring an easy-to-miss per-site ``os.chmod`` call.
"""
from __future__ import annotations

import json
import os
import stat

import pytest

from sapmap_loot_io import write_loot_json, write_loot_bytes
import sapmap_secstore


# =========================================================================
# write_loot_json — shared helper
# =========================================================================

def test_write_loot_json_sets_mode_0600(tmp_path):
    """New file created with mode 0600 (not 0644 per typical umask).
    Writes real JSON content so the round-trip is also checked."""
    path = str(tmp_path / "loot.json")
    data = {"user": "SAPMAP00", "password": "secret"}
    write_loot_json(path, data)

    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600, (
        f"loot file created at mode {oct(mode)}, expected 0o600 — "
        f"the shared writer must create secrets-bearing files with "
        f"owner-only read")

    assert json.loads(open(path).read()) == data


def test_write_loot_json_forces_0600_on_preexisting_644(tmp_path):
    """If a prior run left the file at mode 0644 (e.g. an older
    SAPMAP version's loot writer), the shared helper's fchmod must
    clamp it back to 0600 — O_TRUNC does NOT reset mode on an
    existing file, only truncates content."""
    path = str(tmp_path / "stale_loot.json")
    # Pre-create at 0644 to simulate a pre-issue-21-PR-0 writer.
    with open(path, "w") as f:
        f.write("{}")
    os.chmod(path, 0o644)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o644

    write_loot_json(path, {"x": 1})

    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600, (
        f"shared writer did not clamp pre-existing 0o644 file back "
        f"to 0o600, got {oct(mode)} — fchmod belt-and-braces missing?")


def test_write_loot_json_creates_parent_directory(tmp_path):
    """The helper mkdir -p's the parent so callers can pass
    ``loot/category/<sid>_foo_<ts>.json`` directly without a
    separate makedirs call."""
    path = str(tmp_path / "nested" / "subdir" / "loot.json")
    write_loot_json(path, [])
    assert os.path.exists(path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_write_loot_json_returns_path(tmp_path):
    """Returns the written path so callers can log / display it
    (mirrors the save_loot callsite that wants ``filename``)."""
    path = str(tmp_path / "loot.json")
    assert write_loot_json(path, [1, 2, 3]) == path


def test_write_loot_json_cwd_relative_path_does_not_crash(tmp_path, monkeypatch):
    """A caller passing a bare filename (no parent dir in the path)
    must not blow up on an empty-string makedirs call."""
    monkeypatch.chdir(tmp_path)
    write_loot_json("flat.json", {"k": "v"})
    assert stat.S_IMODE(os.stat("flat.json").st_mode) == 0o600


# =========================================================================
# write_loot_bytes — raw-bytes variant
# =========================================================================

def test_write_loot_bytes_sets_mode_0600(tmp_path):
    """The binary variant obeys the same 0600 guarantee for future
    PSE / keystore / TLV-blob loot writers."""
    path = str(tmp_path / "blob.bin")
    write_loot_bytes(path, b"\x00\x80\xff\xaa")
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600
    assert open(path, "rb").read() == b"\x00\x80\xff\xaa"


# =========================================================================
# sapmap_secstore.save_loot — now routes through write_loot_json
# =========================================================================

def test_save_loot_file_mode_is_0600(tmp_path):
    """Regression pin for the save_loot defense-in-depth gap.
    Pre-PR-0 save_loot used plain open() + umask-governed mode; now
    routes through write_loot_json so the mode is guaranteed."""
    results = [
        {"ident": "/RFC/USER@PRD", "password": "sensitive",
         "category": "rfc"},
    ]
    path = sapmap_secstore.save_loot("PRD", results, str(tmp_path))

    assert os.path.exists(path)
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600, (
        f"save_loot wrote to {path} at mode {oct(mode)}, expected "
        f"0o600 — the defense-in-depth gap flagged in "
        f"codex_security_review_2026_11 is back")


def test_save_loot_survives_multiple_runs_in_same_dir(tmp_path):
    """Two consecutive save_loot calls (same SID, same loot_dir)
    land at different timestamped paths — but if the timestamp
    collides (fast test environment, no clock mock) the second
    call must still produce a 0600 file, not reuse the first's
    inode without re-clamping the mode."""
    import time
    for _ in range(2):
        path = sapmap_secstore.save_loot("SID", [{"x": 1}], str(tmp_path))
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        time.sleep(0.01)  # avoid identical filename on fast clocks


def test_save_loot_filename_shape_unchanged(tmp_path):
    """Pin the filename shape (secstore_<SID>_<YYYYMMDD_HHMMSS>.json)
    so external tooling parsing loot filenames doesn't regress."""
    import re as _re
    path = sapmap_secstore.save_loot("PRD", [], str(tmp_path))
    name = os.path.basename(path)
    assert _re.match(r"^secstore_PRD_\d{8}_\d{6}\.json$", name), (
        f"loot filename shape changed: {name}")
