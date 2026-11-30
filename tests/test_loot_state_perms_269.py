"""Issue #269 — state/ and loot/ must be written owner-only (0600/0700).

SAPMAP serialises recovered SAP secrets (credentials, SecStore/RSECTAB
plaintext, forged tickets, BTP tokens) into the .sapmap and the loot tree.
Previously `save_state` used a plain `open("w")` and the dir helpers used
`os.makedirs(exist_ok=True)` with no mode, so under a conventional umask 022
the files landed 0644 and the dirs 0755 — readable by every other local uid.

The fix sets `os.umask(0o077)` at process start (sapmap.py) AND explicitly
chmods each secret-bearing write to 0600 / creates the dirs 0700 with a
defensive repair pass.  These tests pin the explicit chmod layer (the umask is
process-global and set in main()).  POSIX-only — chmod/mode bits are a no-op on
Windows.
"""
from __future__ import annotations

import os
import stat
import sys

import pytest

import modules  # noqa: F401  (registers subpackage paths)
import sapmap_state
from sapmap_models import SAPMAPState

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX file-mode semantics only")


def _mode(path: str) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def tmp_state(monkeypatch, tmp_path):
    """Redirect the state/loot module paths into an isolated tmp tree."""
    sdir = tmp_path / "states"
    ldir = tmp_path / "loot"
    monkeypatch.setattr(sapmap_state, "STATE_DIR", str(sdir))
    monkeypatch.setattr(sapmap_state, "LOOT_DIR", str(ldir))
    monkeypatch.setattr(sapmap_state, "RFC_CACHE_FILE",
                        str(sdir / ".sapmap_rfc_cache.json"))
    monkeypatch.setattr(sapmap_state, "DEST_LOG_FILE",
                        str(sdir / ".sapmap_created_destinations.json"))
    return tmp_path


def test_save_state_file_is_owner_only(tmp_state):
    dest = tmp_state / "states" / "engagement.sapmap"
    sapmap_state.save_state(SAPMAPState(), str(dest))
    assert dest.exists()
    assert _mode(str(dest)) & 0o077 == 0, oct(_mode(str(dest)))


def test_ensure_state_dir_is_owner_only(tmp_state):
    sapmap_state._ensure_state_dir()
    assert _mode(sapmap_state.STATE_DIR) & 0o077 == 0


def test_ensure_state_dir_repairs_existing_loose_mode(tmp_state):
    os.makedirs(sapmap_state.STATE_DIR, exist_ok=True)
    os.chmod(sapmap_state.STATE_DIR, 0o755)        # simulate a pre-#269 dir
    sapmap_state._ensure_state_dir()
    assert _mode(sapmap_state.STATE_DIR) & 0o077 == 0


def test_ensure_loot_dir_root_and_subdir_owner_only(tmp_state):
    target = sapmap_state.ensure_loot_dir("secstore")
    assert _mode(sapmap_state.LOOT_DIR) & 0o077 == 0
    assert _mode(target) & 0o077 == 0


def test_rfc_cache_file_is_owner_only(tmp_state):
    sapmap_state._save_rfc_cache({"DEST": {"ok": True}})
    assert _mode(sapmap_state.RFC_CACHE_FILE) & 0o077 == 0


def test_dest_log_file_is_owner_only(tmp_state):
    sapmap_state.save_created_destination({"dest_name": "X", "source_sid": "S"})
    assert _mode(sapmap_state.DEST_LOG_FILE) & 0o077 == 0


def test_save_state_also_secures_rfc_cache(tmp_state):
    # save_state persists the RFC cache as a side effect — it too must be 0600
    sapmap_state.save_state(SAPMAPState(), str(tmp_state / "states" / "e.sapmap"))
    assert os.path.exists(sapmap_state.RFC_CACHE_FILE)
    assert _mode(sapmap_state.RFC_CACHE_FILE) & 0o077 == 0
