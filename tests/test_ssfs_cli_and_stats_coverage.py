"""Coverage for two audit gaps:

  * The standalone SSFS decrypt CLI (modules/postex/sap_ssfs_decrypt.py) was
    imported by no test — its argv parsing, file-read error handling and
    output helpers were uncovered (the underlying crypto primitives are
    tested in test_secstore_ssfs_default_key_233 / test_rsec_cipher).
  * stats()['users_created'] had no direct assertion (systems / connections /
    pwned all did), even though it is one of the four bottom-status-bar
    counts.
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
import modules  # noqa: F401  (registers subpackage paths)


# ---------------------------------------------------------------------------
# Standalone SSFS decrypt CLI
# ---------------------------------------------------------------------------

import sap_ssfs_decrypt as C


class TestSsfsCliArgv:
    def test_list_mode(self):
        a = C.build_parser().parse_args(["SSFS_NPL.DAT", "--list"])
        assert a.dat_file == "SSFS_NPL.DAT"
        assert a.list is True

    def test_id_mode_with_key(self):
        a = C.build_parser().parse_args(
            ["f.dat", "-i", "RSEC/trust", "-k", "SSFS_NPL.KEY"])
        assert a.id == "RSEC/trust"
        assert a.key == "SSFS_NPL.KEY"

    def test_number_mode_and_flags(self):
        a = C.build_parser().parse_args(
            ["f.dat", "-n", "3", "--hex", "--printable", "--all"])
        assert a.number == 3
        assert a.hex and a.printable and a.all

    def test_modes_mutually_exclusive(self):
        with pytest.raises(SystemExit):
            C.build_parser().parse_args(["f.dat", "--list", "-n", "0"])


class TestSsfsCliMain:
    def test_missing_file_returns_2(self):
        assert C.main(["/no/such/file.dat", "--list"]) == 2

    def test_empty_file_returns_1(self, tmp_path):
        p = tmp_path / "empty.DAT"
        p.write_bytes(b"")
        assert C.main([str(p), "--list"]) == 1

    def test_garbage_file_has_no_records(self, tmp_path):
        p = tmp_path / "garbage.DAT"
        p.write_bytes(b"not an ssfs store" * 8)
        # enumerate finds nothing -> main returns 1 (no records)
        assert C.main([str(p), "--list"]) == 1
        assert C.enumerate_records(b"junkjunkjunk") == []


class TestSsfsCliHelpers:
    def test_hexdump_roundtrips_offsets(self):
        out = C.hexdump(b"AB")
        assert out.startswith("00000000")
        assert "41 42" in out        # 'A' 'B'
        assert "|AB|" in out
        assert C.hexdump(b"") == "00000000  (empty)"

    def test_as_string_strips_padding(self):
        assert C.as_string(b"hello\x00\x00 ") == "hello"


# ---------------------------------------------------------------------------
# stats()['users_created']
# ---------------------------------------------------------------------------

from sapmap_models import SAPMAPState, CreatedUser


class TestUsersCreatedStat:
    def _user(self, name):
        return CreatedUser(username=name, sid="S4H", client="001",
                           hostname="s4h.lab", ip="10.0.0.1",
                           instance_nr="00", method="bapi_create")

    def test_counter_tracks_created_users(self):
        st = SAPMAPState()
        assert st.stats()["users_created"] == 0
        st.track_created_user(self._user("SAPMAP00"))
        assert st.stats()["users_created"] == 1
        st.track_created_user(self._user("SAPMAP01"))
        assert st.stats()["users_created"] == 2


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
