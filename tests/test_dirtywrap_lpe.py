#!/usr/bin/env python3
"""Tests for the DirtyWrap kTLS LPE (CVE-2026-145930).

Covers:
  * Pure-function kernel-version classifier (is_dirtywrap_vulnerable):
    upstream range, stable-series backport floors, distro-fingerprint
    overrides (RHEL 8/9 backports, RHEL 7 + SLES 12 SP5 not-affected).
  * check_dirtywrap probe branches: Windows short-circuit, arch gate,
    modprobe mitigation, hardened userns, missing tls module.
  * Blob-missing path reports vulnerable=True with a clear message so
    operators see the finding without a confusing silent "unviable".
  * SAPNode serialization round-trip for the new dirtywrap_* fields.
  * sapmap_lpe_auto picker precedence: copyfail → peditcow → dirtywrap
    → dirtyfrag.
  * run_as_root returns a clear blob-missing error when the vendored
    binary hasn't been built yet.
  * SAPMAP_LPE_FORCE=dirtywrap override routes to DirtyWrap even when
    copyfail is viable.

All tests offline; no live SAPXPG and no vendored binary required.
"""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest


# ===========================================================================
# Helpers (mirror of tests/test_linux_lpe.py)
# ===========================================================================

@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *a, **kw: None)


def _node(os_type="Linux"):
    from sapmap_models import SAPNode
    return SAPNode(sid="DW", ip="10.0.0.1", hostname="dwhost",
                   system_type="ABAP", os_type=os_type)


def _exec_canned(map_in_out):
    """Return a fake execute_os_command that pattern-matches
    (prog, params) pairs from ``map_in_out`` to output lines."""
    def _fake(node, prog, params, long_params="", creds=None,
              prefer="", soap_route=None, wsrfc_route=None):
        for (p, a), out in map_in_out.items():
            if prog == p and (a is None or params == a):
                return {"output": out, "success": True, "error": ""}
        return {"output": [], "success": True, "error": ""}
    return _fake


# ===========================================================================
# Pure-function kernel classifier
# ===========================================================================

class TestKernelClassifier:
    """is_dirtywrap_vulnerable — no SAPXPG, no node object, just strings."""

    def test_empty_kernel_rejected(self):
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, r = is_dirtywrap_vulnerable("")
        assert v is False
        assert "empty" in r.lower()

    def test_rhel7_marked_not_affected(self):
        """RHEL 7.9 ships 3.10.0-1160.* which lacks the kTLS backport
        per the agus.red test matrix.  Confirms the distro-fingerprint
        beats the generic pre-4.20 rule."""
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, r = is_dirtywrap_vulnerable("3.10.0-1160.119.1.el7.x86_64")
        assert v is False
        assert "el7" in r.lower() or "not affected" in r.lower()

    def test_rhel8_backport_marked_vulnerable(self):
        """RHEL 8.10 ships 4.18.0-553.* with the kTLS backport — the
        4.18 upstream version string predates v4.20 but the distro
        build is in-scope."""
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, r = is_dirtywrap_vulnerable("4.18.0-553.191.1.el8_10.x86_64")
        assert v is True
        assert "el8" in r.lower() or "rhel 8" in r.lower()

    def test_rhel9_backport_marked_vulnerable(self):
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, r = is_dirtywrap_vulnerable("5.14.0-741.29.1.el9_9.x86_64")
        assert v is True
        assert "el9" in r.lower() or "rhel 9" in r.lower()

    def test_sles12_sp5_marked_not_affected(self):
        """SLES 12 SP5's 4.12.14-122.* pre-dates kTLS."""
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, r = is_dirtywrap_vulnerable("4.12.14-122.339-default")
        assert v is False
        assert "sles" in r.lower() or "not affected" in r.lower()

    def test_upstream_pre_4_20_not_affected(self):
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, _ = is_dirtywrap_vulnerable("4.19.300-generic")
        assert v is False

    def test_upstream_v4_20_vulnerable(self):
        """First-vulnerable upstream kernel per the agus.red writeup."""
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, _ = is_dirtywrap_vulnerable("4.20.0-generic")
        assert v is True

    def test_ubuntu_22_04_ga_vulnerable(self):
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, _ = is_dirtywrap_vulnerable("5.15.0-1125-gcp")
        assert v is True

    def test_debian_12_vulnerable(self):
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, _ = is_dirtywrap_vulnerable("6.1.0-57-cloud-amd64")
        assert v is True

    def test_v7_4_rc6_fixed(self):
        """80a141905909 landed in v7.4-rc6."""
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, r = is_dirtywrap_vulnerable("7.4.0-generic")
        assert v is False
        assert "7.4" in r or "80a141905909" in r

    def test_v7_5_fixed(self):
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, _ = is_dirtywrap_vulnerable("7.5.1-generic")
        assert v is False

    @pytest.mark.parametrize("ver,expected", [
        # Stable floors (fix released 2026-12-14).  At or above → patched.
        ("6.1.194", True),   ("6.1.195", False),  ("6.1.200", False),
        ("6.6.164", True),   ("6.6.165", False),  ("6.6.170", False),
        ("6.12.121", True),  ("6.12.122", False), ("6.12.130", False),
        ("6.18.67", True),   ("6.18.68", False),  ("6.18.70", False),
        ("7.3.8", True),     ("7.3.9", False),    ("7.3.15", False),
    ])
    def test_stable_series_floor(self, ver, expected):
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, _ = is_dirtywrap_vulnerable(f"{ver}-generic")
        assert v is expected, f"kernel {ver}: want vulnerable={expected}, got {v}"

    def test_sles15_sp7_flagged_with_backport_caveat(self):
        """SLES 15 SP7 kernel 6.4.0 is in range but SUSE may backport."""
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, r = is_dirtywrap_vulnerable("6.4.0-150700.53.31-default")
        assert v is True
        assert "sles" in r.lower() or "backport" in r.lower()

    def test_unparsable_kernel_reported_cleanly(self):
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, r = is_dirtywrap_vulnerable("something-weird-nonnumeric")
        assert v is False
        assert "parse" in r.lower() or "could not" in r.lower()


# ===========================================================================
# check_dirtywrap probe branches
# ===========================================================================

class TestCheckDirtywrap:

    def test_windows_short_circuits(self):
        """Windows hosts early-exit — no SAPXPG calls at all."""
        from sapmap_dirtywrap import check_dirtywrap
        with patch("sapmap_exploit.execute_os_command") as ex:
            out = check_dirtywrap(_node(os_type="Windows Server 2019"))
        assert out["vulnerable"] is False
        assert "Windows" in out["reason"]
        ex.assert_not_called()

    def test_non_x86_arch_rejected(self):
        from sapmap_dirtywrap import check_dirtywrap
        fake = _exec_canned({
            ("uname", "-r"): ["6.12.0-generic"],
            ("uname", "-m"): ["aarch64"],
        })
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = check_dirtywrap(_node())
        assert out["vulnerable"] is False
        assert "x86_64" in out["reason"]

    def test_mitigation_modprobe_conf_short_circuits(self):
        """Operator-applied dirtywrap.conf mitigation must be surfaced
        verbatim so the operator can tell their mitigation is in place."""
        from sapmap_dirtywrap import check_dirtywrap
        fake = _exec_canned({
            ("uname", "-r"): ["6.1.0-57-cloud-amd64"],
            ("uname", "-m"): ["x86_64"],
            ("cat", "/etc/modprobe.d/dirtywrap.conf"):
                ["install tls /bin/false"],
        })
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = check_dirtywrap(_node())
        assert out["vulnerable"] is False
        assert out["mitigation_applied"] is True
        assert "mitigation" in out["reason"].lower()

    def test_kernel_patched_short_circuits(self):
        """A kernel above the stable floor must report patched — no
        further probes (tls module, sysctl) needed to make the
        decision."""
        from sapmap_dirtywrap import check_dirtywrap
        fake = _exec_canned({
            ("uname", "-r"): ["7.4.0-generic"],
            ("uname", "-m"): ["x86_64"],
            ("cat", "/etc/modprobe.d/dirtywrap.conf"): [],
        })
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = check_dirtywrap(_node())
        assert out["vulnerable"] is False
        assert "7.4" in out["reason"] or "fix" in out["reason"].lower()

    def test_userns_disabled_blocks_autoload(self):
        """kernel.unprivileged_userns_clone=0 kills the tls autoload
        path per the writeup — report the user-namespace reason
        instead of silently green-lighting."""
        from sapmap_dirtywrap import check_dirtywrap
        fake = _exec_canned({
            ("uname", "-r"): ["6.1.0-57-cloud-amd64"],
            ("uname", "-m"): ["x86_64"],
            ("cat", "/etc/modprobe.d/dirtywrap.conf"): [],
            ("lsmod", ""): ["Module  Size", "bonding 1234"],  # no tls line
            # Filesystem probe finds the module on disk
            ("ls", "/lib/modules/6.1.0-57-cloud-amd64/kernel/net/tls/"):
                ["tls.ko"],
            ("sysctl", "-n kernel.unprivileged_userns_clone"): ["0"],
        })
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = check_dirtywrap(_node())
        assert out["vulnerable"] is False
        assert out["userns_ok"] is False
        assert "userns" in out["reason"].lower() or \
               "user namespaces" in out["reason"].lower()

    def test_tls_not_on_disk_blocks(self):
        """Minimal container without net/tls → nothing to load → not
        vulnerable, with a clear "minimal container" reason.  Both the
        ls probe AND the modinfo fallback must come back empty."""
        from sapmap_dirtywrap import check_dirtywrap
        fake = _exec_canned({
            ("uname", "-r"): ["6.1.0-57-cloud-amd64"],
            ("uname", "-m"): ["x86_64"],
            ("cat", "/etc/modprobe.d/dirtywrap.conf"): [],
            ("lsmod", ""): ["Module  Size"],  # empty-ish
            ("ls", "/lib/modules/6.1.0-57-cloud-amd64/kernel/net/tls/"):
                ["ls: cannot access '...': No such file or directory"],
            ("modinfo", "tls"): ["modinfo: ERROR: Module tls not found."],
            ("sysctl", "-n kernel.unprivileged_userns_clone"): ["1"],
        })
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = check_dirtywrap(_node())
        assert out["vulnerable"] is False
        # Either "neither loaded nor present" or similar
        assert "tls" in out["reason"].lower()

    def test_tls_loaded_and_no_blob_reports_vulnerable_with_blob_note(self):
        """Prereqs met + exploit script missing → vulnerable=True (so
        GUI/autopwn pick it up) but reason explicitly names what's
        needed to populate modules/exploitation/_dirtywrap_exploit.py
        (clean-room re-implementation from the agus.red writeup)."""
        from sapmap_dirtywrap import check_dirtywrap
        fake = _exec_canned({
            ("uname", "-r"): ["6.1.0-57-cloud-amd64"],
            ("uname", "-m"): ["x86_64"],
            ("cat", "/etc/modprobe.d/dirtywrap.conf"): [],
            ("lsmod", ""): ["Module  Size", "tls 110592 0"],
            ("ls", "/lib/modules/6.1.0-57-cloud-amd64/kernel/net/tls/"):
                ["tls.ko"],
            ("sysctl", "-n kernel.unprivileged_userns_clone"): ["1"],
        })
        with patch("sapmap_exploit.execute_os_command", side_effect=fake), \
             patch("sapmap_dirtywrap.is_blob_available", return_value=False):
            out = check_dirtywrap(_node())
        assert out["vulnerable"] is True
        assert out["blob_available"] is False
        # Reason must name the missing script AND cite the writeup so
        # operators know this is intentional and not a bug.
        assert "exploit script" in out["reason"].lower()
        assert "_dirtywrap_exploit.py" in out["reason"]
        assert "agus.red" in out["reason"] or "writeup" in out["reason"].lower()

    def test_full_vulnerable_path_with_blob(self):
        """All prereqs met AND blob vendored → vulnerable, viable."""
        from sapmap_dirtywrap import check_dirtywrap
        fake = _exec_canned({
            ("uname", "-r"): ["6.1.0-57-cloud-amd64"],
            ("uname", "-m"): ["x86_64"],
            ("cat", "/etc/modprobe.d/dirtywrap.conf"): [],
            ("lsmod", ""): ["tls 110592 0"],
            ("ls", "/lib/modules/6.1.0-57-cloud-amd64/kernel/net/tls/"):
                ["tls.ko"],
            ("sysctl", "-n kernel.unprivileged_userns_clone"): ["1"],
        })
        with patch("sapmap_exploit.execute_os_command", side_effect=fake), \
             patch("sapmap_dirtywrap._load_blob",
                   return_value={"hex": "00", "size": 1, "sha256": "abc"}):
            out = check_dirtywrap(_node())
        assert out["vulnerable"] is True
        assert out["tls_loadable"] is True
        assert "viable" in out["reason"].lower()

    # --- Compressed-module regressions -----------------------------------

    def test_tls_on_disk_sles_zstd_compressed(self):
        """SLES 15 SP7 regression: s4hanadev kernel 6.4.0-150700.53.31
        ships `tls.ko.zst` (zstd-compressed) and SAPXPG's sapadm PATH
        does NOT include /sbin where modinfo lives → modinfo returns
        empty.  The filesystem probe MUST still flag the module as
        present on disk so the probe reports vulnerable rather than
        "neither loaded nor present"."""
        from sapmap_dirtywrap import check_dirtywrap
        kver = "6.4.0-150700.53.31-default"
        fake = _exec_canned({
            ("uname", "-r"): [kver],
            ("uname", "-m"): ["x86_64"],
            ("cat", "/etc/modprobe.d/dirtywrap.conf"): [],
            ("lsmod", ""): [""],  # not loaded yet
            ("ls", f"/lib/modules/{kver}/kernel/net/tls/"): ["tls.ko.zst"],
            # Simulate modinfo returning empty because of the SLES PATH
            # issue — probe must not require modinfo to succeed.
            ("modinfo", "tls"): [""],
            ("sysctl", "-n kernel.unprivileged_userns_clone"): ["1"],
        })
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = check_dirtywrap(_node())
        assert out["details"]["tls_on_disk"] is True
        assert out["tls_loadable"] is True
        # vulnerable=True reported even though blob is still absent
        assert out["vulnerable"] is True

    def test_tls_on_disk_xz_compressed(self):
        """Fedora / Debian commonly ship `tls.ko.xz`.  Filesystem probe
        must handle the `.xz` suffix the same way it handles `.zst` and
        bare `.ko`."""
        from sapmap_dirtywrap import check_dirtywrap
        kver = "6.11.0-100.fc40.x86_64"
        fake = _exec_canned({
            ("uname", "-r"): [kver],
            ("uname", "-m"): ["x86_64"],
            ("cat", "/etc/modprobe.d/dirtywrap.conf"): [],
            ("lsmod", ""): [""],
            ("ls", f"/lib/modules/{kver}/kernel/net/tls/"): ["tls.ko.xz"],
            ("modinfo", "tls"): [""],
            ("sysctl", "-n kernel.unprivileged_userns_clone"): ["1"],
        })
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = check_dirtywrap(_node())
        assert out["details"]["tls_on_disk"] is True
        assert out["tls_loadable"] is True

    def test_modinfo_fallback_when_fs_check_empty(self):
        """If the filesystem probe comes up empty (nonstandard module
        layout) BUT modinfo succeeds, the probe should still flag the
        module as present on disk.  This covers minimal/embedded distros
        that ship modules outside /lib/modules/<kver>/kernel/."""
        from sapmap_dirtywrap import check_dirtywrap
        kver = "6.1.0-generic"
        fake = _exec_canned({
            ("uname", "-r"): [kver],
            ("uname", "-m"): ["x86_64"],
            ("cat", "/etc/modprobe.d/dirtywrap.conf"): [],
            ("lsmod", ""): [""],
            # ls can't see the dir
            ("ls", f"/lib/modules/{kver}/kernel/net/tls/"): [
                "ls: cannot access: No such file or directory"],
            # ... but modinfo knows where it lives
            ("modinfo", "tls"):
                ["filename:       /opt/kernel-modules/tls.ko"],
            ("sysctl", "-n kernel.unprivileged_userns_clone"): ["1"],
        })
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = check_dirtywrap(_node())
        assert out["details"]["tls_modinfo_ok"] is True
        assert out["tls_loadable"] is True

    def test_sles_path_regression_without_modinfo(self):
        """Exact s4hanadev reproduction: lsmod shows tls NOT loaded,
        modinfo returns empty (sapadm shell has no /sbin in PATH), but
        `ls /lib/modules/<kver>/kernel/net/tls/` shows tls.ko.zst.
        Prior probe mis-reported "neither loaded nor present on disk";
        the fixed probe must flag vulnerable."""
        from sapmap_dirtywrap import check_dirtywrap
        kver = "6.4.0-150700.53.31-default"
        fake = _exec_canned({
            ("uname", "-r"): [kver],
            ("uname", "-m"): ["x86_64"],
            ("cat", "/etc/modprobe.d/dirtywrap.conf"): [],
            ("lsmod", ""): [
                "Module                  Size  Used by",
                "bonding               196608  0",
            ],
            ("ls", f"/lib/modules/{kver}/kernel/net/tls/"): ["tls.ko.zst"],
            # modinfo: not found on sapadm PATH, returns empty
            ("modinfo", "tls"): [""],
            ("sysctl", "-n kernel.unprivileged_userns_clone"): ["1"],
        })
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = check_dirtywrap(_node())
        assert out["tls_loadable"] is True
        assert out["vulnerable"] is True
        assert "neither loaded nor present" not in out["reason"].lower()


# ===========================================================================
# run_as_root blob-missing path
# ===========================================================================

def test_run_as_root_reports_missing_blob_cleanly():
    """Without an in-tree exploit script, run_as_root must return a
    clear actionable error — not an opaque "exploit produced no stderr"
    — that names the licensing constraint so operators understand this
    isn't a bug waiting to be filed."""
    from sapmap_dirtywrap import run_as_root
    with patch("sapmap_dirtywrap._load_blob", return_value=None):
        out = run_as_root(_node(), "id")
    assert out["ok"] is False
    assert "not yet implemented" in out["error"].lower()
    assert "_dirtywrap_exploit.py" in out["error"]
    # Cite the licensing situation + the writeup so the message is
    # self-contained for the first operator who hits it.
    assert ("no license" in out["error"].lower()
            or "unlicensed" in out["error"].lower()
            or "cannot be vendored" in out["error"].lower())
    assert "agus.red" in out["error"] or "writeup" in out["error"].lower()


# ===========================================================================
# SAPNode serialization round-trip
# ===========================================================================

def test_sapnode_dirtywrap_fields_default_false():
    """New dirtywrap_* fields default to false/empty so existing
    .sapmap files load without migration."""
    from sapmap_models import SAPNode
    n = SAPNode(sid="X", ip="1.2.3.4", hostname="x", system_type="ABAP")
    assert n.dirtywrap_vulnerable is False
    assert n.dirtywrap_root_obtained is False
    assert n.dirtywrap_kernel == ""


def test_sapnode_dirtywrap_fields_round_trip():
    """to_dict → from_dict must preserve every dirtywrap_* field so a
    state save/restore doesn't lose the operator-visible LPE status."""
    from sapmap_models import SAPNode
    n = SAPNode(sid="X", ip="1.2.3.4", hostname="x", system_type="ABAP")
    n.dirtywrap_vulnerable = True
    n.dirtywrap_root_obtained = True
    n.dirtywrap_kernel = "6.1.0-57-cloud-amd64"
    restored = SAPNode.from_dict(n.to_dict())
    assert restored.dirtywrap_vulnerable is True
    assert restored.dirtywrap_root_obtained is True
    assert restored.dirtywrap_kernel == "6.1.0-57-cloud-amd64"


def test_sapnode_old_state_without_dirtywrap_still_loads():
    """An older .sapmap file saved before this PR won't have
    dirtywrap_* keys — from_dict must default them."""
    from sapmap_models import SAPNode
    n = SAPNode(sid="X", ip="1.2.3.4", hostname="x", system_type="ABAP")
    d = n.to_dict()
    for k in ("dirtywrap_vulnerable", "dirtywrap_root_obtained",
              "dirtywrap_kernel"):
        d.pop(k, None)
    restored = SAPNode.from_dict(d)
    assert restored.dirtywrap_vulnerable is False
    assert restored.dirtywrap_kernel == ""


# ===========================================================================
# Auto-picker precedence + routing
# ===========================================================================

class TestAutoPicker:
    """Cover the full 4-method precedence chain."""

    @staticmethod
    def _dw_res(vuln: bool):
        return {"vulnerable": vuln, "kernel": "6.1.0", "arch": "x86_64",
                "reason": "ok", "mitigation_applied": False}

    def test_picker_prefers_copyfail_when_all_four_viable(self):
        """copyfail wins — purest delivery (no binary on disk)."""
        from sapmap_lpe_auto import check_linux_lpe
        with patch("sapmap_copyfail.check_copyfail",
                   return_value={"vulnerable": True, "kernel": "6.4",
                                 "reason": "x"}), \
             patch("sapmap_dirtyfrag.check_dirtyfrag",
                   return_value={"vulnerable": True, "kernel": "6.4",
                                 "arch": "x86_64", "reason": "x",
                                 "mitigation_applied": False}), \
             patch("sapmap_peditcow.check_peditcow",
                   return_value={"vulnerable": True, "kernel": "6.4",
                                 "arch": "x86_64", "reason": "x",
                                 "mitigation_applied": False}), \
             patch("sapmap_dirtywrap.check_dirtywrap",
                   return_value=self._dw_res(True)):
            out = check_linux_lpe(_node())
        assert out["method"] == "copyfail"

    def test_picker_picks_dirtywrap_when_copyfail_peditcow_patched(self):
        """Classic RHEL 9.9 host: copyfail + peditcow out, dirtywrap in."""
        from sapmap_lpe_auto import check_linux_lpe
        with patch("sapmap_copyfail.check_copyfail",
                   return_value={"vulnerable": False, "kernel": "5.14",
                                 "reason": "patched"}), \
             patch("sapmap_peditcow.check_peditcow",
                   return_value={"vulnerable": False, "kernel": "5.14",
                                 "arch": "x86_64",
                                 "reason": "userns=0",
                                 "mitigation_applied": False}), \
             patch("sapmap_dirtywrap.check_dirtywrap",
                   return_value=self._dw_res(True)), \
             patch("sapmap_dirtyfrag.check_dirtyfrag",
                   return_value={"vulnerable": True, "kernel": "5.14",
                                 "arch": "x86_64", "reason": "x",
                                 "mitigation_applied": False}):
            out = check_linux_lpe(_node())
        assert out["method"] == "dirtywrap"

    def test_picker_prefers_peditcow_over_dirtywrap(self):
        """Peditcow outranks DirtyWrap today because peditcow's blob
        is vendored and DirtyWrap's isn't yet.  Flip this when
        _dirtywrap_blob.py lands."""
        from sapmap_lpe_auto import check_linux_lpe
        with patch("sapmap_copyfail.check_copyfail",
                   return_value={"vulnerable": False, "kernel": "6.0",
                                 "reason": "patched"}), \
             patch("sapmap_peditcow.check_peditcow",
                   return_value={"vulnerable": True, "kernel": "6.0",
                                 "arch": "x86_64", "reason": "x",
                                 "mitigation_applied": False}), \
             patch("sapmap_dirtywrap.check_dirtywrap",
                   return_value=self._dw_res(True)), \
             patch("sapmap_dirtyfrag.check_dirtyfrag",
                   return_value={"vulnerable": False, "kernel": "6.0",
                                 "arch": "x86_64", "reason": "x",
                                 "mitigation_applied": False}):
            out = check_linux_lpe(_node())
        assert out["method"] == "peditcow"

    def test_picker_summary_lists_dirtywrap_on_no_method(self):
        """When nothing viable, the summary must include every probed
        technique so the operator can see which failed and why."""
        from sapmap_lpe_auto import check_linux_lpe
        with patch("sapmap_copyfail.check_copyfail",
                   return_value={"vulnerable": False, "kernel": "7.5",
                                 "reason": "cf-fixed"}), \
             patch("sapmap_peditcow.check_peditcow",
                   return_value={"vulnerable": False, "kernel": "7.5",
                                 "arch": "x86_64",
                                 "reason": "pc-fixed",
                                 "mitigation_applied": False}), \
             patch("sapmap_dirtywrap.check_dirtywrap",
                   return_value={"vulnerable": False, "kernel": "7.5",
                                 "arch": "x86_64",
                                 "reason": "dw-fixed",
                                 "mitigation_applied": False}), \
             patch("sapmap_dirtyfrag.check_dirtyfrag",
                   return_value={"vulnerable": False, "kernel": "7.5",
                                 "arch": "x86_64",
                                 "reason": "df-fixed",
                                 "mitigation_applied": False}):
            out = check_linux_lpe(_node())
        assert out["method"] is None
        assert "DirtyWrap" in out["summary"]

    def test_force_env_overrides_auto_to_dirtywrap(self):
        """SAPMAP_LPE_FORCE=dirtywrap overrides the picker."""
        from sapmap_lpe_auto import check_linux_lpe
        with patch("sapmap_copyfail.check_copyfail",
                   return_value={"vulnerable": True, "kernel": "6.4",
                                 "reason": "ok"}), \
             patch("sapmap_peditcow.check_peditcow",
                   return_value={"vulnerable": False, "kernel": "6.4",
                                 "arch": "x86_64", "reason": "x",
                                 "mitigation_applied": False}), \
             patch("sapmap_dirtywrap.check_dirtywrap",
                   return_value=self._dw_res(False)), \
             patch("sapmap_dirtyfrag.check_dirtyfrag",
                   return_value={"vulnerable": False, "kernel": "6.4",
                                 "arch": "x86_64", "reason": "x",
                                 "mitigation_applied": False}), \
             patch.dict(os.environ, {"SAPMAP_LPE_FORCE": "dirtywrap"}):
            out = check_linux_lpe(_node())
        assert out["method"] == "dirtywrap"

    def test_check_populates_node_dirtywrap_fields(self):
        """Side-effect contract: check_linux_lpe stamps
        node.dirtywrap_vulnerable + node.dirtywrap_kernel so the GUI
        map badge updates without re-probing."""
        from sapmap_lpe_auto import check_linux_lpe
        n = _node()
        with patch("sapmap_copyfail.check_copyfail",
                   return_value={"vulnerable": False, "kernel": "5.14",
                                 "reason": "x"}), \
             patch("sapmap_peditcow.check_peditcow",
                   return_value={"vulnerable": False, "kernel": "5.14",
                                 "arch": "x86_64", "reason": "x",
                                 "mitigation_applied": False}), \
             patch("sapmap_dirtywrap.check_dirtywrap",
                   return_value={"vulnerable": True, "kernel": "5.14.0-el9",
                                 "arch": "x86_64", "reason": "ok",
                                 "mitigation_applied": False}), \
             patch("sapmap_dirtyfrag.check_dirtyfrag",
                   return_value={"vulnerable": False, "kernel": "5.14",
                                 "arch": "x86_64", "reason": "x",
                                 "mitigation_applied": False}):
            check_linux_lpe(n)
        assert n.dirtywrap_vulnerable is True
        assert n.dirtywrap_kernel == "5.14.0-el9"


# ===========================================================================
# Vendored exploit module — shape + wire-up smoke tests
# ===========================================================================
#
# We cannot run the exploit itself offline (needs a vulnerable Linux
# kernel + /bin/su + x86_64), so these tests just confirm the module
# is shaped correctly, the embedded Python source compiles, and the
# probe + runner pick it up.  End-to-end verification is the on-box
# chunk-2 work described in PR #348.


class TestExploitModule:

    def test_module_importable(self):
        import _dirtywrap_exploit as m
        assert hasattr(m, "DIRTYWRAP_SOURCE")
        assert hasattr(m, "DIRTYWRAP_SHA256")
        assert hasattr(m, "DIRTYWRAP_SIZE")

    def test_source_is_nonempty_string(self):
        import _dirtywrap_exploit as m
        assert isinstance(m.DIRTYWRAP_SOURCE, str)
        assert len(m.DIRTYWRAP_SOURCE) > 1024, \
            "exploit source suspiciously short — something is wrong"

    def test_source_compiles_as_python(self):
        """The embedded source must parse as valid Python 3 — otherwise
        it'll die on target with a SyntaxError that's hard to diagnose
        from SAPXPG output."""
        import _dirtywrap_exploit as m
        compile(m.DIRTYWRAP_SOURCE, "_dirtywrap_exploit.py", "exec")

    def test_source_module_level_assertions_pass(self):
        """The exploit's module body runs its own ``assert`` lines on
        import (shellcode-length sanity, etc.).  Exec the source as a
        fresh module in a namespace with ``__name__ != '__main__'`` so
        main() does NOT run but every top-level statement does.  Any
        ``AssertionError`` here would also fire on the target the first
        time python3 imports the file — catching it in CI beats
        reproducing it from a SAPXPG stderr tail."""
        import _dirtywrap_exploit as m
        code = compile(m.DIRTYWRAP_SOURCE, "_dirtywrap_exploit.py", "exec")
        ns = {"__name__": "_dirtywrap_exploit_test_namespace"}
        exec(code, ns)
        # Sanity: the namespace holds the expected top-level names.
        for name in ("SHELLCODE", "SHELLCODE_LEN", "SU_PATH"):
            assert name in ns, f"exec'd namespace is missing {name!r}"
        assert len(ns["SHELLCODE"]) == ns["SHELLCODE_LEN"]

    def test_source_declares_shellcode_length_matches_actual_bytes(self):
        """The declared SHELLCODE_LEN must equal the number of bytes
        in the hex-decoded SHELLCODE blob — otherwise the exploit
        trips its own assertion at import time on the target and never
        reaches the kTLS primitive (observed on s4hanadev lab run
        when the two values diverged).

        This is a size invariant, not a size pin: the exact byte count
        depends on whichever shellcode variant the clean-room notes
        reference, so we check consistency rather than hardcode a
        number.  Whenever the shellcode changes, both constants must
        move together."""
        import re as _re
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        mo_hex = _re.search(
            r"SHELLCODE = bytes\.fromhex\(\s*((?:\"[0-9a-f]+\"\s*)+)\)", src)
        assert mo_hex, "SHELLCODE bytes.fromhex(...) block not found"
        hex_str = "".join(_re.findall(r'"([0-9a-f]+)"', mo_hex.group(1)))
        assert len(hex_str) % 2 == 0, "SHELLCODE hex has odd nibble count"
        actual_bytes = len(hex_str) // 2
        mo_len = _re.search(r"SHELLCODE_LEN\s*=\s*(\d+)", src)
        assert mo_len, "SHELLCODE_LEN declaration not found"
        declared = int(mo_len.group(1))
        assert actual_bytes == declared, (
            f"SHELLCODE_LEN={declared} but bytes.fromhex yields "
            f"{actual_bytes} bytes — they must agree or the "
            f"exploit's own assertion trips on target")

    def test_source_cites_cleanroom_sources(self):
        """The exploit MUST carry its clean-room attribution in-source
        so a reviewer who only sees the delivered file on disk can
        trace every design decision to a public source."""
        import _dirtywrap_exploit as m
        for cite in ("shell-storm", "80a141905909", "linux/tls.h",
                     "zbt", "xi4oyu"):
            assert cite in m.DIRTYWRAP_SOURCE, \
                f"missing clean-room citation for {cite!r}"

    def test_source_does_not_import_upstream_poc(self):
        """A clean-room implementation MUST NOT import from
        agusnicco/DirtyWrap.  Disclaimers in prose are fine — the
        checks here specifically target code-level imports or URL
        references at line start."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        # Only flag line-start import / from statements (code), not
        # prose mentions in docstrings or comments.
        for line in src.splitlines():
            stripped = line.lstrip()
            assert not stripped.startswith("from agusnicco"), \
                f"clean-room boundary breach — code-level `from agusnicco` import: {line!r}"
            assert not stripped.startswith("import agusnicco"), \
                f"clean-room boundary breach — code-level `import agusnicco`: {line!r}"
        # URL to a specific file in the upstream repo would suggest
        # a copy-paste; disclaimers to the repo root are allowed.
        assert "agusnicco/DirtyWrap/blob/" not in src, \
            "clean-room boundary breach — direct link to upstream file"
        assert "raw.githubusercontent.com/agusnicco/DirtyWrap" not in src, \
            "clean-room boundary breach — raw-content link to upstream file"

    def test_source_uses_ctypes_splice_not_bare_os_splice(self):
        """os.splice was added in Python 3.10; SAP hosts ship 3.6 (SLES).
        The exploit must use _splice() with a ctypes fallback, not bare
        os.splice() calls that crash on older Pythons."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        for line in src.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if "os.splice(" in stripped:
                assert False, \
                    f"bare os.splice() call found — must use _splice shim: {line!r}"
        assert "_splice(" in src, \
            "exploit missing _splice() calls — ctypes shim not wired"
        assert "ctypes" in src, \
            "exploit missing ctypes import for splice shim"
        assert "_NR_SPLICE" in src or "275" in src, \
            "exploit missing splice syscall number"

    def test_sha256_matches_source(self):
        import _dirtywrap_exploit as m
        import hashlib
        expected = hashlib.sha256(m.DIRTYWRAP_SOURCE.encode()).hexdigest()
        assert m.DIRTYWRAP_SHA256 == expected

    def test_size_matches_source(self):
        import _dirtywrap_exploit as m
        assert m.DIRTYWRAP_SIZE == len(m.DIRTYWRAP_SOURCE.encode())


class TestBlobLoaderIntegration:

    def test_is_blob_available_true_when_exploit_module_present(self):
        """Smoke test the live load path — no mocks.  If this fails the
        vendored module isn't being discovered on the SAPMAP host."""
        from sapmap_dirtywrap import is_blob_available
        assert is_blob_available() is True

    def test_load_blob_returns_expected_shape(self):
        from sapmap_dirtywrap import _load_blob
        blob = _load_blob()
        assert blob is not None
        for key in ("hex", "size", "sha256"):
            assert key in blob, f"blob missing {key!r}"
        # hex must round-trip to the source bytes
        src_bytes = bytes.fromhex(blob["hex"])
        import _dirtywrap_exploit as m
        assert src_bytes == m.DIRTYWRAP_SOURCE.encode("utf-8")

    def test_check_dirtywrap_no_longer_reports_blob_missing(self):
        """With the exploit module shipped, a viable host must NOT see
        the 'exploit script not yet implemented' error message any
        more — the reason should transition to the 'viable' case."""
        from sapmap_dirtywrap import check_dirtywrap
        fake = _exec_canned({
            ("uname", "-r"): ["6.1.0-57-cloud-amd64"],
            ("uname", "-m"): ["x86_64"],
            ("cat", "/etc/modprobe.d/dirtywrap.conf"): [],
            ("lsmod", ""): ["tls 110592 0"],
            ("ls", "/lib/modules/6.1.0-57-cloud-amd64/kernel/net/tls/"):
                ["tls.ko"],
            ("sysctl", "-n kernel.unprivileged_userns_clone"): ["1"],
        })
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = check_dirtywrap(_node())
        assert out["vulnerable"] is True
        assert out["blob_available"] is True
        assert "not yet implemented" not in out["reason"].lower()
        assert "viable" in out["reason"].lower()


class TestRunAsRootDelivery:
    """Cover the SAPXPG delivery pipeline shape — no live exploit fire.

    Patches execute_os_command to a recorder and asserts the pipeline
    (hex-chunk upload, decode-to-.py, write cmd file, run python3,
    read b64 result, cleanup) matches the delivery contract that the
    vendored exploit expects.
    """

    @staticmethod
    def _make_recorder(*, sha_to_return=None):
        """Build an execute_os_command recorder that handles both the
        base64 result-read AND the SHA256 integrity verification step."""
        from _dirtywrap_exploit import DIRTYWRAP_SHA256
        expected_sha = sha_to_return or DIRTYWRAP_SHA256
        calls = []

        def _rec(node, prog, params, long_params="", creds=None,
                 prefer="", soap_route=None, wsrfc_route=None):
            calls.append((prog, params, long_params))
            if prog == "base64":
                import base64 as _b64
                return {"output": [_b64.b64encode(b"uid=0(root)").decode()],
                        "success": True}
            if prog == "python3" and "sha256" in (long_params or "") and "__import__" in (long_params or ""):
                return {"output": [expected_sha], "success": True}
            return {"output": [""], "success": True}
        return calls, _rec

    def test_pipeline_uploads_source_then_runs_python3(self):
        """The runner must (1) chunk-upload the hex source, (2)
        hex-decode it to a .py path, (2.5) SHA256-verify the decoded
        script, (3) base64-write the operator command to a CMD path,
        (4) invoke `python3 <EXP> <CMD> <RESULT>`, (5) read the result
        via base64, (6) clean up."""
        from sapmap_dirtywrap import run_as_root

        calls, _rec = self._make_recorder()
        with patch("sapmap_exploit.execute_os_command", side_effect=_rec):
            out = run_as_root(_node(), "id")

        progs = [c[0] for c in calls]
        assert "python3" in progs                   # upload + decode + exec
        assert "cat" in progs                       # /bin/su page-cache warm
        assert "base64" in progs                    # result read
        assert "rm" in progs                        # cleanup
        sha_calls = [c for c in calls
                     if c[0] == "python3" and "sha256" in (c[2] or "") and "__import__" in (c[2] or "")]
        assert len(sha_calls) == 1, "SHA256 integrity check missing"

        assert out["ok"] is True
        assert "uid=0" in out["stdout"]

    def test_runner_invokes_python3_on_the_exploit_path(self):
        """The invocation of python3 with the exploit .py path must
        happen — the generated path has a per-run random token so we
        match on the known prefix."""
        from sapmap_dirtywrap import run_as_root

        python3_invocations = []

        _, base_rec = self._make_recorder()

        def _rec(node, prog, params, long_params="", creds=None,
                 prefer="", soap_route=None, wsrfc_route=None):
            if prog == "python3" and params and params.startswith("/tmp/.dw_exp_"):
                python3_invocations.append(params)
            return base_rec(node, prog, params, long_params=long_params,
                            creds=creds, prefer=prefer,
                            soap_route=soap_route, wsrfc_route=wsrfc_route)

        with patch("sapmap_exploit.execute_os_command", side_effect=_rec):
            run_as_root(_node(), "whoami")

        assert len(python3_invocations) == 1, \
            f"expected exactly one python3 <exp> invocation, got {python3_invocations}"
        params = python3_invocations[0]
        assert ".dw_exp_" in params
        assert ".dw_cmd_" in params
        assert ".dw_result_" in params

    def test_sha256_mismatch_aborts_before_exploit_runs(self):
        """If the reconstructed .py has a different hash (delivery
        corruption), run_as_root must abort with a clear error BEFORE
        firing the exploit — never run corrupted code on the target."""
        from sapmap_dirtywrap import run_as_root

        calls, _rec = self._make_recorder(sha_to_return="0" * 64)
        with patch("sapmap_exploit.execute_os_command", side_effect=_rec):
            out = run_as_root(_node(), "id")

        assert out["ok"] is False
        assert "corrupted" in out["error"].lower()
        progs_after_sha = []
        sha_seen = False
        for c in calls:
            if "sha256" in (c[2] or "") and "__import__" in (c[2] or ""):
                sha_seen = True
                continue
            if sha_seen and c[0] not in ("rm",):
                progs_after_sha.append(c[0])
        assert "cat" not in progs_after_sha, \
            "exploit should not fire after SHA256 mismatch"


    def test_no_spaces_in_python_c_long_params(self):
        """SAPXPG on kernel 916+ passes long_params through a shell, so
        spaces in `python3 -c` long_params cause word-splitting:
        `python3 -c import hashlib` becomes `python3 -c import` →
        SyntaxError.  Every python3 -c call must use space-free
        long_params (use __import__('x') instead of import x)."""
        from sapmap_dirtywrap import run_as_root

        calls, _rec = self._make_recorder()
        with patch("sapmap_exploit.execute_os_command", side_effect=_rec):
            run_as_root(_node(), "id")

        python_c_calls = [
            (c[1], c[2]) for c in calls
            if c[0] == "python3" and c[1] == "-c"
        ]
        assert python_c_calls, "expected at least one python3 -c call"
        for params, lp in python_c_calls:
            assert " " not in (lp or ""), (
                f"Space in python3 -c long_params breaks SAPXPG shell "
                f"word-splitting on kernel 916+: {lp!r}"
            )


def test_run_linux_lpe_dispatches_to_dirtywrap():
    """Operator-forced dirtywrap method routes to
    sapmap_dirtywrap.run_as_root and tags
    node.dirtywrap_root_obtained on success."""
    from sapmap_lpe_auto import run_linux_lpe
    n = _node()
    with patch("sapmap_dirtywrap.run_as_root",
               return_value={"ok": True, "stdout": "uid=0(root)",
                             "error": ""}) as dw_run, \
         patch("sapmap_copyfail.run_as_root") as cf_run, \
         patch("sapmap_peditcow.run_as_root") as pc_run, \
         patch("sapmap_dirtyfrag.run_as_root") as df_run:
        out = run_linux_lpe(n, "id", method="dirtywrap")
    dw_run.assert_called_once()
    cf_run.assert_not_called()
    pc_run.assert_not_called()
    df_run.assert_not_called()
    assert out["ok"] is True
    assert out["method"] == "dirtywrap"
    assert n.dirtywrap_root_obtained is True


# ===========================================================================
# Progress plumbing through run_as_root
# ===========================================================================

class TestProgressPlumbing:
    """DirtyWrap's run_as_root accepts a progress_cb that must fire at
    each pipeline stage so the GUI's activeTasks label actually
    changes during the ~130-SAPXPG-call upload instead of sitting
    frozen on the initial 'delivering exploit script' line for 1-2
    minutes (observed on s4hanadev feedback 2026-12-20)."""

    @staticmethod
    def _sha_aware_rec(node, prog, params, long_params="", creds=None,
                       prefer="", soap_route=None, wsrfc_route=None):
        """Recorder that handles base64 AND SHA256 verification."""
        if prog == "base64":
            import base64 as _b64
            return {"output": [_b64.b64encode(b"ok").decode()],
                    "success": True}
        if prog == "python3" and "sha256" in (long_params or "") and "__import__" in (long_params or ""):
            from _dirtywrap_exploit import DIRTYWRAP_SHA256
            return {"output": [DIRTYWRAP_SHA256], "success": True}
        return {"output": [""], "success": True}

    def test_progress_cb_receives_upload_and_stage_messages(self):
        from sapmap_dirtywrap import run_as_root
        messages = []

        with patch("sapmap_exploit.execute_os_command",
                   side_effect=self._sha_aware_rec):
            run_as_root(_node(), "id",
                        progress_cb=lambda m: messages.append(m))

        joined = " | ".join(messages).lower()
        assert messages, "progress_cb received no messages at all"
        assert any("uploading" in m.lower() and "chunk" in m.lower()
                    for m in messages)
        assert "verifying" in joined or "integrity" in joined
        assert "firing exploit" in joined
        assert "reading result" in joined

    def test_progress_cb_none_is_tolerated(self):
        """A legacy caller that still passes progress_cb=None must not
        break — the runner's internal forwarder is guarded for that."""
        from sapmap_dirtywrap import run_as_root

        with patch("sapmap_exploit.execute_os_command",
                   side_effect=self._sha_aware_rec):
            out = run_as_root(_node(), "id", progress_cb=None)
        assert out["ok"] is True

    def test_progress_cb_callback_exception_does_not_abort_run(self):
        """A GUI callback that raises (e.g. because _task_update hit
        a race on task_end) must not abort the whole exploit — the
        runner wraps every _progress call in try/except."""
        from sapmap_dirtywrap import run_as_root

        def _bad(_msg):
            raise RuntimeError("deliberate test failure")

        with patch("sapmap_exploit.execute_os_command",
                   side_effect=self._sha_aware_rec):
            out = run_as_root(_node(), "id", progress_cb=_bad)
        assert out["ok"] is True


# ===========================================================================
# GUI picker + GUI-route plumbing
# ===========================================================================

class TestGuiPickerAndRouteWiring:
    """Pin the three operator-UX invariants we fixed:

      1. The HTML has a `pickLinuxLpeMethod(sid)` helper.
      2. The ctx-menu `exploit_linux_lpe` action calls that helper
         instead of a free-text prompt().
      3. The GUI route for exploit_linux_lpe forwards progress to
         _task_update (so the operator sees the chunked-upload
         progress in the activeTasks map).
    """

    def test_html_exposes_picker_helper(self):
        import sapmap_html
        src = sapmap_html.get_html()
        assert "function pickLinuxLpeMethod(" in src, (
            "pickLinuxLpeMethod helper missing — operator will fall "
            "back to the old free-text prompt()")

    def test_html_action_calls_picker_not_text_prompt(self):
        import sapmap_html
        src = sapmap_html.get_html()
        assert "const method = await pickLinuxLpeMethod(sid);" in src, (
            "exploit_linux_lpe action is no longer wired to the "
            "dropdown picker")
        # And the old free-text prompt line is removed.
        assert "Enter one of: copyfail / peditcow" not in src, (
            "stale free-text method prompt is still present")

    def test_html_picker_lists_all_four_methods(self):
        import sapmap_html
        src = sapmap_html.get_html()
        # The picker defines options for each of the four methods.
        for v in ("copyfail", "peditcow", "dirtywrap", "dirtyfrag"):
            assert f"value: '{v}'" in src, (
                f"picker is missing option {v!r}")

    def test_gui_route_forwards_progress_cb(self):
        """The exploit_linux_lpe route must call run_linux_lpe with a
        progress_cb that routes into _task_update — otherwise the
        operator sees the task label frozen on 'running: id'."""
        import re as _re
        with open("modules/core/sapmap_gui.py") as fh:
            src = fh.read()
        # Find the run_linux_lpe call in the Linux-LPE route.
        mo = _re.search(
            r"from sapmap_lpe_auto import run_linux_lpe\s*\n"
            r"\s*res = run_linux_lpe\(([^)]*)\)",
            src)
        assert mo, "could not locate run_linux_lpe call in sapmap_gui.py"
        args = mo.group(1)
        assert "progress_cb=" in args, (
            "Linux-LPE route does not forward progress_cb — the "
            "operator will see the task label frozen during the "
            "~130-SAPXPG-call DirtyWrap upload")
