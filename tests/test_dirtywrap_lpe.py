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

    @pytest.mark.parametrize("ver", [
        # As of 2026-12-21, NO upstream stable backport has shipped
        # (kernel.org tips are 6.1.168 / 6.6.144 / 6.12.109 / 6.18.61 /
        # 7.3.2, all below where a backport would land).  Every kernel
        # in-range is vulnerable; vendor-only backports must be caught
        # by the runtime changelog probe, NOT by this function.
        "6.1.168", "6.1.200",
        "6.6.144", "6.6.170",
        "6.12.109", "6.12.130",
        "6.18.61", "6.18.70",
        "7.3.2", "7.3.15",
    ])
    def test_stable_series_vulnerable_until_backport_ships(self, ver):
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, r = is_dirtywrap_vulnerable(f"{ver}-generic")
        assert v is True, (
            f"kernel {ver}: should be flagged vulnerable until upstream "
            f"stable backport ships (reason returned: {r!r})"
        )

    def test_stable_fix_floors_empty_until_backport_ships(self):
        """Interim-window invariant: table is empty until kernel.org longterm
        maintainers land the backport.  When they do, populating a floor
        here should flip these tests — not break them silently."""
        from sapmap_dirtywrap import _STABLE_FIX_FLOORS
        assert _STABLE_FIX_FLOORS == {}, (
            "Stable-fix floors populated: update is_dirtywrap_vulnerable + "
            "test_stable_series_vulnerable_until_backport_ships + module "
            "docstring to reflect the new upstream-stable reality."
        )

    def test_sles15_sp7_flagged_with_backport_caveat(self):
        """SLES 15 SP7 kernel 6.4.0 is in range.  As of 2026-12-21 no
        upstream or vendor backport has shipped; the reason string must
        point the operator at the vendor changelog probe."""
        from sapmap_dirtywrap import is_dirtywrap_vulnerable
        v, r = is_dirtywrap_vulnerable("6.4.0-150700.53.31-default")
        assert v is True
        # Must NOT contain the old "silently backported" wording.
        assert "silently backported" not in r.lower()
        # Must direct the operator to the vendor-changelog probe.
        rlo = r.lower()
        assert "sles" in rlo or "suse" in rlo
        assert "changelog" in rlo or "cve-2026-145930" in rlo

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
        # The vendored-upstream primitive uses PAYLOAD / TARGET.
        for name in ("PAYLOAD", "TARGET", "TLS_CRYPTO_INFO",
                     "SPLICE_F_MORE", "MSG_MORE"):
            assert name in ns, f"exec'd namespace is missing {name!r}"
        # Writeup-specified shellcode length is exactly 34 bytes.
        assert len(ns["PAYLOAD"]) == 34, (
            f"PAYLOAD is {len(ns['PAYLOAD'])} B — upstream is 34")

    def test_source_declares_shellcode_length_matches_actual_bytes(self):
        """The ``assert len(PAYLOAD) == 34`` at module scope must hold —
        if the shellcode drifts from upstream, the exploit trips its
        own assertion at import time on the target and never reaches
        the kTLS primitive."""
        import re as _re
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        mo_block = _re.search(
            r"PAYLOAD\s*=\s*bytes\.fromhex\(\s*\n(.*?)\n\s*\)",
            src, _re.DOTALL)
        assert mo_block, "PAYLOAD bytes.fromhex(...) block not found"
        chunks = _re.findall(r'"([0-9a-fA-F]+)"', mo_block.group(1))
        assert chunks, "no hex chunks inside bytes.fromhex(...) block"
        hex_str = "".join(chunks)
        assert len(hex_str) % 2 == 0, "PAYLOAD hex has odd nibble count"
        actual_bytes = len(hex_str) // 2
        # Upstream is exactly 34 bytes — both the inline literal and the
        # assert must agree.
        assert actual_bytes == 34, (
            f"PAYLOAD hex yields {actual_bytes} bytes, upstream is 34 — "
            f"shellcode drifted from the writeup; the module-level "
            f"assert will trip at import on target")
        assert _re.search(r"assert\s+len\(PAYLOAD\)\s*==\s*34", src), (
            "PAYLOAD length assertion missing — if shellcode is edited "
            "without updating the assert, drift goes undetected")

    def test_source_cites_upstream_mit_attribution(self):
        """The vendored source MUST carry the upstream MIT SPDX header,
        copyright, and a stable reference to the upstream repository so
        a reviewer who only sees the delivered file on disk can trace
        provenance and license compliance."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        for cite in (
            "SPDX-License-Identifier: MIT",
            "Juan Agustin Niccolini",
            "AgusNicco/DirtyWrap",
            "CVE-2026-145930",
            "80a141905909",
        ):
            assert cite in src, (
                f"missing upstream-attribution citation for {cite!r} "
                f"— the vendored MIT PoC needs its provenance preserved")

    def test_source_does_not_deep_link_upstream_or_agusnicco_repo(self):
        """The vendored source may reference the upstream repository root
        (that's the MIT provenance) but must NOT carry per-commit or
        /blob/ deep links that make it harder to update."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        # Code-level imports from an upstream package would be a build
        # breakage; disclaim them explicitly even though upstream is
        # vendored inline (not importable).
        for line in src.splitlines():
            stripped = line.lstrip()
            assert not stripped.startswith("from agusnicco"), (
                f"illegal code-level import: {line!r}")
            assert not stripped.startswith("import agusnicco"), (
                f"illegal code-level import: {line!r}")
        assert "AgusNicco/DirtyWrap/blob/" not in src, (
            "do not deep-link to a specific upstream commit — reference "
            "the repo root so updates track upstream main")
        assert "raw.githubusercontent.com/AgusNicco/DirtyWrap" not in src, (
            "do not embed a raw.githubusercontent.com link — repo root "
            "is enough for license-compliance review")

    def test_source_uses_libc_splice_not_bare_os_splice(self):
        """os.splice was added in Python 3.10; SAP hosts ship 3.6 (SLES).
        The exploit must call splice via ``libc.splice`` (ctypes CDLL),
        not the bare ``os.splice`` which crashes AttributeError on older
        Pythons."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        for line in src.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if "os.splice(" in stripped:
                assert False, (
                    f"bare os.splice() call found — use libc.splice via "
                    f"ctypes.CDLL: {line!r}")
        assert "libc.splice" in src or "libc = ctypes.CDLL" in src, (
            "exploit missing libc.splice hook — splice() must be called "
            "via ctypes.CDLL for Python 3.6 compatibility")
        assert "ctypes" in src, (
            "exploit missing ctypes import")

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


# ===========================================================================
# ftrace probe (Action 2 of PR #349 follow-up — honest primitive diagnosis)
# ===========================================================================

class TestFtraceProbe:
    """The ftrace probe script tells the operator which of three failure
    modes applies when the exploit runs without overwriting /bin/su:
    kernel patched, primitive missed the vulnerable function, or sge was
    evicted before trigger.  These tests pin invariants on the script's
    shape so a refactor cannot silently drop the diagnostic surface."""

    def test_probe_script_has_shebang(self):
        from sapmap_dirtywrap import probe_ftrace_script
        src = probe_ftrace_script()
        assert src.startswith("#!/bin/bash"), (
            "probe script must start with a shebang so it runs via "
            "`./probe.sh` without an explicit interpreter prefix")

    def test_probe_script_tracks_all_four_target_symbols(self):
        """Any symbol we need to distinguish the three failure modes
        must be probed.  Dropping one breaks the verdict logic."""
        from sapmap_dirtywrap import probe_ftrace_script
        src = probe_ftrace_script()
        for sym in ("tls_clone_plaintext_msg",
                    "sk_msg_zerocopy_from_iter",
                    "sk_msg_memcopy_from_iter",
                    "tls_push_record",
                    "tls_sw_sendmsg"):
            assert sym in src, (
                f"probe script dropped the {sym} kprobe — verdict "
                f"logic cannot distinguish all failure modes without it")

    def test_probe_script_exit_codes_match_docstring(self):
        """0=patched, 1=vulnerable+landed, 2=vulnerable+missed, 10=probe
        broken.  These are the contract run_ftrace_probe_via_sapxpg
        parses, so they must stay stable."""
        from sapmap_dirtywrap import probe_ftrace_script
        src = probe_ftrace_script()
        for ec in ("exit 0", "exit 1", "exit 2", "exit 10"):
            assert ec in src, (
                f"probe script missing `{ec}` — "
                f"run_ftrace_probe_via_sapxpg parses these contractually")

    def test_probe_script_cleans_up_kprobes(self):
        """Operator must be able to re-run the probe without leaked
        probe state from prior runs.  The script must remove every
        probe it installed before exiting."""
        from sapmap_dirtywrap import probe_ftrace_script
        src = probe_ftrace_script()
        # Teardown block runs twice: once at startup (clear stale), once
        # at end (cleanup).  So there are two `echo "-:dw_clone"` lines.
        assert src.count("echo \"-:$p\"") >= 2, (
            "probe script does not clean up its kprobe_events entries — "
            "re-runs will get EEXIST or leak probes across sessions")

    def test_probe_script_handles_missing_debugfs(self):
        from sapmap_dirtywrap import probe_ftrace_script
        src = probe_ftrace_script()
        assert "debugfs not mounted" in src, (
            "probe script does not detect a missing debugfs mount — "
            "operator will see a cryptic `kprobe_events not writable`")

    def test_probe_script_requires_root(self):
        from sapmap_dirtywrap import probe_ftrace_script
        src = probe_ftrace_script()
        assert 'id -u' in src and '"0"' in src, (
            "probe script does not check for root up-front — "
            "operator will see kprobe_events write failures instead")

    def test_probe_script_names_zerocopy_failure_mode(self):
        """The whole point of this probe is to distinguish 'zerocopy
        branch hit' from 'kernel patched' — the verdict must say so."""
        from sapmap_dirtywrap import probe_ftrace_script
        src = probe_ftrace_script()
        assert "zerocopy branch" in src.lower(), (
            "probe verdict does not name the zerocopy-branch failure "
            "mode — operator cannot act on 'inconclusive'")

    def test_write_ftrace_probe_to_creates_file(self, tmp_path):
        from sapmap_dirtywrap import write_ftrace_probe_to, FTRACE_PROBE_SCRIPT
        out = tmp_path / "probe.sh"
        returned = write_ftrace_probe_to(str(out))
        assert returned == str(out)
        assert out.read_text() == FTRACE_PROBE_SCRIPT
        # Executable bit on at least owner (0o750 requested).
        mode = out.stat().st_mode & 0o777
        assert mode & 0o100, (
            f"probe file not owner-executable (mode {oct(mode)}) — "
            f"operator will have to chmod +x by hand")

    def test_run_via_sapxpg_parses_patched_verdict(self):
        """Verdict parser must recognise the 'symbol absent → patched'
        branch so a vendor-backported kernel is reported truthfully."""
        from sapmap_dirtywrap import run_ftrace_probe_via_sapxpg
        probe_log = (
            "[probe] kallsyms: clone=0 zc=1 mc=1 push=1 send=1\n"
            "[probe] VERDICT: tls_clone_plaintext_msg absent from "
            "/proc/kallsyms — kernel appears patched or function was "
            "inlined/renamed by vendor\n"
        )
        fake = _exec_canned({("cat", None): probe_log.splitlines()})
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = run_ftrace_probe_via_sapxpg(_node())
        assert out["verdict"] == "patched"
        assert out["exit_code"] == 0
        assert out["symbols_present"].get("clone") is False
        assert out["symbols_present"].get("zc") is True

    def test_run_via_sapxpg_parses_landed_verdict(self):
        from sapmap_dirtywrap import run_ftrace_probe_via_sapxpg
        probe_log = (
            "[probe] kallsyms: clone=1 zc=1 mc=1 push=1 send=1\n"
            "[probe] hits: clone=4 zc=0 mc=2 push=1 send=6\n"
            "[probe] VERDICT: tls_clone_plaintext_msg HIT — kernel "
            "vulnerable and primitive lands.  Overwrite failure "
            "suggests sge-merge or shellcode-length tuning.\n"
        )
        fake = _exec_canned({("cat", None): probe_log.splitlines()})
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = run_ftrace_probe_via_sapxpg(_node())
        assert out["verdict"] == "vulnerable_landed"
        assert out["exit_code"] == 1
        assert out["hit_counts"].get("clone") == 4
        assert out["hit_counts"].get("send") == 6

    def test_run_via_sapxpg_parses_missed_verdict(self):
        """The failure mode the 6-agent probe predicted for our current
        primitive — verdict parser must report it clearly."""
        from sapmap_dirtywrap import run_ftrace_probe_via_sapxpg
        probe_log = (
            "[probe] kallsyms: clone=1 zc=1 mc=1 push=1 send=1\n"
            "[probe] hits: clone=0 zc=8 mc=0 push=3 send=4\n"
            "[probe] VERDICT: sk_msg_zerocopy_from_iter HIT, "
            "tls_clone_plaintext_msg MISSED — primitive took the "
            "zerocopy branch at tls_sw.c:1023 and bypassed the "
            "vulnerable function.\n"
        )
        fake = _exec_canned({("cat", None): probe_log.splitlines()})
        with patch("sapmap_exploit.execute_os_command", side_effect=fake):
            out = run_ftrace_probe_via_sapxpg(_node())
        assert out["verdict"] == "vulnerable_missed"
        assert out["exit_code"] == 2
        assert out["hit_counts"].get("zc") == 8
        assert out["hit_counts"].get("clone") == 0


# ===========================================================================
# Design A primitive invariants (Action 3 of PR #349 follow-up)
# ===========================================================================
#
# The 6-agent workflow wunb38b18 identified three load-bearing properties
# the rewritten primitive MUST carry:
#   (A) pipe_occupancy > 1 at the splice-to-tls_sock moment (vmsplice
#       filler buffer after the file splice)
#   (B) SPLICE_F_MORE on the pipe->tls_sock splice so MSG_MORE
#       propagates and eor stays false
#   (C) MSG_MORE on the trigger send() so the kernel takes the
#       non-zerocopy copy branch at tls_sw.c:1023 that reaches
#       tls_clone_plaintext_msg
# Any refactor that silently drops one of these regresses the primitive
# to the broken flags=0 single-buffer form the s4hanadev lab run caught.

class TestVendoredUpstreamPrimitiveInvariants:
    """Pin the invariants of the writeup-faithful vendored primitive.

    Our earlier Design A clean-room primitive (vmsplice SPLICE_F_GIFT
    filler page) was architecturally wrong on 6.4+: the trick is not
    page-granularity adjacency via a filler PAGE, but slab-byte
    adjacency via 16 bytes through a socketpair.  Ftrace against
    s4hanadev confirmed Design A took sk_msg_clone's APPEND branch
    100% of the time.  See scratchpad/dirtywrap_diag_v3.log.  These
    tests pin the vendored-upstream primitive's load-bearing shape so
    a well-meaning refactor can't silently regress to Design A.
    """

    def test_primitive_uses_socketpair_not_vmsplice_filler(self):
        """The deterministic-route adjacency trick is 16 bytes via a
        socketpair + splice — NOT a vmsplice SPLICE_F_GIFT filler
        page.  The 16-byte path goes through the same per-thread
        kmalloc allocator as msg_en, which is what makes
        sk_msg_clone's address-adjacency shortcut succeed; the
        vmsplice page comes from a separate allocator and can never
        satisfy the MERGE check."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        assert "socketpair" in src, (
            "primitive lost the socketpair plumbing — the 16-byte "
            "adjacency trick is what triggers the sk_msg_clone merge")
        assert "SPLICE_F_GIFT" not in src, (
            "vmsplice SPLICE_F_GIFT filler is the Design A mistake — "
            "that filler page sits in a different allocator from msg_en "
            "and can NEVER satisfy the sk_msg_clone MERGE condition")

    def test_primitive_uses_exact_16_byte_adjacency(self):
        """The writeup is specific: 16 bytes exactly.  15 or 17 miss
        (the 16 is the GCM-128 tag size — eating the first chunk's
        tag reservation is what aligns the next chunk's start with
        the previous chunk's end)."""
        import _dirtywrap_exploit as m
        import re as _re
        src = m.DIRTYWRAP_SOURCE
        # The deterministic route sends 16 * b"C" before the splice.
        assert _re.search(r"16\s*\*\s*b[\"']C[\"']", src), (
            "deterministic route lost the 16-byte socketpair send — "
            "per writeup, 15 or 17 miss the MERGE condition (16 is "
            "the exact GCM-128 tag size)")
        # And the pipe->tls splice must splice exactly 16 bytes.
        # Normalise whitespace on both sides so formatting drift doesn't
        # break the assertion.
        norm = src.replace(" ", "").replace("\n", "")
        assert "sp_b_fd,0,pipe_w,0,16" in norm, (
            "deterministic route is not splicing exactly 16 bytes "
            "from the socketpair to the pipe")

    def test_primitive_uses_splice_f_more(self):
        """The pipe->tls_sock splice must carry SPLICE_F_MORE so the
        kernel keeps the record open (eor=false) and the subsequent
        send() MSG_MORE lands on the SAME record that holds the
        /bin/su page."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        assert "SPLICE_F_MORE" in src, (
            "SPLICE_F_MORE missing — the pipe->tls_sock splice will "
            "flush the record and the trigger send lands on a fresh "
            "one without /bin/su")

    def test_primitive_uses_msg_more_on_trigger_send(self):
        """The trigger send() must carry MSG_MORE so tls_sw_sendmsg
        takes the non-zerocopy copy branch and reaches
        tls_clone_plaintext_msg.  Without it, the send takes the
        zerocopy branch and never touches the vulnerable function."""
        import _dirtywrap_exploit as m
        import re as _re
        src = m.DIRTYWRAP_SOURCE
        # The trigger send() must pass MSG_MORE.
        assert _re.search(
            r"sock\.send\(PAYLOAD\[pos:pos\s*\+\s*n\]\s*,\s*MSG_MORE\)",
            src,
        ), (
            "trigger send() not using MSG_MORE — exploit will take the "
            "zerocopy branch at tls_sw.c:1023 and bypass "
            "tls_clone_plaintext_msg")

    def test_primitive_has_race_route_helper_thread(self):
        """Pre-6.5 kernels (and those without tls_sw_sendmsg_splice
        backported) need the race route — a helper thread whose two
        sends interleave with the splices.  Pin it so the fallback
        stays available."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        for cite in ("race_sender", "threading.Thread",
                     "sys.setswitchinterval"):
            assert cite in src, (
                f"race route plumbing missing: {cite!r} not in source "
                f"— pre-6.5 kernels will get a deterministic-only "
                f"attempt that silently misses the primitive")

    def test_primitive_bounds_wall_clock_budget(self):
        """The overwrite loop MUST have an explicit wall-clock
        deadline.  Upstream loops forever; our SAPMAP-driven delivery
        needs a bounded timeout so sapmap_dirtywrap can surface a
        clean failure message instead of hanging the SAPXPG session."""
        import _dirtywrap_exploit as m
        import re as _re
        src = m.DIRTYWRAP_SOURCE
        mo = _re.search(r"EXPLOIT_TIMEOUT\s*=\s*([\d.]+)", src)
        assert mo, (
            "EXPLOIT_TIMEOUT missing — without a wall-clock bound the "
            "primitive loops forever on a patched kernel and sapmap's "
            "SAPXPG call never returns")
        budget = float(mo.group(1))
        # Writeup reports <1 s on every tested distribution; give at
        # least 2 s headroom + at most 60 s to keep the operator
        # feedback loop tight.
        assert 2.0 <= budget <= 60.0, (
            f"EXPLOIT_TIMEOUT={budget} outside sane bounds [2, 60] s")

    def test_primitive_pageboundary_chunking(self):
        """Writes are capped at ``min(remaining, 4096 - (entry_off+pos) % 4096)``
        so a single primitive cycle never straddles a page boundary.
        If the payload crosses a page, the loop handles it as multiple
        passes."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        # Normalise whitespace so the minified check matches regardless
        # of formatting drift.
        norm = src.replace(" ", "").replace("\n", "")
        assert "4096-(entry_off+pos)%4096" in norm, (
            "page-boundary clamp missing — a payload that spans two "
            "pages would need two separate wraps, one per page")

    def test_primitive_rechecks_progress_with_first_wrong_byte(self):
        """The retry mechanism is ``first_wrong_byte()`` — re-read
        /bin/su after each pass and loop until the full payload is in
        place.  Pre-rewrite Design A used MAX_ROUNDS which capped
        retries and never re-read the file."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        assert "first_wrong_byte" in src, (
            "retry mechanism missing — must re-read /bin/su via "
            "first_wrong_byte() after each primitive pass")
        # And drop from deterministic to race route only when the
        # deterministic pass made no progress.
        assert ("deterministic and nxt == pos" in src
                or "deterministic and nxt==pos" in src.replace(" ", "")), (
            "deterministic->race fallback gate missing — must only "
            "switch routes when a pass made no progress")

    def test_primitive_names_candidate_causes_on_timeout(self):
        """When the wall budget runs out, the die() message must name
        the main candidate causes so the operator knows where to look
        next (kernel patched / LSM / pre-6.5 missing backport)."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        # The timeout die() message must reference the upstream fix
        # commit and point at the kernel-source path for verification.
        for keyword in ("80a141905909", "tls_sw.c",
                        "tls_clone_plaintext_msg"):
            assert keyword in src, (
                f"timeout die() message missing {keyword!r} — operator "
                f"cannot route to the right diagnostic")

    def test_primitive_source_stays_under_sapxpg_delivery_budget(self):
        """The exploit source is hex-chunk delivered over SAPXPG.
        A source over ~40KB means hundreds of SAPXPG calls on upload.
        Writeup-vendored source is ~15KB; pin a soft ceiling so a
        careless refactor cannot silently 10x the upload cost."""
        import _dirtywrap_exploit as m
        assert m.DIRTYWRAP_SIZE < 40 * 1024, (
            f"DIRTYWRAP_SOURCE is {m.DIRTYWRAP_SIZE} B — over the "
            f"40KB soft ceiling.  Uploads will take "
            f"~{m.DIRTYWRAP_SIZE//125} SAPXPG calls at 250 hex chars/call")

    def test_entry_point_computed_by_walking_pt_load_not_hardcoded(self):
        """s4hanadev lab target has /usr/bin/su as EXEC (non-PIE) with
        e_entry=0x400078 and PT_LOAD p_vaddr=0x400000, so the file offset
        of _start is 0x78 — NOT 0x400078.  Upstream's primitive hardcodes
        ``entry_off = e_entry`` (PIE assumption) and splices from EOF.

        The adapter must walk PT_LOAD program headers and compute
        ``entry_off = p_offset + (e_entry - p_vaddr)`` for the segment
        that contains e_entry and has PF_X set."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        # Must read PT_LOAD headers (e_phoff / e_phnum).
        for marker in ("e_phoff", "e_phnum", "PT_LOAD"):
            assert marker in src, (
                "primitive doesn't walk PT_LOAD — would mis-compute "
                "entry_off on non-PIE targets like s4hanadev's "
                "/usr/bin/su lab stub (e_entry=0x400078 vs actual "
                "file offset 0x78)")
        # And must do the arithmetic (p_offset + (e_entry - p_vaddr))
        # rather than just using e_entry.
        assert "p_vaddr" in src and "p_offset" in src, (
            "PT_LOAD walk is incomplete — need p_offset + "
            "(e_entry - p_vaddr) translation")
        # The naked upstream pattern (reading only the 8-byte e_entry
        # and never looking at program headers) must not survive.
        import re as _re
        assert not _re.search(
            r"entry_off\s*=\s*int\.from_bytes\(os\.pread\(target,\s*8,\s*24\)",
            src,
        ), ("upstream's PIE-only ``entry_off = int.from_bytes(pread(target,8,24))`` "
            "is back — restore the PT_LOAD walk; non-PIE targets break without it")

    def test_first_wrong_byte_defends_against_short_read(self):
        """When entry_off points past EOF (e.g. e_entry mistakenly used
        as a file offset on a non-PIE binary), ``os.pread`` returns an
        empty or short bytes object.  ``cur[0]`` then raises IndexError,
        which escapes to the BaseException wrapper and produces a
        truncated SAPXPG stderr tail instead of a clean timeout die.

        The guard clause must return early on short reads so the
        primitive loops cleanly until EXPLOIT_TIMEOUT."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        # The short-read guard must be present.
        assert "if len(cur) < len(PAYLOAD):" in src, (
            "first_wrong_byte has no short-read guard — an entry_off "
            "past EOF (non-PIE miscompute) raises IndexError and bypasses "
            "the EXPLOIT_TIMEOUT clean-exit path")

    def test_run_command_as_root_wrapper_present(self):
        """SAPMAP adaptation: instead of upstream's os.execl (which
        replaces the python process with /bin/su), we fork+execv
        /bin/su on a pty, pipe the operator command in, and poll for
        the result file.  Pin that this wrapper is wired in."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        assert "def run_command_as_root" in src, (
            "SAPMAP adaptation layer is missing run_command_as_root — "
            "the upstream os.execl would replace python with /bin/su "
            "and sapmap_dirtywrap could never read the result file")
        # And the primitive loop must END by calling it (not with execl).
        assert "os.execl(TARGET" not in src, (
            "upstream os.execl(TARGET, TARGET) remains in source — it "
            "replaces the python process, bypassing run_command_as_root")
        assert "ok = run_command_as_root(cmd_file, result_file)" in src, (
            "primitive loop is not calling run_command_as_root at the end")

    def test_main_wraps_bare_exceptions_into_status_file(self):
        """A Python traceback goes to stderr and is truncated by SAPXPG's
        128-byte buffer.  Pin that main() runs under a BaseException
        handler that copies the full traceback into _STATUS_FH so
        sapmap_dirtywrap can read it back."""
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        assert "except BaseException" in src, (
            "main() must sit under an except BaseException handler to "
            "capture non-OSError tracebacks (ValueError in ctypes "
            "marshallers, AttributeError on missing shims, etc.)")
        assert "traceback as _tb" in src or "import traceback" in src, (
            "the exception handler must capture traceback.format_exc() so "
            "the full traceback lands in the status file")
        # And it must still write to the status file (not just stderr).
        tail = src[src.rfind("except BaseException"):]
        assert "_STATUS_FH" in tail, (
            "the uncaught-exception handler must write the traceback to "
            "_STATUS_FH, not only stderr — SAPXPG truncates stderr to "
            "~128 bytes so an stderr-only trace is unreadable")

    def test_source_is_syntactically_valid_and_dies_without_format_errors(self):
        """Compile-check every die()/log() format-string in the exploit
        source.  On the s4hanadev run-2 live test the didn't-stick die()
        had 3 %-specifiers but only 2 args, so the TypeError escaped past
        every OSError-only guard and surfaced as 'uncaught exception' —
        exactly the wrapper we added to capture it, but hiding the real
        operator-facing message.

        Enumerate every "% (...)" tuple-formatting site and verify the
        tuple arity matches the %-specifier count in the preceding
        string.  Also sanity-check the source compiles."""
        import ast, re
        import _dirtywrap_exploit as m
        src = m.DIRTYWRAP_SOURCE
        # 1. Must parse as Python.
        try:
            ast.parse(src, filename="<dirtywrap-source>")
        except SyntaxError as e:
            raise AssertionError(
                "DIRTYWRAP_SOURCE is not valid Python: %s" % e)

        # 2. For every `"...formatstring..." % (tuple,)` site, check that
        # the %-spec count in the format string equals the tuple arity.
        # Walk the AST — regex-based matching can't handle multi-line
        # implicit string concatenation like the didn't-stick die().
        tree = ast.parse(src)
        errors = []
        for node in ast.walk(tree):
            # Match: <string constant> % <tuple>
            if not isinstance(node, ast.BinOp):
                continue
            if not isinstance(node.op, ast.Mod):
                continue
            # Left side: a string constant (possibly from implicit
            # concatenation of several Str nodes — ast folds those into
            # one Constant for CPython 3.8+).
            left = node.left
            fmt = None
            if isinstance(left, ast.Constant) and isinstance(left.value, str):
                fmt = left.value
            elif hasattr(ast, "Str") and isinstance(left, ast.Str):
                fmt = left.s
            if fmt is None:
                continue
            # Right side: a tuple literal — count its elements.
            right = node.right
            if not isinstance(right, ast.Tuple):
                continue
            arg_count = len(right.elts)
            # Count %-specifiers.  Skip %% and %<flag><width>.<prec><conv>
            # — we just need the conversion count.
            # Strip %% first, then count % followed by anything.
            spec_count = len(re.findall(
                r"%(?:\(\w+\))?[-+ 0#]*\d*(?:\.\d+)?[hlL]?[diouxXeEfFgGcrsa]",
                fmt.replace("%%", "")))
            if spec_count != arg_count:
                # Give the first ~60 chars of the format string so the
                # failure can be located in the source.
                snippet = fmt[:60].replace("\n", " ")
                errors.append(
                    "%%-spec count %d != tuple arity %d in %r..." % (
                        spec_count, arg_count, snippet))
        assert not errors, (
            "format-string arity mismatches in DIRTYWRAP_SOURCE — these "
            "raise TypeError at runtime and escape past every OSError "
            "guard (as happened on s4hanadev run-2, where the "
            "didn't-stick die() had 3 %%d/%%s but 2 args):\n  " +
            "\n  ".join(errors))
