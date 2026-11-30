"""Issue #267 — fail closed when binding beyond loopback without auth.

The Docker image runs SAPMAP with ``--host 0.0.0.0`` so the GUI is reachable
from the host under bridge networking.  Without authentication that serves the
full SAPMAP control surface (RFC, exploit, OS-exec, loot read-back) to whoever
can reach the port.  The CLI default (127.0.0.1) was always safe; the gap was
that a non-loopback bind only *warned*.  It now FAILS CLOSED unless the
operator enables ``--auth`` or explicitly accepts the exposure with
``--insecure-no-auth`` (the escape hatch for a loopback-published container or
a trusted tunnel).
"""
from __future__ import annotations

import os
import subprocess
import sys

import modules  # noqa: F401  (registers subpackage paths)
import sapmap


# ---------------------------------------------------------------------------
# _bind_is_loopback
# ---------------------------------------------------------------------------

def test_loopback_hosts_recognised():
    # whole 127.0.0.0/8 + ::1 + the name 'localhost'
    for h in ("127.0.0.1", "127.0.0.2", "127.5.6.7", "localhost", "::1"):
        assert sapmap._bind_is_loopback(h) is True, h


def test_non_loopback_hosts_recognised():
    # 0.0.0.0, ::, and the EMPTY string all bind all interfaces, so they must
    # NOT be treated as loopback (the empty-string bypass was the #267 review
    # MEDIUM finding); an arbitrary hostname is fail-closed too.
    for h in ("0.0.0.0", "", "::", "10.0.0.5", "192.168.1.10",
              "sap.example.com"):
        assert sapmap._bind_is_loopback(h) is False, h


# ---------------------------------------------------------------------------
# _refuse_unauthenticated_bind  (the fail-closed decision)
# ---------------------------------------------------------------------------

def test_loopback_never_refused_regardless_of_auth():
    for auth in (True, False):
        for insec in (True, False):
            assert sapmap._refuse_unauthenticated_bind(
                "127.0.0.1", auth, insec) is False


def test_non_loopback_no_auth_no_override_is_refused():
    assert sapmap._refuse_unauthenticated_bind("0.0.0.0", False, False) is True


def test_empty_host_is_refused():
    # Regression for the #267 review MEDIUM: --host "" binds all interfaces
    # (INADDR_ANY) and must NOT slip through the gate as "loopback".
    assert sapmap._refuse_unauthenticated_bind("", False, False) is True


def test_non_loopback_with_auth_is_allowed():
    assert sapmap._refuse_unauthenticated_bind("0.0.0.0", True, False) is False


def test_non_loopback_with_insecure_override_is_allowed():
    assert sapmap._refuse_unauthenticated_bind("0.0.0.0", False, True) is False


def test_non_loopback_with_both_is_allowed():
    assert sapmap._refuse_unauthenticated_bind("0.0.0.0", True, True) is False


# ---------------------------------------------------------------------------
# End-to-end: the real process refuses to start (exits 2) on the unsafe combo.
# Only the REFUSAL path is exercised as a subprocess — it exits immediately;
# the allowed paths would start a server and block.
# ---------------------------------------------------------------------------

def _run(*extra_args, timeout=90):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return subprocess.run(
        [sys.executable, os.path.join(root, "sapmap.py"),
         "--no-gui", *extra_args],
        cwd=root, capture_output=True, text=True, timeout=timeout)


def test_process_refuses_non_loopback_without_auth():
    r = _run("--host", "0.0.0.0", "--port", "0")
    assert r.returncode == 2, (
        f"expected exit 2, got {r.returncode}\nstdout={r.stdout[-500:]}\n"
        f"stderr={r.stderr[-500:]}")
    assert "REFUSING" in r.stderr
    # the message must point the operator at both real remedies
    assert "--auth" in r.stderr and "--insecure-no-auth" in r.stderr


def test_process_refuses_empty_host():
    # end-to-end regression for the empty-string all-interfaces bypass
    r = _run("--host", "", "--port", "0")
    assert r.returncode == 2, (
        f"expected exit 2, got {r.returncode}\nstderr={r.stderr[-500:]}")
    assert "REFUSING" in r.stderr
