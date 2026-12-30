#!/usr/bin/env python3
"""Surface captured DIAG logons two ways:

(1) a "Credentials" section in the node detail modal — user / client / kind /
    verified for each node.credentials entry, with the password MASKED behind a
    reveal (eye) + copy (clipboard) control; and
(2) a 0600 plaintext credential sidecar written to loot next to the raw
    *_diag.bin so the operator can read the harvested logon without decoding.

Before this, a captured credential (track_captured_credential → node.credentials,
kind=ms_logon_capture) appeared only as a one-line entry in the right-click
context menu — never in the detail modal — and the plaintext password lived only
inside the (DIAG-compressed) raw .bin.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

import sapmap_html
from sap_ms_logon_capture import DiagLogonCaptureListener
from sapmap_models import Credentials

HTML = sapmap_html.get_html()
LC_SRC = (Path(__file__).resolve().parent.parent / "modules" / "exploitation"
          / "sap_ms_logon_capture.py").read_text()


def _fn_body(name: str) -> str:
    i = HTML.find("function " + name + "(")
    assert i != -1, f"{name} not defined"
    j = HTML.find("\nfunction ", i + 1)
    return HTML[i:j if j != -1 else i + 800]


# ---------------------------------------------------------------------------
# (1) detail-modal Credentials section
# ---------------------------------------------------------------------------

def test_detail_modal_has_credentials_section():
    assert "&#128273; Credentials (" in HTML
    assert "(n.credentials||[]).length" in HTML


def test_section_renders_user_client_kind_verified():
    assert "c.verified" in HTML
    assert "&#9989; verified" in HTML and "&#10060; unverified" in HTML
    assert "captured (DIAG logon)" in HTML      # ms_logon_capture → readable kind


def test_password_masked_by_default_with_reveal_and_copy():
    assert 'class="cred-pw"' in HTML
    # eight bullet entities = the mask the operator sees before revealing
    assert "&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;" in HTML
    assert "toggleCredPw(this," in HTML
    assert "copyCredPw(" in HTML


def test_reveal_reads_polled_state_and_is_xss_safe():
    body = _fn_body("toggleCredPw")
    # reveal pulls the password from the already-polled state, no backend call
    assert "n.credentials" in _fn_body("_credPw")
    # the revealed value is written with textContent, never innerHTML
    assert ".textContent =" in body
    assert ".innerHTML" not in body


def test_copy_uses_clipboard_api():
    assert "navigator.clipboard" in _fn_body("copyCredPw")


# ---------------------------------------------------------------------------
# (2) loot plaintext credential sidecar
# ---------------------------------------------------------------------------

def test_persist_cred_writes_0600_sidecar(tmp_path):
    lst = DiagLogonCaptureListener(bind_port=0, loot_dir=str(tmp_path),
                                   target_sid="S4H")
    cred = Credentials(username="victim", password="S3cr3t-Pw!",
                       client="001", kind="ms_logon_capture")
    p = lst._persist_cred("10.0.0.9:50001", cred)
    assert p and p.endswith("_creds.txt") and os.path.exists(p)
    assert oct(stat.S_IMODE(os.stat(p).st_mode)) == "0o600"
    body = Path(p).read_text()
    assert "user:     victim" in body
    assert "client:   001" in body
    assert "password: S3cr3t-Pw!" in body
    assert body.startswith("# SAPMAP DIAG logon capture")


def test_persist_cred_shows_placeholder_when_client_missing(tmp_path):
    lst = DiagLogonCaptureListener(bind_port=0, loot_dir=str(tmp_path))
    cred = Credentials(username="joris", password="x" * 10, client="")
    body = Path(lst._persist_cred("1.2.3.4:5", cred)).read_text()
    assert "client:   (not captured)" in body


def test_persist_cred_never_raises(tmp_path):
    # a bogus loot dir must be swallowed, returning "" (never crash the handler)
    lst = DiagLogonCaptureListener(bind_port=0, loot_dir=str(tmp_path / "x\x00y"))
    assert lst._persist_cred("1.2.3.4:5",
                             Credentials(username="u", password="p")) == ""


def test_handle_writes_sidecar_on_capture():
    # source-level: the capture point writes + tracks the sidecar
    assert "self._persist_cred(peer, cred)" in LC_SRC
    assert "self.cred_files.append(" in LC_SRC
    assert 'self.cred_files: list = []' in LC_SRC
