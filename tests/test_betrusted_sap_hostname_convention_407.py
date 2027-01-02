"""PR #407 follow-up to #406 — SAP-convention hostname-first registration.

Why (user evidence, 2027-01-02):
  Live-test against TWT (kernel 753, Windows) showed the rogue AS
  registered cleanly in SMMS but the GW rejected P3 of the SAPXPG chain
  with the classic SAP Note 2808158 hardened-reject signature
  (`Conversation N not found` / `gwxxconn.c` / `sapgw00` / `*ERR*`).

  The prior `192-168-2-192_TWT_00_3f42` name format did two bad things:
    1. Advertised `192-168-2-192` as the hostname-label — no attacker-
       side reverse-DNS or forward-DNS can plausibly map this synthetic
       string to an IP, so the target's GW could NEVER classify us as
       USER-HOST=internal even in friendly-DNS lab environments.
    2. The `_3f42` random-hex suffix was cosmetically visible in SMMS,
       flagging the rogue AS to any SOC analyst who knows SAP's naming
       convention (real AS names are `<host>_<SID>_<NN>`, no suffix).

  PR #407 mirrors SAP's own convention: prefer `<host>_<SID>_<NN>` with
  `<host>` sanitised from `socket.gethostname()` or a caller-provided
  override.  The IP-dash+hex4 form is kept as a fallback only for:
    - empty / localhost-ish hostname,
    - collision with a real AS already in the MS server list,
    - no SID available at all.

  This does NOT bypass hardened reginfo — the GW still needs some
  target-side mechanism (DNS round-trip, /etc/hosts, gw/alternative_
  hostnames, or explicit secinfo permit) to classify us as internal.
  What it DOES is expand the attack surface to any engagement where
  the target and attacker share a DNS zone (shared-DNS pivot,
  AD-joined attacker, DNS poisoning chain): the hostname we advertise
  now has a chance of round-tripping.  In isolated lab scenarios like
  TWT the operator must still apply one of the three workarounds
  surfaced by the post-registration note.

This file pins the wire-level contract of the new name format so
future refactors can't silently regress to the `<ip>_<SID>_<NN>_<hex4>`
form.  The target-side DNS note is pinned separately in
`test_betrusted_hostname_warning.py` (PR #407 rewrite).
"""
from __future__ import annotations

import pathlib
import re

import modules  # noqa: F401 — registers package paths

from sap_ms_betrusted import (
    _derive_appserver_name,
    _sanitize_sap_hostname,
    _SAP_HOSTNAME_MAX,
)


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = (REPO_ROOT / "modules" / "exploitation" / "sap_ms_betrusted.py"
       ).read_text(encoding="utf-8")


# --------------------------------------------------------------------------
# Happy path — SAP convention mirrored exactly
# --------------------------------------------------------------------------

class TestHostnameFirstHappyPath:

    def test_real_sap_convention_mirrored(self, monkeypatch):
        """A rogue AS named `<host>_<SID>_<NN>` is visually indistinguishable
        from a real AS (`twtestenv1_TWT_00` in the user's 2027-01-02 SMMS
        screenshot)."""
        monkeypatch.setattr("sap_ms_betrusted.socket.gethostname",
                            lambda: "sapsjj")
        name = _derive_appserver_name("MSG_SERVER", 0,
                                       attacker_ip="192.168.2.192",
                                       target_sid="TWT")
        assert name == "sapsjj_TWT_00"

    def test_attacker_ip_absent_from_primary_name(self, monkeypatch):
        """Core claim of PR #407: attacker IP no longer leaks into the
        primary name.  The old form carried `192-168-2-192` as a visible
        hostname-label; the new one carries only our hostname."""
        monkeypatch.setattr("sap_ms_betrusted.socket.gethostname",
                            lambda: "laptop")
        name = _derive_appserver_name("MSG_SERVER", 0,
                                       attacker_ip="192.168.2.192",
                                       target_sid="TWT")
        assert "192-168-2-192" not in name
        assert "192.168" not in name

    def test_no_random_hex_suffix_in_primary(self, monkeypatch):
        """Real AS names have no `_XXXX` random suffix.  Primary form
        mustn't either — the `_3f42` tail visible in the user's 2027-01-02
        SMMS screenshot was a correctness smell operators recognise."""
        monkeypatch.setattr("sap_ms_betrusted.socket.gethostname",
                            lambda: "laptop")
        name = _derive_appserver_name("MSG_SERVER", 0,
                                       attacker_ip="192.168.2.192",
                                       target_sid="TWT")
        parts = name.split("_")
        assert len(parts) == 3, (
            f"Primary form must be host_SID_NN (3 parts), got: {name!r}")
        # Instance part is exactly 2 digits — no trailing hex4 tacked on.
        assert parts[2].isdigit() and len(parts[2]) == 2

    def test_lowercase_for_dns_round_trip(self, monkeypatch):
        """Hostnames are case-insensitive but DNS answers usually come
        back lowercased; normalising ours up front avoids any
        case-mismatch with the target's forward-DNS answer."""
        monkeypatch.setattr("sap_ms_betrusted.socket.gethostname",
                            lambda: "LAPTOP-Joris")
        name = _derive_appserver_name("MSG_SERVER", 0,
                                       attacker_ip="10.0.0.1",
                                       target_sid="TST")
        host_part = name.split("_")[0]
        assert host_part == host_part.lower()


# --------------------------------------------------------------------------
# Operator override — `our_hostname` kwarg
# --------------------------------------------------------------------------

class TestOperatorHostnameOverride:

    def test_override_wins_over_gethostname(self, monkeypatch):
        """Pivot scenario: operator has compromised `pivot-box01` which
        is already in corporate DNS → advertise that name, not our own
        laptop name."""
        monkeypatch.setattr("sap_ms_betrusted.socket.gethostname",
                            lambda: "laptop")
        name = _derive_appserver_name(
            "MSG_SERVER", 0,
            attacker_ip="10.0.0.5", target_sid="ABC",
            our_hostname="pivot-box01")
        assert name.startswith("pivot-box01_ABC_00")
        assert "laptop" not in name

    def test_override_is_sanitised(self):
        """An operator who passes a raw FQDN or whitespace doesn't break
        the name — we split on the first dot and sanitise."""
        name = _derive_appserver_name(
            "MSG_SERVER", 0,
            attacker_ip="10.0.0.5", target_sid="ABC",
            our_hostname="pivot-box01.corp.example.com")
        assert name == "pivot-box01_ABC_00"


# --------------------------------------------------------------------------
# Fallback — `<ip>_<SID>_<NN>_<hex4>`
# --------------------------------------------------------------------------

class TestIpDashFallback:

    def test_localhost_falls_back(self, monkeypatch):
        monkeypatch.setattr("sap_ms_betrusted.socket.gethostname",
                            lambda: "localhost")
        name = _derive_appserver_name("MSG_SERVER", 0,
                                       attacker_ip="192.168.2.192",
                                       target_sid="TWT")
        assert name.startswith("192-168-2-192_TWT_00_")
        # Suffix IS present in fallback — needed to dodge MSENOTUNIQUE.
        suffix = name.rsplit("_", 1)[-1]
        assert len(suffix) == 4 and all(c in "0123456789abcdef" for c in suffix)

    def test_empty_hostname_falls_back(self, monkeypatch):
        monkeypatch.setattr("sap_ms_betrusted.socket.gethostname", lambda: "")
        name = _derive_appserver_name("MSG_SERVER", 0,
                                       attacker_ip="192.168.2.192",
                                       target_sid="TWT")
        assert name.startswith("192-168-2-192_TWT_00_")

    def test_collision_forces_fallback(self, monkeypatch):
        """User's 2027-01-02 lab scenario: `twtestenv1_TWT_00` is the real
        AS already registered.  We must NOT try to re-register under the
        same name — MS would reject with MSENOTUNIQUE and betrusted would
        never get off the ground."""
        monkeypatch.setattr("sap_ms_betrusted.socket.gethostname",
                            lambda: "twtestenv1")
        name = _derive_appserver_name(
            "MSG_SERVER", 0,
            attacker_ip="192.168.2.192", target_sid="TWT",
            existing_names=["twtestenv1_TWT_00"])
        # Fell back to IP-dash + hex4.
        assert name != "twtestenv1_TWT_00"
        assert name.startswith("192-168-2-192_TWT_00_")

    def test_fallback_has_unique_suffix_across_calls(self, monkeypatch):
        """Even on repeat invocations we dodge MSENOTUNIQUE from a stale
        prior registration."""
        monkeypatch.setattr("sap_ms_betrusted.socket.gethostname",
                            lambda: "localhost")
        names = {
            _derive_appserver_name("MSG_SERVER", 0,
                                   attacker_ip="1.2.3.4", target_sid="TST")
            for _ in range(10)
        }
        assert len(names) == 10

    def test_no_sid_forces_fallback_with_instance_only(self, monkeypatch):
        """Without a SID the primary form is meaningless for NILIST
        matching — fall back so the operator at least sees the IP in SMMS."""
        monkeypatch.setattr("sap_ms_betrusted.socket.gethostname",
                            lambda: "laptop")
        name = _derive_appserver_name("MSG_SERVER", 5,
                                       attacker_ip="10.0.0.1")
        assert "10-0-0-1_05_" in name

    def test_fallback_when_hostname_sanitises_to_empty(self, monkeypatch):
        """Hostname like `___` sanitises to empty after `_` → `-` +
        dash-strip → fall back."""
        monkeypatch.setattr("sap_ms_betrusted.socket.gethostname",
                            lambda: "___")
        name = _derive_appserver_name("MSG_SERVER", 0,
                                       attacker_ip="10.0.0.1",
                                       target_sid="TST")
        assert name.startswith("10-0-0-1_TST_00_")


# --------------------------------------------------------------------------
# _sanitize_sap_hostname helper
# --------------------------------------------------------------------------

class TestSanitizeSapHostname:

    def test_strips_fqdn_to_first_label(self):
        assert _sanitize_sap_hostname("host.corp.example.com") == "host"

    def test_underscore_becomes_dash(self):
        """SAP's own field separator in the AS-instance-name — replace
        so our hostname doesn't read as multiple fields."""
        assert _sanitize_sap_hostname("host_name") == "host-name"

    def test_drops_whitespace_and_punctuation(self):
        assert _sanitize_sap_hostname("host name!") == "hostname"

    def test_drops_ipv6_colon_literal(self):
        """IPv6 literal `fe80::1` sanitises to `fe80` (first label +
        drop colons).  Not useful as a NILIST match, but at least the
        kernel won't choke on the colon."""
        result = _sanitize_sap_hostname("fe80::1")
        assert ":" not in result

    def test_truncates_long_hostname(self):
        result = _sanitize_sap_hostname("a" * 100)
        assert len(result) == _SAP_HOSTNAME_MAX

    def test_lowercases(self):
        assert _sanitize_sap_hostname("LAPTOP") == "laptop"

    def test_empty_input_returns_empty(self):
        assert _sanitize_sap_hostname("") == ""
        assert _sanitize_sap_hostname("   ") == ""

    def test_strips_leading_trailing_dashes(self):
        assert _sanitize_sap_hostname("_host_") == "host"


# --------------------------------------------------------------------------
# AS-instance-name wire-field budget — must fit in fromname[40]
# --------------------------------------------------------------------------

class TestWireFieldBudget:
    """The MS `fromname` field is 40 bytes (see `ms_build_header` at
    sap_ms_betrusted.py ~line 228).  Any primary or fallback name must
    fit without the space-padded suffix being truncated."""

    def test_primary_form_fits_in_40_bytes(self, monkeypatch):
        monkeypatch.setattr(
            "sap_ms_betrusted.socket.gethostname",
            lambda: "a" * _SAP_HOSTNAME_MAX)
        name = _derive_appserver_name("MSG_SERVER", 99,
                                       attacker_ip="1.2.3.4",
                                       target_sid="ABCD")
        assert len(name) <= 40

    def test_ip_fallback_fits_in_40_bytes(self, monkeypatch):
        """Worst case: IPv4 15 chars → 15 dashes → + _ABCD_99_abcd = 26."""
        monkeypatch.setattr("sap_ms_betrusted.socket.gethostname",
                            lambda: "localhost")
        name = _derive_appserver_name("MSG_SERVER", 99,
                                       attacker_ip="192.168.200.199",
                                       target_sid="ABCD")
        assert len(name) <= 40


# --------------------------------------------------------------------------
# Source-level pins — call sites and exported symbols
# --------------------------------------------------------------------------

class TestCallSitesAndExports:

    def test_sanitize_helper_is_module_level(self):
        """_sanitize_sap_hostname must be importable so tests (and
        callers) can see the same sanitisation logic _derive_... uses."""
        assert "def _sanitize_sap_hostname" in SRC

    def test_hostname_max_constant_exported(self):
        assert "_SAP_HOSTNAME_MAX" in SRC
        # Reasonable upper bound (must fit in fromname[40] alongside
        # _SID_NN_hex4 = 10 chars max).
        assert _SAP_HOSTNAME_MAX <= 30

    def test_derive_signature_accepts_existing_names(self):
        """Callers probing MS server list can pass `existing_names` to
        force the suffixed fallback on collision."""
        m = re.search(r'def _derive_appserver_name\(([^)]+)\)', SRC, re.DOTALL)
        assert m is not None
        sig = m.group(1)
        assert "existing_names" in sig
        assert "our_hostname" in sig


# --------------------------------------------------------------------------
# Correctness-review follow-ups (adversarial review findings, 2027-01-02)
# --------------------------------------------------------------------------

class TestSanitizeHardenedAgainstReviewFindings:
    """Correctness issues the adversarial review caught before PR landed.

    - Unicode `str.isalnum()` lets `é`/`ñ`/etc. through, which then
      crashes `_pad_name`'s `.encode('ascii')` on the first wire send.
    - Truncation-after-strip can re-introduce a trailing dash (BIND
      check-names strict rejects it on the target's forward-DNS
      lookup, defeating PR #407 in friendly-DNS labs).
    """

    def test_non_ascii_letters_dropped(self):
        """macOS Computer Name 'José-MBP' would crash `_pad_name` with
        UnicodeEncodeError on the encode('ascii') if `é` survived."""
        assert _sanitize_sap_hostname("José-MBP") == "jos-mbp"

    def test_cjk_characters_dropped(self):
        """CJK characters would also crash encode('ascii')."""
        result = _sanitize_sap_hostname("host-日本")
        assert result == "host"

    def test_sanitised_string_is_ascii(self):
        """Contract: output ALWAYS encodes cleanly as ASCII — pin it
        with a direct encode call that would raise on the old code."""
        for raw in ["José-MBP", "host-日本", "node-ñoño", "🚀-server"]:
            result = _sanitize_sap_hostname(raw)
            result.encode("ascii")   # raises on regression

    def test_truncation_on_dash_boundary_restripped(self):
        """30-char input ending on a dash after truncation must be
        re-stripped.  Counter-example: `laptop-joris-engineering-corp-dev`
        (33 chars) → [:30] → `laptop-joris-engineering-corp-`."""
        raw = "laptop-joris-engineering-corp-dev"  # 33 chars
        result = _sanitize_sap_hostname(raw)
        assert not result.endswith("-"), (
            f"Hostname ends with trailing dash: {result!r} — BIND "
            f"check-names strict refuses this on forward-DNS")

    def test_repeated_dashes_then_truncation(self):
        """Pathological: `-` at position 29 means [:30] lands exactly
        on dash; second strip removes it."""
        raw = "x" * 29 + "-" + "y" * 10   # 40 chars, dash at index 29
        result = _sanitize_sap_hostname(raw)
        assert not result.endswith("-")
        assert len(result) <= _SAP_HOSTNAME_MAX


class TestNILISTHostnameParity:
    """The KEY fix of PR #407: the NILIST record's hostname field
    (what the GW's internal-host classifier actually forward-DNS-
    resolves) must carry the registered AS hostname label, not the
    legacy synthetic IP-dash form.  Without this, even a target-
    side /etc/hosts alias for our hostname wouldn't help — the GW
    would forward-DNS the wrong name."""

    def test_nilist_body_accepts_hostname_override(self):
        from sap_ms_betrusted import _nilist_ip_body
        body = _nilist_ip_body("192.168.2.192", hostname="sapsjj")
        # Hostname field starts at offset 28 in the 99-byte body
        # (count 4 + pad 8 + mask 4 + ip 4 + pad 4 + flags 4 = 28).
        assert b"sapsjj" in body
        # And the legacy IP-dash form must NOT appear when override given.
        assert b"192-168-2-192" not in body

    def test_nilist_body_defaults_to_ip_dash_for_back_compat(self):
        from sap_ms_betrusted import _nilist_ip_body
        body = _nilist_ip_body("192.168.2.192")
        assert b"192-168-2-192" in body

    def test_adm_nilist_record_threads_hostname(self):
        from sap_ms_betrusted import adm_nilist_record
        rec = adm_nilist_record("192.168.2.192", hostname="sapsjj")
        assert b"sapsjj" in rec
        assert b"192-168-2-192" not in rec

    def test_build_nilist_reply_threads_hostname(self):
        from sap_ms_betrusted import build_nilist_reply
        reply = build_nilist_reply("sapsjj_S4H_00", b"\x00" * 8,
                                    "192.168.2.192", our_hostname="sapsjj")
        assert b"sapsjj" in reply

    def test_build_nilist_ip_reply_threads_hostname(self):
        from sap_ms_betrusted import build_nilist_ip_reply
        reply = build_nilist_ip_reply("sapsjj_S4H_00", b"\x00" * 8,
                                       toname="twtestenv1_TWT_00",
                                       attacker_ip="192.168.2.192",
                                       our_hostname="sapsjj")
        # Only the attacker_ip record carries our hostname; loopback
        # records keep their literal 127-0-0-N form.
        assert b"sapsjj" in reply
        assert b"127-0-0-1" in reply

    def test_hostname_label_extraction_primary(self):
        """`_hostname_label` takes `<host>_<SID>_<NN>` and returns `<host>`."""
        from sap_ms_betrusted import _hostname_label
        assert _hostname_label("sapsjj_TWT_00") == "sapsjj"
        assert _hostname_label("laptop-joris_S4H_01") == "laptop-joris"

    def test_hostname_label_extraction_fallback(self):
        """For IP-dash fallback name, returns the dash-form IP — not
        DNS-useful but operator-identifiable."""
        from sap_ms_betrusted import _hostname_label
        assert _hostname_label("192-168-2-192_TWT_00_abcd") == "192-168-2-192"

    def test_hostname_label_extraction_empty(self):
        from sap_ms_betrusted import _hostname_label
        assert _hostname_label("") == ""


class TestOperatorNoteAndOPSEC:
    """The target-side DNS note fires unconditionally (per PR #407
    original scope) AND now also prints an OPSEC callout warning the
    operator that the registered hostname persists in target-side
    logs (adversarial-review finding)."""

    def test_opsec_note_names_persistent_artifacts(self):
        """Operators must see that the hostname they register now
        becomes a persistent row in SMMS / SM20 / SM21 / Security
        Audit — they can't just tail-delete it."""
        assert "OPSEC" in SRC
        assert "persists" in SRC
        # Name the specific log locations so operators know what to
        # expect on a target-admin's review.
        assert "server_long_list" in SRC or "SMMS" in SRC
        assert "SM21" in SRC or "Security Audit" in SRC

    def test_opsec_note_names_the_override_knob(self):
        """The OPSEC note must tell the operator HOW to pick a
        deniable hostname — otherwise the warning is untrue to the
        operator who doesn't know `our_hostname=` exists."""
        assert "our_hostname" in SRC
        assert "deniable" in SRC or "betrusted_our_hostname" in SRC


class TestBetrustedSignaturePlumbing:
    """The `our_hostname` override must be reachable from every public
    caller — the internal `_derive_appserver_name` knob alone is a
    private API that only tests can exercise.  Pins that `betrusted()`,
    `try_betrusted_chain()`, and `create_user_betrusted_chain()` all
    accept the kwarg and thread it down."""

    def test_betrusted_signature_accepts_our_hostname(self):
        import inspect
        from sap_ms_betrusted import betrusted
        sig = inspect.signature(betrusted)
        assert "our_hostname" in sig.parameters

    def test_try_betrusted_chain_signature_accepts_our_hostname(self):
        # Circular import workaround (per
        # [[gw_sapxpg_p3_isolated_caller_flake]]): import sapmap_exploit
        # first so sap_betrusted_chain's top-level `from sapmap_exploit`
        # resolves before we import from sap_betrusted_chain ourselves.
        import inspect
        import sapmap_exploit  # noqa: F401
        from sap_betrusted_chain import try_betrusted_chain
        sig = inspect.signature(try_betrusted_chain)
        assert "our_hostname" in sig.parameters

    def test_create_user_betrusted_chain_signature_accepts_our_hostname(self):
        import inspect
        import sapmap_exploit  # noqa: F401
        from sap_betrusted_chain import create_user_betrusted_chain
        sig = inspect.signature(create_user_betrusted_chain)
        assert "our_hostname" in sig.parameters

    def test_node_carries_persisted_hostname_override(self):
        """Operator sets a per-node hostname via the GUI → stored on
        SAPNode.betrusted_our_hostname → read by try_betrusted_chain."""
        from sapmap_models import SAPNode
        n = SAPNode(sid="TWT", ip="192.168.2.60",
                    betrusted_our_hostname="pivot-box01")
        assert n.betrusted_our_hostname == "pivot-box01"
        # Round-trips through to_dict / from_dict.
        d = n.to_dict()
        assert d["betrusted_our_hostname"] == "pivot-box01"
        n2 = SAPNode.from_dict(d)
        assert n2.betrusted_our_hostname == "pivot-box01"


class TestServerListCollisionProbe:
    """Phase A probes the MS server list for a collision with the
    hostname-first candidate we would register under, so the
    collision-fallback inside `_derive_appserver_name` fires in
    production (not just tests).  Source-level pins only — the probe
    calls `probe_ms_server_list` which needs a live MS socket."""

    def test_phase_a_calls_probe_ms_server_list(self):
        """The function must make a call to probe_ms_server_list with
        a needle computed from the sanitised hostname + SID + NN."""
        # The call lives in betrusted()'s Phase A — the code reads:
        #   probe_res = probe_ms_server_list(
        #       host, port, needle=needle, timeout=timeout)
        assert "probe_ms_server_list(" in SRC

    def test_phase_a_forwards_existing_names_to_derive(self):
        """The Phase A probe result must be passed to
        `_derive_appserver_name` as existing_names."""
        # Look for the pattern where the probe result populates
        # `existing` and that list is threaded into the derive call.
        assert re.search(r"existing_names\s*=\s*existing", SRC) is not None

    def test_rebuild_forwards_our_hostname(self):
        """The IP-swap rebuild path at line ~1870 (PR #407) must pass
        our_hostname so a caller-supplied override isn't silently
        dropped on the swap."""
        # The rebuild call uses `our_hostname=our_hostname` just before
        # the "Rebuilt auto-generated server" log line.
        rebuild_block = re.search(
            r"our_hostname=our_hostname\b[^)]*\)[^\"]*\"\[\*\]\s*Rebuilt auto-generated server",
            SRC, re.DOTALL)
        assert rebuild_block is not None, (
            "Rebuild site at the IP-correction swap doesn't forward "
            "our_hostname — a caller override would be silently dropped "
            "on VPN / Docker-bridge / multi-route setups")
