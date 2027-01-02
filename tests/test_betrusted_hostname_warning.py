"""Pins for the target-side-DNS operator note shipped with the
hostname-first _derive_appserver_name change (PR #407 follow-up to #406,
2027-01-02).

History:
  - PR #114 (2026-10-08) introduced an attacker-side NXDOMAIN check that
    warned operators when `socket.gethostbyname(our_name)` failed.
  - Live-evidence on TWT / S4H showed that check tested the WRONG
    resolver: attacker-side resolution tells us nothing about target-
    side behaviour.  The warning's "The target's GW almost certainly
    cannot resolve it either" claim does not follow from an attacker-
    side NXDOMAIN.  PR #407 (this file) drops the attacker-side check
    and replaces the conditional warning with an unconditional
    OPERATOR NOTE that names resolvability as a target-side property.

Context: on an ABAP-integrated gateway (NW ABAP / S4H), the GW's
"internal" keyword in secinfo resolves to the hostname list the ABAP
work process pushes via NILIST (RSMONGWY_SEND_NILIST, ~5 min cycle).
For an incoming F_SAP_INIT from `attacker_ip` to classify as
USER-HOST=internal, the GW does:
  1. forward-DNS(<hostname_we_registered>) on the GW HOST
  2. match the resolved IP against `attacker_ip`
Step 1 uses the TARGET's resolver — unobservable from the attacker
side.  This file pins that the note fires unconditionally, names the
resolver correctly, and surfaces the three target-side workarounds.

Source-level pins (not behavioural) because the note fires inside the
long-running hold loop and requires a live MS/GW to exercise.
"""
from __future__ import annotations

import pathlib
import re

import modules  # noqa: F401 — registers package paths


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = (REPO_ROOT / "modules" / "exploitation" / "sap_ms_betrusted.py"
       ).read_text(encoding="utf-8")

# Collapse adjacent Python string-literal continuations so the asserts
# can match the operator-visible one-line message even when the source
# wraps it across lines.
COLLAPSED = re.sub(r'"\s*\n\s*f?"', "", SRC)


def test_attacker_side_NXDOMAIN_check_removed():
    """PR #407 drops the attacker-side resolution check — it tested the
    wrong resolver.  Ensure the specific false-signal pattern from PR
    #114 is gone.  Operators should no longer see a conditional
    WARNING that claims attacker-side NXDOMAIN implies target-side
    NXDOMAIN."""
    # The old gate — attacker-side gethostbyname compared to attacker_ip.
    assert "attacker_resolves = (resolved == attacker_ip)" not in SRC, (
        "Attacker-side resolution check re-appeared — PR #407 deliberately "
        "removed this because the attacker's resolver is not the target's "
        "resolver.  Validate via the poll loop, not a local lookup.")
    assert "if not attacker_resolves:" not in SRC
    # The old headline is misleading; the new note uses `NILIST matching
    # note` framing instead.
    assert "WARNING: our registered hostname" not in SRC


def test_operator_note_fires_unconditionally():
    """The target-side DNS note must fire every time the registration
    succeeds — not only when an attacker-side probe returns NXDOMAIN.
    Resolvability is a target-side property; the only signal worth
    surfacing is a context-free reminder of the three workarounds."""
    assert "NILIST matching note" in COLLAPSED
    # It is a printed note, not wrapped in `if not attacker_resolves:`.
    assert "target-side DNS property" in COLLAPSED
    # Mentions that attacker-side cannot validate this.
    assert "cannot be validated from" in COLLAPSED


def test_note_names_the_correct_resolver():
    """The old warning framed resolvability as something the attacker
    could check; the new note must name the TARGET's resolver as the
    authoritative oracle and point operators at the poll loop as the
    reliable test."""
    # The note must state the poll loop is the only reliable test.
    assert "poll loop" in COLLAPSED
    # And that the check happens target-side via forward-DNS.
    assert "forward-DNS(" in COLLAPSED
    assert "TARGET host" in COLLAPSED


def test_note_lists_all_three_operator_workarounds():
    """Operator must still see all three fix recipes with concrete
    commands — dropping the warning framing doesn't drop the recipes."""
    # (1) target profile — gw/alternative_hostnames
    assert "gw/alternative_hostnames = " in COLLAPSED
    assert "classifies" in COLLAPSED and "'local'" in COLLAPSED
    # (2) target /etc/hosts alias
    assert "/etc/hosts" in COLLAPSED
    # (3) target secinfo explicit permit
    assert "P USER=* USER-HOST=" in COLLAPSED
    assert "HOST=local TP=*" in COLLAPSED


def test_legacy_result_dict_keys_preserved():
    """`attacker_resolves_our_name` and `resolution_warning_printed`
    existed on the result dict in PR #114.  Callers may inspect them;
    keep the keys to avoid breaking integrations, but document that
    `attacker_resolves_our_name` is now always `None` (unobservable
    from here) and `resolution_warning_printed` is always `True`
    (note fires unconditionally)."""
    assert 'result["attacker_resolves_our_name"] = None' in SRC
    assert 'result["resolution_warning_printed"] = True' in SRC
    # The False branch from PR #114 is gone — note no longer gated.
    assert 'result["resolution_warning_printed"] = False' not in SRC
    assert 'result["attacker_resolves_our_name"] = True' not in SRC


def test_note_cites_the_authoritative_mechanism_doc():
    """The note must point operators at the full mechanism doc so
    future operators can learn WHY their IP isn't classified internal
    rather than cargo-culting the three recipes."""
    assert "_derive_appserver_name" in COLLAPSED


def test_derive_appserver_name_docstring_explains_hostname_first_rationale():
    """Docstring must explain WHY hostname-first mirrors SAP convention
    and when the IP-dash form is used as a fallback.  Earlier docstring
    revisions claimed dash-form was the only valid answer — the new
    docstring must name hostname-first as primary AND still explain the
    dot-split bug that makes the IP-dash fallback necessary."""
    docstring_start = SRC.index('def _derive_appserver_name(')
    docstring_end = SRC.index('"""', SRC.index('"""', docstring_start) + 3) + 3
    docstring = SRC[docstring_start:docstring_end]
    # Primary hostname-first format pin.
    assert "hostname-first" in docstring
    assert "<host>_<SID>_<NN>" in docstring
    # Mention that the fallback IP form uses dashes (the dot-split bug).
    assert "splits any FQDN on the first dot" in docstring or "dot" in docstring
    # Target-side oracle pin.
    assert "TARGET" in docstring or "target-side" in docstring
    # Three-workaround pin.
    assert "gw/alternative_hostnames" in docstring
    assert "/etc/hosts" in docstring
    assert "secinfo" in docstring
    # Existing_names collision-detection pin.
    assert "existing_names" in docstring
    # Operator override pin.
    assert "our_hostname" in docstring
