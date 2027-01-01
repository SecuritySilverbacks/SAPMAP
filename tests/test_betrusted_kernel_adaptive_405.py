"""Issue #405 follow-up — thread kernel-adaptive dp_version/kernel_new and
MS_SET_PROPERTY release/patchno from ``node.kernel`` / ``node.kernel_patch``
into the betrusted chain, and surface a WARN line when the patience gate
has to fall back to the 120 s slow path because ``node.kernel`` is empty.

Pre-#405, ``_run_betrusted()`` at ``sap_betrusted_chain.py`` called
``_betrusted()`` with neither ``dp_version`` nor ``kernel_new``, so every
target got the 7.42-7.45 defaults regardless of fingerprint — and
``MS_SET_PROPERTY`` was hardcoded to release="793", patchno=300,
platform=390, visible to any MS-side release-compatibility check.  This
file pins the three moves forward:

  1. ``_kernel_to_dp_profile`` maps the kernel string the scanner captured
     to ``(dp_version, kernel_new)`` — 720 → (11, False); 742/745 →
     (13, True); 749+ → (14, True); empty / unparseable → (13, True)
     so callers that don't yet populate ``node.kernel`` keep today's
     behaviour.
  2. ``betrusted()`` accepts new ``release`` / ``patchno`` / ``platform``
     kwargs, defaulting to the pre-#405 hardcoded values, and passes
     them through to ``pkt_set_property_release``.
  3. The chain's 120 s patience-gate branch emits a WARN line when it
     takes that branch because ``node.kernel`` is empty, so operators
     can see whether they're paying the extra 100 s for a genuinely
     pre-2808158 target or just a scanner that didn't fingerprint the
     kernel.

Tests are a mix of behavioural (importable helpers / signatures) and
source-level grep pins (operator-visible strings, threading into
``_betrusted()``), following the project convention established by
``test_betrusted_hostname_warning.py``.
"""
from __future__ import annotations

import inspect
import pathlib
import re

import modules  # noqa: F401 — registers package paths

# sap_betrusted_chain imports check_gw_vulnerable from sapmap_exploit at
# module level, and sapmap_exploit re-exports symbols from
# sap_betrusted_chain at the bottom of its own file.  If a test imports
# sap_betrusted_chain FIRST (as any _kernel_to_dp_profile test does), the
# partially-loaded module can't satisfy sapmap_exploit's re-export, and
# the test fails with "cannot import name _get_local_ip_towards ... due
# to a circular import".  Priming sapmap_exploit here breaks the cycle
# — its own module-level imports of sap_betrusted_chain happen inside
# lazy function bodies, so the first import resolves cleanly.  See
# memory gw_sapxpg_p3_isolated_caller_flake.md for the long version.
import sapmap_exploit  # noqa: F401 — must precede sap_betrusted_chain imports


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CHAIN_SRC = (REPO_ROOT / "modules" / "exploitation"
             / "sap_betrusted_chain.py").read_text(encoding="utf-8")
MS_SRC = (REPO_ROOT / "modules" / "exploitation"
          / "sap_ms_betrusted.py").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Helper: _kernel_to_dp_profile mapping
# ---------------------------------------------------------------------------

def test_kernel_to_dp_profile_legacy_720():
    from sap_betrusted_chain import _kernel_to_dp_profile
    # Legacy kernels use the 98-B NILIST record (kernel_new=False) and the
    # older DP blob layout (dp_version=11).
    assert _kernel_to_dp_profile("720") == (11, False)
    assert _kernel_to_dp_profile("710") == (11, False)
    assert _kernel_to_dp_profile("700") == (11, False)


def test_kernel_to_dp_profile_mid_742_745():
    from sap_betrusted_chain import _kernel_to_dp_profile
    # The 7.42 / 7.45 band keeps today's defaults.
    assert _kernel_to_dp_profile("742") == (13, True)
    assert _kernel_to_dp_profile("745") == (13, True)
    assert _kernel_to_dp_profile("748") == (13, True)


def test_kernel_to_dp_profile_modern_749_plus():
    from sap_betrusted_chain import _kernel_to_dp_profile
    # Post-SAP-Note-2808158 era uses DP blob version 14.
    assert _kernel_to_dp_profile("749") == (14, True)
    assert _kernel_to_dp_profile("753") == (14, True)
    assert _kernel_to_dp_profile("793") == (14, True)
    assert _kernel_to_dp_profile("916") == (14, True)


def test_kernel_to_dp_profile_empty_or_garbage_falls_back():
    from sap_betrusted_chain import _kernel_to_dp_profile
    # Fall back to today's safe defaults when the scanner didn't
    # capture a kernel.  Crucial for backwards compatibility with
    # older .sapmap state files.
    assert _kernel_to_dp_profile("") == (13, True)
    assert _kernel_to_dp_profile(None) == (13, True)
    assert _kernel_to_dp_profile("   ") == (13, True)
    assert _kernel_to_dp_profile("not-a-number") == (13, True)
    assert _kernel_to_dp_profile("0") == (13, True)


# ---------------------------------------------------------------------------
# betrusted() signature — release / patchno / platform kwargs
# ---------------------------------------------------------------------------

def test_betrusted_accepts_release_patchno_platform_kwargs():
    from sap_ms_betrusted import betrusted
    sig = inspect.signature(betrusted)
    # New kwargs exist with the pre-#405 hardcoded values as defaults so
    # an operator running an older caller (script verb, MCP tool, test)
    # keeps today's behaviour with no code change.
    assert "release" in sig.parameters
    assert sig.parameters["release"].default == "793"
    assert "patchno" in sig.parameters
    assert sig.parameters["patchno"].default == 300
    assert "platform" in sig.parameters
    assert sig.parameters["platform"].default == 390


def test_betrusted_still_accepts_dp_version_kernel_new():
    from sap_ms_betrusted import betrusted
    sig = inspect.signature(betrusted)
    # Pre-existing kwargs must stay around — #405 only ADDS kwargs, it
    # does not remove any.
    assert "dp_version" in sig.parameters
    assert "kernel_new" in sig.parameters


# ---------------------------------------------------------------------------
# Chain threads the new kwargs into _betrusted() — source-level pin
# ---------------------------------------------------------------------------

def test_chain_passes_dp_version_and_kernel_new_from_fingerprint():
    # The _run_betrusted inner call MUST forward the per-target
    # dp_version/kernel_new derived from node.kernel.  This was the
    # core G1 regression risk: the chain silently using the old defaults.
    m = re.search(
        r"betrusted_result\s*=\s*_betrusted\((?P<args>.*?)\)",
        CHAIN_SRC, re.DOTALL)
    assert m, "could not find the _betrusted() call in the chain"
    call = m.group("args")
    assert "dp_version=_target_dp_version" in call, (
        "chain does not forward dp_version from the fingerprint — G1 "
        "regression.  See issue #405."
    )
    assert "kernel_new=_target_kernel_new" in call, (
        "chain does not forward kernel_new from the fingerprint — G1 "
        "regression.  See issue #405."
    )


def test_chain_passes_release_and_patchno_from_fingerprint():
    # G2 — the chain MUST forward node.kernel / node.kernel_patch into
    # MS_SET_PROPERTY through betrusted()'s new release/patchno kwargs.
    m = re.search(
        r"betrusted_result\s*=\s*_betrusted\((?P<args>.*?)\)",
        CHAIN_SRC, re.DOTALL)
    assert m, "could not find the _betrusted() call in the chain"
    call = m.group("args")
    assert "release=_target_release" in call
    assert "patchno=_target_patchno" in call


def test_chain_derives_target_profile_from_node_kernel():
    # The target profile variables must come from the fingerprint, not
    # from a literal.  A regression that hard-codes these to 793 / 300
    # would let the signature test above pass while silently breaking
    # the kernel-adaptive behaviour on the wire.
    assert "_kernel_to_dp_profile(" in CHAIN_SRC
    assert "getattr(node, \"kernel\", \"\")" in CHAIN_SRC
    assert "getattr(node, \"kernel_patch\", \"\")" in CHAIN_SRC


def test_chain_logs_the_adapted_profile():
    # Operators need to see what the chain chose on the wire —
    # otherwise a wrong map entry is invisible until the exploit fails.
    assert "betrusted adapting to fingerprint" in CHAIN_SRC


# ---------------------------------------------------------------------------
# G2 — MS_SET_PROPERTY uses the kwargs, not the hardcoded literals
# ---------------------------------------------------------------------------

def test_ms_set_property_uses_kwargs_not_literals():
    # Before #405 the call was:
    #   pkt_set_property_release(our_name, key, release="793",
    #       patchno=300, platform=390)
    # After #405 it MUST read the kwargs threaded in from the chain:
    #   pkt_set_property_release(our_name, key, release=release,
    #       patchno=patchno, platform=platform)
    assert re.search(
        r"pkt_set_property_release\(\s*our_name,\s*key,\s*"
        r"release=release,\s*patchno=patchno,\s*platform=platform\s*\)",
        MS_SRC,
    ), (
        "MS_SET_PROPERTY still uses hardcoded release/patchno/platform "
        "literals — G2 regression.  See issue #405."
    )


def test_ms_set_property_log_line_reflects_params():
    # Operators need to see which release/patchno/platform went on the
    # wire — helpful when a target rejects the registration and we need
    # to know whether we advertised the wrong kernel era.
    assert "release={release!r}" in MS_SRC
    assert "patchno={patchno}" in MS_SRC
    assert "platform={platform}" in MS_SRC


# ---------------------------------------------------------------------------
# G7 — WARN on empty node.kernel in the patience-gate fallback
# ---------------------------------------------------------------------------

def test_patience_gate_warns_when_kernel_empty():
    # The operator-visible line that tells them WHY the 20 s fast path
    # was skipped.  Pin the wording so doc / screenshots don't drift
    # silently.
    assert "node.kernel is empty" in CHAIN_SRC
    assert "120s hardened-reject patience floor" in CHAIN_SRC
    assert "Re-scan the target to populate" in CHAIN_SRC


def test_patience_gate_warn_gated_on_truly_empty_kernel():
    # Only fires on the empty-string path.  A fingerprinted "742" / "745"
    # / "748" kernel (legitimately pre-2808158) is ALSO in the 120 s
    # branch, but that is not a scanner gap — we should NOT WARN in
    # that case.
    m = re.search(
        r"else:\s*\n\s*HARDENED_REJECT_PATIENCE_SECS = 120.*?"
        r"(?=\n\s*poll_exit_reason)",
        CHAIN_SRC, re.DOTALL)
    assert m, "could not isolate the 120s patience-gate else branch"
    branch = m.group(0)
    assert "if not _kernel_raw" in branch, (
        "G7 WARN must be gated on an EMPTY node.kernel, not simply on "
        "the 120s branch being taken."
    )


# ---------------------------------------------------------------------------
# Backwards compatibility — the defaults unchanged
# ---------------------------------------------------------------------------

def test_betrusted_defaults_match_pre_405_behaviour():
    from sap_ms_betrusted import betrusted, DP_VERSION_V13
    sig = inspect.signature(betrusted)
    assert sig.parameters["dp_version"].default == DP_VERSION_V13
    assert sig.parameters["kernel_new"].default is True
    assert sig.parameters["release"].default == "793"
    assert sig.parameters["patchno"].default == 300
    assert sig.parameters["platform"].default == 390
