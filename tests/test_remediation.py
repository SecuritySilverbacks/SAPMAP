"""Tests for the modules.core.sapmap_remediation catalog + Finding /
emit_finding wiring."""
import json

import sapmap_attack
import sapmap_findings
import sapmap_remediation as rm
from sapmap_models import Finding, SAPMAPState, SAPNode, Severity


# ---------------------------------------------------------------------------
# Catalog integrity
# ---------------------------------------------------------------------------

def test_catalog_is_non_empty():
    assert len(rm.CATALOG) >= 15


def test_every_entry_has_summary_and_refs():
    """Every catalog entry must carry a one-line summary and at least
    one external reference — otherwise the report just says 'fix it'
    with no action."""
    bare = []
    for key, r in rm.CATALOG.items():
        if not r.fix_summary:
            bare.append((key, "no fix_summary"))
        if not r.refs:
            bare.append((key, "no refs"))
    assert not bare, f"catalog entries missing required fields: {bare}"


def test_every_capability_in_attack_map_has_remediation_or_explicit_exemption():
    """Either every capability key in sapmap_attack.CAPABILITY_MAP has a
    matching catalog entry, OR the key appears on the exemption list
    (info-only events with no security fix needed).  Keeps the two
    catalogs from drifting apart silently."""
    exempt = {
        # Info-only reconnaissance — observed by SAPMAP, no operator fix
        "recon.fast_scan", "recon.deep_scan", "recon.system_info",
        "recon.diag_scrape", "recon.sapcontrol_query",
        "recon.client_enum", "recon.user_enum",
        "recon.wd_fingerprint", "recon.wd_backends",
        "recon.scc_fingerprint", "recon.scc_relay",
        "recon.btp_subaccount_enum",
        # SAP Host Agent discovery (#91) — info-only fingerprinting of the
        # host-level management service, same class as recon.scc_fingerprint.
        # The real fix lives on exploit.hostagent_osexec (catalogued).
        "recon.hostagent_fingerprint",
        # WebSocket RFC endpoint detection (#305) — transport-posture
        # fact (RFC is reachable over HTTPS infrastructure at /sap/bc/rfc)
        # rather than a vulnerability.  SAP designed wsRFC as a standard
        # feature; there is no "fix" for its presence.  Operators choose
        # whether to expose it via SICF activation + UCON allow-listing;
        # SAPMAP's role is to make reachability visible, not to recommend
        # disabling a supported transport.
        "recon.wsrfc_endpoint_check",
        # RFC_SYSTEM_INFO leak — pre-auth info-disclosure that SAP
        # accepts by design (SAP Note 927637 clarifies).  Awareness only.
        "recon.rfc_system_info_leak",
        # USREXTID / OA2C enumeration — read-only auth-table reads that
        # only work AFTER foothold.  The parent user-creation /
        # credential-access findings carry the actual fix.
        "recon.usrextid_read", "recon.oa2c_read",
        # WD backend-table read via authenticated WD admin — the WD
        # default-creds catalog entry already prescribes rotating the
        # WD admin password; no separate fix needed.
        "data.wd_backend_table_read",
        # SAProuter tunnel scan via NI_ROUTE — network-side discovery,
        # the fix is the standard SAProuter ACL hardening covered by
        # the existing saprouter-info catalog entry.
        "recon.saprouter_route_enum",
        # SNC posture check — passive read-only observation.  The
        # remediation (enable SNC + enforce) is a landscape-level
        # policy call, not a per-finding action.
        "recon.snc_posture",
        # Default-credential brute-force sweep against the ABAP kernel
        # — remediation for a HIT is "rotate the credentials" which
        # is already carried by creds.default_probe.  This key exists
        # to surface the SWEEP itself on the ATT&CK grid, not to
        # duplicate the vendor-fix guidance.
        "recon.brute_force_default",
        # Purple-mode telemetry readback (issue #69) — operator-side
        # defender-telemetry capture (expected SAL event classes,
        # USR02.LOCNT deltas, SIEM-correlation strings).  Not a
        # target vulnerability; the sprayed-credential HIT itself
        # carries the real fix (creds.password_spray).
        "creds.password_spray_purple_telemetry",
        # PSE export via LPE / ticket-forge chain — the fix (rotate
        # SAPSYS.pse + refresh STRUSTSSO2 trust) is covered by the
        # ticket-forgery remediation the parent key carries.
        "data.pse_export",
        # Bulk ticket fanout — same remediation as single-ticket
        # replay (already exempt): rotate SAPSYS.pse.
        "lateral.ticket_propagate_all",
        # Mid-chain post-foothold capabilities; their parent persist/
        # lateral entry carries the operator fix.
        "exploit.sapxpg",
        "privesc.bapi_profiles", "privesc.webgui_rsbdcos0",
        "lateral.sapmap_user", "lateral.mysapsso2_replay",
        "lateral.sxpg_exec", "lateral.wd_pivot",
        "lateral.saprouter_tunnel", "lateral.scc_tunnel_impersonate",
        "lateral.internal_ip_spoof",
        # Cert-proxied HTTP lateral — post-foothold; fix is at the
        # STRUST + destination-config layer, covered by the SCC keystore
        # rotation catalog entry.
        "lateral.btp_cert_proxy", "lateral.cert_proxy_open",
        # LPE peditcow — same Linux-kernel-cred class as lpe.copyfail;
        # its parent catalog entry is the "keep kernel + libc patched"
        # advice already carried by copyfail/dirtyfrag.
        "lpe.peditcow",
        # WD icmauth extraction — remediation is "rotate WD admin
        # creds + rotate icmauth.txt", same shape as the WD default
        # creds entry; keep info-only until the WD catalog grows.
        "creds.wd_icmauth",
        # RanSAPware — operator-side impact demo, not a target
        # vulnerability with a vendor fix.  Awareness only.
        "ransapware.encrypt", "ransapware.decrypt",
        # Tier 3 evasion — operator-side OPSEC, no target fix.
        "evasion.death_star", "evasion.rsau_disable",
        # UCON toggle (issue #27) — operator-side OPSEC (temporarily
        # disable the UCON allowlist to execute payload FMs, then
        # restore).  Same shape as evasion.rsau_disable: no fix on
        # the TARGET, defender's job is to detect the flip in SAL /
        # SM21.  Read-only UCON probe is awareness-only.
        "evasion.ucon_disable", "recon.ucon_status",
        # Persistence sub-actions covered by persist.create_user etc.
        "persist.sap_all_assign", "persist.ssh_key_plant",
        "persist.web_shell",
        # Cred-access modes covered by creds.abap_secstore / scc_keystore
        "creds.java_secstore", "creds.btp_destinations",
        "creds.scc_users_xml", "creds.oa2c_secrets",
        "creds.ssh_private_key",
        # SSH lateral movement — awareness-only, no vendor fix
        "lateral.ssh_key_reuse",
        # Collection — operator's own loot, not a target finding
        "data.read_table", "data.capability_analyse",
        "data.scc_users_dump", "data.scc_users_dump_via_lpe",
        "data.loot_stage",
        # DBCON direct-DB pivot (issue #21) — post-foothold; the
        # remediation (rotate the DBCON password, review who can
        # read RSECTAB) is landscape-policy not per-finding.
        "lateral.dbcon_direct", "data.dbcon_dump",
        # DBCON reconnaissance / enumeration / peek — same landscape
        # remediation as the parent lateral.dbcon_direct (rotate the
        # DBCON credential + tighten RSECTAB reads).  These keys
        # exist so the ATT&CK grid surfaces each discrete DBCON
        # action, not to duplicate vendor-fix guidance.
        "recon.dbcon_resolve", "recon.dbcon_probe",
        "recon.dbcon_hana_sweep", "recon.dbcon_enumerate",
        "recon.dbcon_describe",
        "data.dbcon_peek", "data.dbcon_custom_sql",
        "creds.dbcon_usr02_dump", "creds.dbcon_auth_dump",
        # CTS/TMS pivot (Bundle 1) — post-foothold reconnaissance
        # and cross-system logon.  The remediation (rotate TMSADM
        # password + tighten RSECTAB read auth + audit S_TRANSPRT
        # assignments) is landscape-policy not per-finding.  When
        # Bundle 2 (write primitives) ships, persist.transport_inject
        # will keep the same exemption note because the fix is still
        # policy-shape.
        "recon.tms_domain", "lateral.tmsadm_rfc",
        "recon.tms_buffer", "data.tms_transport_history",
        # File browser (Issue #37) — post-exploitation ops that
        # use whichever OS-exec channel is already available (GW
        # SAPXPG, SXPG, CVE-2025-31324, etc.).  Remediation is
        # always "fix the underlying channel" which is already
        # covered by lateral.gw_xpg / lateral.cve_2025_31324 / etc.
        "data.fs_list", "data.fs_download", "data.fs_upload",
        # Logon-banner scan action (Issue #68) — passive DIAG read.
        # No vendor fix: this is the scanner itself, not a target
        # vulnerability.  Real security findings land as the paired
        # creds.diag_login_screen_leak / data.diag_login_screen_leak
        # capabilities, both of which DO have catalog entries.
        "recon.logon_banner_scan",
        # Issue #21 PR 3 — one-shot Microsoft Graph /me validator fired
        # by the operator to confirm a recovered /GRAPH/ bearer still
        # works.  Not a vulnerability itself (the vulnerability is
        # creds.graph_token which HAS a catalog entry).  Mapped to
        # T1087.004 (Cloud Account Discovery) because that's what the
        # /me call enumerates.
        "recon.graph_me_probe",
        # Issue #21 PR 4 — opt-in outbound WSDL + Basic-auth-confirm
        # probe for /SOAP RUNTIME/ consumer-proxy credentials.  Not
        # a vulnerability itself — the vulnerability is
        # creds.soap_consumer which HAS a catalog entry.
        "recon.soap_consumer_probe",
        # Issue #376 — resolve the live SOAP consumer-proxy endpoints
        # from SOA Manager runtime config.  Info-only discovery of the
        # external hosts/URLs the ABAP kernel calls OUT to; not a
        # vulnerability itself (the vulnerability is creds.soap_consumer,
        # which HAS a catalog entry).
        "discovery.soap_url_resolve",
    }
    missing = []
    for cap in sapmap_attack.CAPABILITY_MAP:
        if cap in rm.CATALOG or cap in exempt:
            continue
        missing.append(cap)
    assert not missing, (
        f"capability keys missing from BOTH remediation catalog AND "
        f"exemption list: {missing}.  Either add an entry to "
        f"sapmap_remediation.CATALOG or extend the exemption list with "
        f"a comment explaining why it's info-only.")


def test_severity_if_delayed_is_a_known_label():
    for key, r in rm.CATALOG.items():
        assert r.severity_if_delayed in ("CRITICAL", "HIGH", "MEDIUM", "LOW",
                                          "INFO"), (
            f"{key}: severity_if_delayed={r.severity_if_delayed!r}")


def test_effort_minutes_is_positive():
    for key, r in rm.CATALOG.items():
        assert r.effort_minutes > 0, f"{key} has zero effort_minutes"


def test_refs_are_well_formed_pairs():
    for key, r in rm.CATALOG.items():
        for ref in r.refs:
            assert isinstance(ref, tuple) and len(ref) == 2, \
                f"{key}: malformed ref {ref!r}"
            label, url = ref
            assert label and url
            assert url.startswith(("https://", "http://")), \
                f"{key}: ref url not http(s): {url}"


def test_round_trip_to_dict():
    r = rm.lookup("exploit.10kblaze")
    d = r.to_dict()
    s = json.dumps(d)            # must be JSON-clean
    revived = rm.Remediation.from_dict(json.loads(s))
    assert revived.fix_summary == r.fix_summary
    assert len(revived.fix_steps) == len(r.fix_steps)
    assert len(revived.refs) == len(r.refs)


# ---------------------------------------------------------------------------
# Wiring through emit_finding + bus mirror
# ---------------------------------------------------------------------------

def test_emit_finding_attaches_catalog_remediation():
    sapmap_findings.clear()
    rec = sapmap_findings.emit_finding(
        "CRITICAL", "S4H", "GW vuln test",
        attack_capability="exploit.10kblaze")
    assert rec is not None
    assert isinstance(rec["remediation"], dict)
    assert rec["remediation"]["fix_summary"]


def test_emit_finding_no_capability_leaves_remediation_empty():
    sapmap_findings.clear()
    rec = sapmap_findings.emit_finding(
        "CRITICAL", "S4H", "Unrelated event")
    assert rec is not None
    assert rec["remediation"] == {}


def test_bus_mirror_persists_structured_remediation():
    state = SAPMAPState()
    state.add_node(SAPNode(sid="S4H", ip="10.0.0.1"))
    sapmap_findings.attach_state(state)
    sapmap_findings.clear()

    sapmap_findings.emit_finding(
        "CRITICAL", "S4H", "ICMAD smuggle confirmed",
        attack_capability="exploit.cve_2022_22536")

    node = state.get_node("S4H")
    assert len(node.findings) == 1
    rem = node.findings[0].remediation
    assert isinstance(rem, dict)
    assert rem.get("fix_summary")
    assert any("3123396" in r[1] for r in rem.get("refs", []))
    sapmap_findings.attach_state(None)


def test_finding_dataclass_accepts_dict_remediation():
    rem = rm.lookup("creds.user_password_hash").to_dict()
    f = Finding(name="x", severity=Severity.CRITICAL, remediation=rem)
    d = f.to_dict()
    assert isinstance(d["remediation"], dict)
    revived = Finding.from_dict(d)
    assert isinstance(revived.remediation, dict)
    assert revived.remediation["fix_summary"]


def test_finding_dataclass_still_accepts_legacy_string():
    """Backward compatibility — every .sapmap state file we shipped
    pre-this-feature has remediation as a plain string."""
    f = Finding(name="x", severity=Severity.HIGH,
                 remediation="legacy plain string remediation")
    d = f.to_dict()
    assert d["remediation"] == "legacy plain string remediation"
    revived = Finding.from_dict(d)
    assert revived.remediation == "legacy plain string remediation"


# ---------------------------------------------------------------------------
# Issue #311 — remediation catalogue parameter values must match the
# SAP Notes they belong to.  Two defects reported by cyberacrobat:
#   1. gw/reg_no_conn_info was recommended as `= 1`; per SAP Note
#      1444282 the parameter is a bitmask and `255` activates every
#      fix (kernel 7.4x+ ignores unused bits but `1` still leaves two
#      operator-settable fixes OFF — SAP Notes 2123405 / 2269642).
#   2. The dpmon virtual-SAP* mitigation named a non-existent
#      parameter `rdisp/vserver/dpmon_sap_star`.  The real switch is
#      `login/create_virtual_user_sapstar = 0` from SAP Note 3633474
#      (delivered with kernel 7.93 patch 321 / 9.16 patch 60).
# ---------------------------------------------------------------------------


def _ref_labels(entry):
    """Flatten a Remediation entry's refs into a list of labels for
    substring assertion."""
    return [label for (label, _url) in entry.refs]


def test_issue_311_gw_reg_no_conn_info_recommends_255_not_1():
    """gw/reg_no_conn_info is a bitmask per SAP Note 1444282 — 255
    activates every fix the note introduces.  Setting `= 1` only
    activates the first bit and on kernel 7.4x+ leaves two of the
    three operator-settable fixes OFF.  Issue #311 pin."""
    entry = rm.CATALOG["exploit.10kblaze"]
    joined = " ".join(entry.fix_steps)
    assert "gw/reg_no_conn_info = 255" in joined, (
        "exploit.10kblaze fix_steps must recommend "
        "gw/reg_no_conn_info = 255 (bitmask-all-fixes per SAP Note "
        "1444282), not = 1 which leaves fixes off.  Issue #311.")
    # And must NOT recommend the broken `= 1` value anymore
    assert "gw/reg_no_conn_info = 1," not in joined, (
        "exploit.10kblaze still contains the stale "
        "gw/reg_no_conn_info = 1 recommendation — issue #311 regression.")


def test_issue_311_gw_entry_cites_kernel74x_bitmask_notes():
    """The entry's refs must include SAP Notes 2123405 and 2269642
    now that the fix_steps text cites them for the kernel 7.4x+
    operator-settable bits."""
    entry = rm.CATALOG["exploit.10kblaze"]
    labels = _ref_labels(entry)
    joined = " ".join(labels)
    assert "1444282" in joined, "SAP Note 1444282 must be referenced"
    assert "2123405" in joined, (
        "SAP Note 2123405 (kernel 7.4x gw/reg_no_conn_info bits) must "
        "be referenced — fix_steps cites it.  Issue #311.")
    assert "2269642" in joined, (
        "SAP Note 2269642 (kernel 7.4x gw/reg_no_conn_info bits) must "
        "be referenced — fix_steps cites it.  Issue #311.")


def test_issue_311_dpmon_sap_star_uses_real_profile_parameter():
    """privesc.dpmon_sap_star's disable switch is
    `login/create_virtual_user_sapstar = 0` (SAP Note 3633474).  The
    old recommendation `rdisp/vserver/dpmon_sap_star = 0` named a
    parameter that does not exist in any SAP Note.  Issue #311 pin."""
    entry = rm.CATALOG["privesc.dpmon_sap_star"]
    joined = " ".join(entry.fix_steps + entry.verification)
    assert "login/create_virtual_user_sapstar = 0" in joined, (
        "privesc.dpmon_sap_star must recommend "
        "login/create_virtual_user_sapstar = 0 (SAP Note 3633474); "
        "issue #311.")
    assert "rdisp/vserver/dpmon_sap_star" not in joined, (
        "privesc.dpmon_sap_star still recommends the non-existent "
        "parameter rdisp/vserver/dpmon_sap_star — issue #311 "
        "regression.")


def test_issue_311_dpmon_entry_cites_sap_note_3633474():
    """SAP Note 3633474 (which defines the disable switch) must be
    referenced in the entry's refs — not only 3303172 (which only
    describes HOW the feature is activated, not the disable path)."""
    entry = rm.CATALOG["privesc.dpmon_sap_star"]
    joined = " ".join(_ref_labels(entry))
    assert "3633474" in joined, (
        "privesc.dpmon_sap_star refs must include SAP Note 3633474 "
        "— that is the note that defines the "
        "login/create_virtual_user_sapstar parameter.  Issue #311.")
    # 3303172 still relevant (describes the feature) — don't remove it
    assert "3303172" in joined, (
        "SAP Note 3303172 (feature description) should remain in "
        "the refs alongside 3633474 (disable switch).")


def test_issue_311_dpmon_entry_warns_about_kernel_patch_prerequisite():
    """The login/create_virtual_user_sapstar parameter is delivered
    with kernel 7.93 patch 321 / 9.16 patch 60; older patch levels
    silently ignore it.  The entry must warn operators about this."""
    entry = rm.CATALOG["privesc.dpmon_sap_star"]
    joined = " ".join(entry.fix_steps + entry.verification)
    assert "7.93" in joined and "321" in joined, (
        "dpmon entry must cite kernel 7.93 patch 321 prerequisite "
        "for login/create_virtual_user_sapstar; issue #311.")
    assert "9.16" in joined and "60" in joined, (
        "dpmon entry must cite kernel 9.16 patch 60 prerequisite; "
        "issue #311.")
