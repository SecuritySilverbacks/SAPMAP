#!/usr/bin/env python3
"""
SAPMAP Data Models — Core dataclasses for the SAP Landscape Attack Path Mapper.

Defines SAPNode (system on the map), RFCConnection (link between systems),
CreatedUser (tracking artifact), and SAPMAPState (full session state).
All models support JSON serialization via to_dict()/from_dict().
"""

from __future__ import annotations

import copy
import json
import re as _re
from dataclasses import dataclass, field, fields
from datetime import datetime
from enum import IntEnum
from typing import Any, Optional


_IPV4_RE = _re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _looks_like_ipv4(host: str) -> bool:
    return bool(_IPV4_RE.match(host or ""))


# ---------------------------------------------------------------------------
# Severity (reuse SAPology convention)
# ---------------------------------------------------------------------------

class Severity(IntEnum):
    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1


SEVERITY_COLORS = {
    Severity.CRITICAL: "#e74c3c",
    Severity.HIGH:     "#e67e22",
    Severity.MEDIUM:   "#f1c40f",
    Severity.LOW:      "#3498db",
    Severity.INFO:     "#95a5a6",
}

SEVERITY_LABELS = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH:     "HIGH",
    Severity.MEDIUM:   "MEDIUM",
    Severity.LOW:      "LOW",
    Severity.INFO:     "INFO",
}


# ---------------------------------------------------------------------------
# Finding (lightweight copy from SAPology for standalone use)
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    name: str
    severity: Severity
    description: str = ""
    # ``remediation`` accepts EITHER a legacy plain string (old Finding
    # constructors and old .sapmap files) OR a structured dict matching
    # modules.core.sapmap_remediation.Remediation.to_dict().  Renderers
    # check the type and route to the right layout.
    remediation: object = ""
    detail: str = ""
    # MITRE ATT&CK Enterprise technique IDs ("T1190", "T1078.001").  Names
    # and tactics are looked up at render time via modules.core.sapmap_attack
    # so .sapmap state files stay small and the catalog stays the single
    # source of truth.  Empty list = capability is explicitly un-mapped or
    # the finding pre-dates the mapping addition.
    attack_techniques: list = field(default_factory=list)
    # Compliance-framework IDs ("SOX", "GDPR", "NIS2", "ISO27001", "DORA")
    # mapped to this finding's capability.  Names/URLs/control areas are
    # resolved at render time via modules.core.sapmap_compliance so state
    # files stay small.  Empty list = un-mapped (issue #28).
    compliance_tags: list = field(default_factory=list)

    def to_dict(self) -> dict:
        # Pass dict-shaped remediation through verbatim; coerce anything
        # else to its string form so legacy callers stay JSON-clean.
        rem = self.remediation
        if not isinstance(rem, (dict, str)):
            rem = str(rem) if rem else ""
        if isinstance(rem, dict):
            rem = dict(rem)
        return {
            "name": self.name,
            "severity": int(self.severity),
            "severity_label": SEVERITY_LABELS.get(self.severity, "UNKNOWN"),
            "description": self.description,
            "remediation": rem,
            "detail": self.detail,
            "attack_techniques": list(self.attack_techniques or []),
            "compliance_tags": list(self.compliance_tags or []),
        }

    @classmethod
    def from_dict(cls, d: dict) -> Finding:
        return cls(
            name=d["name"],
            severity=Severity(d["severity"]),
            description=d.get("description", ""),
            remediation=d.get("remediation", ""),
            detail=d.get("detail", ""),
            attack_techniques=list(d.get("attack_techniques", [])),
            compliance_tags=list(d.get("compliance_tags", [])),
        )


# ---------------------------------------------------------------------------
# Instance info (port-level detail for a single SAP instance)
# ---------------------------------------------------------------------------

@dataclass
class InstanceInfo:
    instance_nr: str           # e.g. "00"
    ip: str = ""
    # Issue #246 — the host this instance actually runs on, when it differs
    # from the node-level host.  A single SAPNode can carry instances on
    # DIFFERENT physical hosts (e.g. the Message-Server/ASCS host plus app
    # servers elsewhere); the node-level ip/hostname is only one of them.
    # Producers that know the per-instance host (MS app-server import, the
    # SAPology deep-scan bridge) populate this so the gateway/exploit paths
    # connect to the box that actually owns the port, not node.ip.  Empty
    # when unknown — readers fall back to inst.ip → node.ip → node.hostname.
    hostname: str = ""
    ports: dict = field(default_factory=dict)        # {port_int: "open"/"service_name"}
    services: dict = field(default_factory=dict)      # {service_name: detail}
    info: dict = field(default_factory=dict)           # arbitrary k/v from sapcontrol etc.
    # SAP instance role (#248): the kind of instance this is, in SAP's own
    # vocabulary — "ASCS"/"SCS" (ABAP/Java Central Services), "ERS" (Enqueue
    # Replication), "PAS"/"AAS" (Primary/Additional Application Server), "J"
    # (Java AS), "G" (standalone Gateway), "W" (Web Dispatcher), "HDB" (HANA),
    # "SMDA" (Diagnostics Agent), or "" when unknown.  Derived by
    # SAPNode.recompute_instance_roles(); never hand-set by producers.
    instance_type: str = ""
    # How instance_type was obtained: "name" (from the SAP instance name,
    # authoritative), "inferred" (from the port fingerprint), "" (unknown).
    role_source: str = ""
    # Raw SAP instance name when discovered (e.g. "ASCS01", "DVEBMGS00"),
    # else "".  Preferred over the port fingerprint when present.
    instance_name: str = ""

    def to_dict(self) -> dict:
        return {
            "instance_nr": self.instance_nr,
            "ip": self.ip,
            "hostname": self.hostname,
            "ports": {str(k): v for k, v in self.ports.items()},
            "services": self.services,
            "info": self.info,
            "instance_type": self.instance_type,
            "role_source": self.role_source,
            "instance_name": self.instance_name,
        }

    @classmethod
    def from_dict(cls, d: dict) -> InstanceInfo:
        return cls(
            instance_nr=d["instance_nr"],
            ip=d.get("ip", ""),
            hostname=d.get("hostname", ""),
            ports={int(k): v for k, v in d.get("ports", {}).items()},
            services=d.get("services", {}),
            info=d.get("info", {}),
            instance_type=d.get("instance_type", ""),
            role_source=d.get("role_source", ""),
            instance_name=d.get("instance_name", ""),
        )


# ---------------------------------------------------------------------------
# SAP instance-role derivation (#248)
# ---------------------------------------------------------------------------
#
# SAPMAP maps a host's ports accurately but SAP (and every admin) names each
# instance by its ROLE.  These helpers derive that role from the SAP instance
# name when known, else from the port fingerprint + the node's stack, so the
# map/details/report can show "PAS 00 / ASCS 01" instead of a bare "00, 01".

# Instance-name prefix -> role code.  Order matters: longer / more specific
# prefixes first (DVEBMGS before D, JC before J, SMDA is distinct from SCS).
_INSTANCE_NAME_ROLE_PREFIXES = (
    ("DVEBMGS", "PAS"),   # legacy ABAP central instance (primary app server)
    ("ASCS", "ASCS"),     # ABAP Central Services (Message Server + Enqueue)
    ("SCS", "SCS"),       # Java Central Services
    ("ERS", "ERS"),       # Enqueue Replication Server
    ("SMDA", "SMDA"),     # Solution Manager Diagnostics Agent
    ("HDB", "HDB"),       # SAP HANA database
    ("JC", "J"),          # legacy Java central instance
    ("J", "J"),           # Java application server
    ("W", "W"),           # Web Dispatcher
    ("G", "G"),           # standalone Gateway
    ("D", "PAS"),         # ABAP application server (PAS vs AAS resolved by rank)
)

# Human-readable descriptions for the role codes (for tooltips / reports).
# ASCS/SCS wording spells out the two services they run (Message Server +
# Enqueue) — the standalone-enqueue server shares the central-services
# instance.  No single canonical standalone-enqueue port exists (SAP
# sources split 32NN vs 39NN by version), so we only surface the
# component, not a port; ERS replication is modelled as a separate role.
# Issue #249.
INSTANCE_ROLE_LABELS = {
    "ASCS": "ABAP Central Services (Message Server + Enqueue)",
    "SCS": "Java Central Services (Message Server + Enqueue)",
    "ERS": "Enqueue Replication Server",
    "PAS": "Primary Application Server",
    "AAS": "Additional Application Server",
    "J": "Java Application Server",
    "G": "Standalone Gateway",
    "W": "Web Dispatcher",
    "HDB": "HANA Database",
    "SMDA": "Diagnostics Agent",
}


def _role_from_instance_name(name: str) -> str:
    """Map a SAP instance name (e.g. 'ASCS01', 'DVEBMGS00') to a role code."""
    n = (name or "").strip().upper()
    for prefix, role in _INSTANCE_NAME_ROLE_PREFIXES:
        if n.startswith(prefix):
            return role
    return ""


def _inst_nr_sort_key(instance_nr: str):
    """Numeric sort for 2-digit instance numbers; 'XX'/non-numeric sort last."""
    try:
        return (0, int(instance_nr))
    except (TypeError, ValueError):
        return (1, str(instance_nr))


def _instance_port_role(inst, stype: str) -> str:
    """Infer a role from an instance's open ports + the node's stack.

    Canonical SAP ports (SAP Help "TCP/IP Ports of All SAP Products"):
    dispatcher 32NN, gateway 33NN / SNC 48NN, Message Server 36NN/39NN/81NN,
    ICM 80NN/443NN, HANA SQL 3NN13/3NN15, Java HTTP 5NN00.
    """
    ports = set()
    for p in (inst.ports or {}):
        try:
            ports.add(int(p))
        except (TypeError, ValueError):
            pass
    has_disp = any(3200 <= p <= 3299 for p in ports)
    has_gw = any((3300 <= p <= 3399) or (4800 <= p <= 4899) for p in ports)
    has_ms = any((3600 <= p <= 3699) or (3900 <= p <= 3999)
                 or (8100 <= p <= 8199) for p in ports)
    has_icm = any((8000 <= p <= 8099) or (44300 <= p <= 44399) for p in ports)
    has_hana = any(30000 <= p <= 39999 and (p % 100) in (13, 15) for p in ports)
    has_j2ee = any(50000 <= p <= 59900 and (p - 50000) % 100 == 0 for p in ports)
    is_java = "JAVA" in stype
    if "WEB_DISPATCHER" in stype or "WEBDISP" in stype:
        return "W"
    if "HANA" in stype or has_hana:
        return "HDB"
    # Central Services: Message Server present, but no dispatcher and no ICM.
    # Dual-stack ABAP+JAVA systems carry BOTH ASCS and SCS; port shape is
    # identical for the two, so without the SAP instance name we can't tell
    # which is which — admit ignorance (empty role, GUI falls back to the
    # bare instance number) rather than silently defaulting every dual-stack
    # central-services instance to SCS (#248 adversarial review, finding #2).
    if has_ms and not has_disp and not has_icm:
        is_abap_stack = "ABAP" in stype
        if is_java and is_abap_stack:
            return ""
        return "SCS" if is_java else "ASCS"
    # ABAP application server (a DIAG dispatcher is present).  Whether this is
    # the Primary or an Additional app server is resolved node-wide by rank.
    if has_disp:
        return "PAS"
    # Java application server.
    if is_java and has_j2ee:
        return "J"
    # Standalone gateway: only a gateway port, no dispatcher / Message Server.
    if has_gw and not has_disp and not has_ms:
        return "G"
    return ""


# ---------------------------------------------------------------------------
# Credentials for a system+client
# ---------------------------------------------------------------------------

@dataclass
class Credentials:
    username: str
    password: str
    client: str = "000"
    instance_nr: str = "00"
    verified: bool = False     # True if test connection succeeded
    # Tag distinguishing which auth surface this credential is for.
    # "" = generic SAP RFC/DIAG (default).
    # "wd_admin" = HTTP Basic auth on the WD's /sap/wdisp/admin.
    # "scc"      = SCC's Spring-Security admin login.
    # Allows downstream actions to find the right credential for the
    # right surface without ambiguity (e.g. the WD admin-table puller
    # looks for kind=='wd_admin', not the ABAP DDIC user).
    kind: str = ""
    # Optional alias for instance_nr — historic SAPMAP code uses both
    # `instance_nr` and `instance`; accept either at construction time.
    instance: str = ""

    def __post_init__(self):
        # Reconcile the dual-field thing: if caller passed `instance`,
        # mirror it onto instance_nr.  Keeps to_dict round-trips clean.
        if self.instance and not self.instance_nr:
            self.instance_nr = self.instance
        elif self.instance_nr and not self.instance:
            self.instance = self.instance_nr

    def to_dict(self) -> dict:
        return {
            "username": self.username,
            "password": self.password,
            "client": self.client,
            "instance_nr": self.instance_nr,
            "verified": self.verified,
            "kind": self.kind,
        }

    @classmethod
    def from_dict(cls, d: dict) -> Credentials:
        # Drop any unknown keys so the dataclass __init__ doesn't choke
        # on legacy / future fields.
        known = {"username", "password", "client", "instance_nr",
                  "verified", "kind"}
        return cls(**{k: v for k, v in d.items() if k in known})


# ---------------------------------------------------------------------------
# Created user tracking
# ---------------------------------------------------------------------------

@dataclass
class CreatedUser:
    username: str
    sid: str
    client: str
    hostname: str
    ip: str
    instance_nr: str
    method: str               # "gw_exploit", "bapi_create", "provided"
    password: str = ""
    created_at: str = ""

    def __post_init__(self):
        if not self.created_at:
            self.created_at = datetime.now().isoformat()

    def to_dict(self) -> dict:
        return {
            "username": self.username,
            "sid": self.sid,
            "client": self.client,
            "hostname": self.hostname,
            "ip": self.ip,
            "instance_nr": self.instance_nr,
            "method": self.method,
            "password": self.password,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, d: dict) -> CreatedUser:
        return cls(**d)


# ---------------------------------------------------------------------------
# ForgedTicket — a forged MYSAPSSO2 logon ticket
# ---------------------------------------------------------------------------
#
# Captures the output of the MYSAPSSO2 ticket-forgery chain
# (sap_mysapsso2.forge_ticket) plus enough provenance to:
#   - re-use the ticket against any STRUSTSSO2-trusted receiver
#   - track which receivers have actually been propagated to
#   - decide when the ticket has expired and can be discarded
#   - audit the source PSE that signed it
#
# Stored on `SAPNode.forged_tickets` (issuer side) and mirrored
# into `SAPMAPState.forged_tickets` (global list) so the UI can
# enumerate all live forgeries irrespective of which node they
# came from.  Mirrors the `CreatedUser` two-tier pattern.

@dataclass
class ForgedTicket:
    """A forged MYSAPSSO2 logon ticket with replay-tracking metadata."""

    # ── Impersonation context (the "logon claim") ─────────────────
    user: str                       # impersonated user (e.g. "SAP*", "DDIC")
    client: str                     # MANDT (e.g. "100", "000")
    sid: str                        # issuing SID (whose SAPSYS.pse signed it)

    # ── The ticket itself ─────────────────────────────────────────
    cookie_b64: str                 # base64 ticket — drop-in for HTTP /
                                    # pyrfc / .sap shortcut at= line
    ticket_size: int = 0            # size in bytes (display only)

    # ── Validity window ───────────────────────────────────────────
    forged_at: str = ""             # ISO timestamp when forge_ticket ran
    validity_min: int = 120         # SAP ValidTimeInM from InfoUnit 0x07

    # ── Optional recipient pinning ────────────────────────────────
    # When set, the ticket carries 0x0A/0x0B InfoUnits restricting
    # acceptance to a specific receiver.  Empty = open (replays
    # against any node in the issuer's STRUSTSSO2 trust subgraph).
    recipient_sid: str = ""
    recipient_client: str = ""

    # ── Signer provenance (cert details from the SAPSYS that
    # signed the ticket; useful for forensics + STRUSTSSO2 lookup) ─
    signer_dn: str = ""             # subject DN of the SAPSYS cert
    signer_serial: str = ""         # cert serial number (hex)

    # ── Exploitation provenance ───────────────────────────────────
    source_sid: str = ""            # SID of the system we extracted
                                    # the signing PSE from (== sid in
                                    # the simple case, may differ when
                                    # the signer is in a parent system)
    source_node_ip: str = ""        # IP of the exploited host
    method: str = "ticket_forge"    # for parity with CreatedUser.method

    # ── Replay tracking ───────────────────────────────────────────
    # Each entry: {"sid", "client", "at", "result", "channel"}
    # channel ∈ {"http", "pyrfc", "sapgui"}
    # result ∈ {"success", "rejected", "expired", "error"}
    used_on: list = field(default_factory=list)

    # ── Misc / display ────────────────────────────────────────────
    loot_path: str = ""             # path to the .sap / curl.sh / pyrfc.json
                                    # bundle on disk (see sap_ticket_delivery)
    label: str = ""                 # operator-supplied short label

    def __post_init__(self):
        if not self.forged_at:
            self.forged_at = datetime.now().isoformat()
        if not self.source_sid:
            self.source_sid = self.sid

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        """True if the ticket's validity window has passed.

        SAP receivers reject tickets older than the validity window
        even if the signature is valid.  Operators should not bother
        replaying expired tickets.
        """
        if not self.forged_at:
            return False
        if now is None:
            now = datetime.now()
        try:
            t = datetime.fromisoformat(self.forged_at)
        except ValueError:
            return False
        # validity_min is the SAP ValidTimeInM; treat negative as
        # "no expiry tracked" (legacy tickets without InfoUnit 0x07)
        if self.validity_min <= 0:
            return False
        age_sec = (now - t).total_seconds()
        return age_sec > self.validity_min * 60

    def remaining_minutes(self,
                          now: Optional[datetime] = None) -> int:
        """Whole minutes left in the validity window (negative = past)."""
        if not self.forged_at or self.validity_min <= 0:
            return self.validity_min
        if now is None:
            now = datetime.now()
        try:
            t = datetime.fromisoformat(self.forged_at)
        except ValueError:
            return self.validity_min
        age_sec = (now - t).total_seconds()
        return int(self.validity_min - age_sec / 60)

    def display_label(self) -> str:
        """Short one-line label for menu / tooltip use."""
        rem = self.remaining_minutes()
        pin = (f" → {self.recipient_sid}/{self.recipient_client}"
               if self.recipient_sid else "")
        if self.is_expired():
            return f"{self.user}@{self.sid}/{self.client}{pin} (expired)"
        return (f"{self.user}@{self.sid}/{self.client}{pin} "
                f"({rem} min left)")

    def record_use(self, sid: str, client: str, result: str,
                    channel: str = "") -> None:
        """Append a replay attempt to ``used_on`` with a timestamp."""
        self.used_on.append({
            "sid": sid,
            "client": client,
            "at": datetime.now().isoformat(),
            "result": result,
            "channel": channel,
        })

    def to_dict(self) -> dict:
        # Server-computed validity helpers — surfaced so the GUI
        # doesn't have to repeat the date-math in JavaScript (which
        # is brittle across browsers when parsing ISO timestamps).
        try:
            remaining = self.remaining_minutes()
            expired = self.is_expired()
        except Exception:
            remaining = self.validity_min
            expired = False
        return {
            "user": self.user,
            "client": self.client,
            "sid": self.sid,
            "cookie_b64": self.cookie_b64,
            "ticket_size": self.ticket_size,
            "forged_at": self.forged_at,
            "validity_min": self.validity_min,
            "remaining_minutes": remaining,   # server-computed (UI)
            "expired": expired,                # server-computed (UI)
            "display_label": self.display_label(),
            "recipient_sid": self.recipient_sid,
            "recipient_client": self.recipient_client,
            "signer_dn": self.signer_dn,
            "signer_serial": self.signer_serial,
            "source_sid": self.source_sid,
            "source_node_ip": self.source_node_ip,
            "method": self.method,
            "used_on": list(self.used_on),
            "loot_path": self.loot_path,
            "label": self.label,
        }

    @classmethod
    def from_dict(cls, d: dict) -> ForgedTicket:
        return cls(
            user=d["user"],
            client=d["client"],
            sid=d["sid"],
            cookie_b64=d["cookie_b64"],
            ticket_size=d.get("ticket_size", 0),
            forged_at=d.get("forged_at", ""),
            validity_min=d.get("validity_min", 120),
            recipient_sid=d.get("recipient_sid", ""),
            recipient_client=d.get("recipient_client", ""),
            signer_dn=d.get("signer_dn", ""),
            signer_serial=d.get("signer_serial", ""),
            source_sid=d.get("source_sid", ""),
            source_node_ip=d.get("source_node_ip", ""),
            method=d.get("method", "ticket_forge"),
            used_on=list(d.get("used_on", [])),
            loot_path=d.get("loot_path", ""),
            label=d.get("label", ""),
        )


# ---------------------------------------------------------------------------
# TrustRelation — STRUSTSSO2 trust edge between two SAP systems
# ---------------------------------------------------------------------------
#
# A trust edge from system T (trusting/receiver) to system I (issuer):
# "T trusts MYSAPSSO2/assertion tickets signed by I's SAPSYS.pse."
#
# Discovered by reading T's STRUSTSSO2-related tables (USRACL, USREXTID)
# or by parsing T's SAPSYS.pse trustbox.  Cross-referenced against
# known SAPNode.sapsys_cert_subject_dn to identify the issuer system.
#
# Enables Tier 2 lateral movement: if we steal I's SAPSYS.pse private
# key, we can forge tickets accepted by every T that trusts I.

@dataclass
class TrustRelation:
    """An STRUSTSSO2 trust edge: trusting_sid accepts tickets from issuer_sid."""

    trusting_sid: str               # Receiver — who accepts the ticket
    trusting_client: str = ""       # MANDT scope on the receiver (empty = any)

    # Issuer identification — at least one of issuer_sid OR
    # issuer_cert_subject_dn must be populated.  When the SID can be
    # resolved by cross-referencing SAPNode.sapsys_cert_subject_dn,
    # issuer_sid is filled in; otherwise we keep the raw cert DN so
    # the operator can still see what's trusted.
    issuer_sid: str = ""
    issuer_cert_subject_dn: str = ""
    issuer_cert_serial: str = ""

    # How we found this trust edge
    trust_method: str = "strustsso2"  # "strustsso2" | "usracl" | "pse_trustbox"
    discovered_via: str = ""           # FM/table name used
    discovered_at: str = ""

    def __post_init__(self):
        if not self.discovered_at:
            self.discovered_at = datetime.now().isoformat()

    def to_dict(self) -> dict:
        return {
            "trusting_sid": self.trusting_sid,
            "trusting_client": self.trusting_client,
            "issuer_sid": self.issuer_sid,
            "issuer_cert_subject_dn": self.issuer_cert_subject_dn,
            "issuer_cert_serial": self.issuer_cert_serial,
            "trust_method": self.trust_method,
            "discovered_via": self.discovered_via,
            "discovered_at": self.discovered_at,
        }

    @classmethod
    def from_dict(cls, d: dict) -> TrustRelation:
        return cls(
            trusting_sid=d["trusting_sid"],
            trusting_client=d.get("trusting_client", ""),
            issuer_sid=d.get("issuer_sid", ""),
            issuer_cert_subject_dn=d.get("issuer_cert_subject_dn", ""),
            issuer_cert_serial=d.get("issuer_cert_serial", ""),
            trust_method=d.get("trust_method", "strustsso2"),
            discovered_via=d.get("discovered_via", ""),
            discovered_at=d.get("discovered_at", ""),
        )


# ---------------------------------------------------------------------------
# AbapTelemetryProfile — read-only audit/trace posture snapshot
# ---------------------------------------------------------------------------

@dataclass
class AbapTelemetryProfile:
    """ABAP-side telemetry posture, captured read-only over RFC.

    Tier 1 OPSEC enrichment (see docs/research/13_detection_evasion_plan.md
    §6.1 Tier 1).  Tells the operator what audit/trace surfaces are on or
    off **before** any decision to act.  Populated by
    ``sapmap_telemetry.read_abap_telemetry``; no writes, no tampering.
    """

    # SAL (Security Audit Log)
    sal_state: str = "unknown"           # on / off / unknown / unknown_legacy / unauth
    sal_filter_slots: int = 0            # populated RSAU_PERS / RSAUPROF rows (often 0 — runtime filter slots aren't always exposed there)
    sal_filter_slots_configured: str = "unknown"  # rsau/selection_slots — slots allocated in kernel memory
    sal_filter_scope: str = ""           # "narrow" | "broad" | "" (any slot covers all users + all classes → broad)
    sal_integrity: str = "unknown"       # on / off / unknown — value of rsau/integrity
    sal_source_ip_only: str = "unknown"  # on / off / unknown — value of rsau/ip_only

    # Other audit / trace control parameters
    rec_client: str = "unknown"          # rec/client (DBTABLOG scope) — "OFF" / "ALL" / "<n>" / "unknown"
    stat_level: str = "unknown"          # stat/level (STAD workload statistics)
    gw_logging: str = "unknown"          # gw/logging (gateway access log spec)
    rdisp_trace: str = "unknown"         # rdisp/TRACE (work-process trace verbosity)

    # Provenance
    probed_at: str = ""
    error: str = ""                      # populated when probe failed; profile otherwise empty

    # Raw parameter values keyed by parname for downstream consumers that
    # want the unparsed source.  Empty when probe failed.
    raw_params: dict = field(default_factory=dict)

    def __post_init__(self):
        if not self.probed_at:
            self.probed_at = datetime.now().isoformat()

    def to_dict(self) -> dict:
        return {
            "sal_state": self.sal_state,
            "sal_filter_slots": self.sal_filter_slots,
            "sal_filter_slots_configured": self.sal_filter_slots_configured,
            "sal_filter_scope": self.sal_filter_scope,
            "sal_integrity": self.sal_integrity,
            "sal_source_ip_only": self.sal_source_ip_only,
            "rec_client": self.rec_client,
            "stat_level": self.stat_level,
            "gw_logging": self.gw_logging,
            "rdisp_trace": self.rdisp_trace,
            "probed_at": self.probed_at,
            "error": self.error,
            "raw_params": dict(self.raw_params or {}),
        }

    @classmethod
    def from_dict(cls, d: dict) -> AbapTelemetryProfile:
        return cls(
            sal_state=d.get("sal_state", "unknown"),
            sal_filter_slots=int(d.get("sal_filter_slots", 0) or 0),
            sal_filter_slots_configured=d.get(
                "sal_filter_slots_configured", "unknown"),
            sal_filter_scope=d.get("sal_filter_scope", ""),
            sal_integrity=d.get("sal_integrity", "unknown"),
            sal_source_ip_only=d.get("sal_source_ip_only", "unknown"),
            rec_client=d.get("rec_client", "unknown"),
            stat_level=d.get("stat_level", "unknown"),
            # Accept the prior `gw_log_level` key for state files written
            # by an older snapshot of this code — value is meaningless
            # (it was the wrong parameter) but won't blow up loading.
            gw_logging=d.get("gw_logging", d.get("gw_log_level", "unknown")),
            rdisp_trace=d.get("rdisp_trace", "unknown"),
            probed_at=d.get("probed_at", ""),
            error=d.get("error", ""),
            raw_params=dict(d.get("raw_params") or {}),
        )


# ---------------------------------------------------------------------------
# SAPNode — a system on the map
# ---------------------------------------------------------------------------

def _tls_posture_key(k):
    """Coerce a JSON-stringified port key back to int, tolerating a
    malformed state file (a non-numeric key is kept verbatim rather than
    breaking the whole load)."""
    try:
        return int(k)
    except (TypeError, ValueError):
        return k


@dataclass
class SAPNode:
    """An SAP system discovered and plotted on the SAPMAP."""

    sid: str
    system_type: str = ""               # ABAP, JAVA, ABAP+JAVA, BUSINESSOBJECTS, etc.
    hostname: str = ""
    ip: str = ""                        # the REACHABLE IP (how SAPMAP connected)
    reported_ip: str = ""               # system's self-reported IP (RFC_SYSTEM_INFO
                                        # RFCIPADDR); often internal/NAT and not
                                        # routable — informational, never used to
                                        # connect.  Surfaced only when != ip.
    instances: list = field(default_factory=list)   # [InstanceInfo, ...]
    # Issue #92 — operator-suppressed instance numbers.  When an operator
    # removes a wrongly-attributed / irrelevant instance from the System
    # Details panel, its instance_nr is recorded here so the scan re-add
    # vectors (fast-merge, deep-rescan wholesale replace, port-probe
    # find-or-create, HTTP/SAPControl correction, MS app-server import)
    # skip it on every subsequent scan.  Normalised to the 2-digit form
    # (zfill(2)) on write/compare.  Persisted as a sorted list like
    # _pwspray_tested_triples; rehydrated to a set.
    suppressed_instance_nrs: set = field(default_factory=set)
    # Issue #92 (restore) — per-nr undo cache: the InstanceInfo row(s) that
    # suppression removed, so the panel 'restore' link re-adds the instance
    # to System Details immediately with no re-scan.  Keyed by the
    # normalised 2-digit nr; {nr: [InstanceInfo, ...]}.  Rows only — vuln
    # scalars are deliberately NOT cached (see suppress_instance).
    # Round-tripped through to_dict/from_dict so undo survives save/reload.
    suppressed_instance_cache: dict = field(default_factory=dict)
    os_type: str = ""
    db_type: str = ""                   # HDB, ORA, MSS, ADA, DB6
    kernel: str = ""
    # Kernel patch level (RFCKERNPL from /sap/public/info).  Issue #310
    # PR B — needed for the passive ICMAD (CVE-2022-22536) check which
    # discriminates patched vs vulnerable by kernel release + patch level
    # against the SAP Note 3123396 fix-boundary table.
    kernel_patch: str = ""
    sap_release: str = ""
    # External DBs this ABAP calls via NATIVE_SQL / ADBC (DBCON
    # entries paired with RSECTAB /DBCON/<CONNAME> passwords).
    # Populated by sap_dbcon_probe.integrate_dbcon_from_secstore.
    # Issue #21.
    dbcon_edges: list = field(default_factory=list)   # [DBCONConnection, ...]
    # CTS/TMS destinations this ABAP has for cross-system transport
    # moves (TMSADM@<SID>.DOMAIN_<DOMAIN> entries paired with
    # RSECTAB /RFC/TMSADM@... passwords).  Populated by
    # sap_tms_probe.integrate_tms_from_secstore.  Bundle 1 of the
    # CTS/TMS epic.
    tms_destinations: list = field(default_factory=list)  # [TMSDestination, ...]
    clients: list = field(default_factory=list)     # [{"nr": "100", "category": "P"}, ...]
    is_production: bool = False
    findings: list = field(default_factory=list)    # [Finding, ...]
    has_critical_finding: bool = False
    pwned: bool = False
    # Set True when a source SAP system's X.509 identity (STRUST
    # PSE) authenticated successfully at the TLS layer against this
    # target — kernel-proxied via HTTP_CLIENT_CREATE_BY_DESTINATION.
    # Distinguishes "our cert is trusted" (transport-layer breach —
    # deserves attention but stops short of ``pwned``) from "we hit
    # an authenticated endpoint that answered 2xx" (full pwn, which
    # DOES flip ``pwned=True`` + ``has_critical_finding=True``).
    #
    # Rendered in the GUI as a distinct border glow so the operator
    # sees the trust-only-vs-fully-authenticated distinction at a
    # glance.
    cert_auth_trusted: bool = False
    credentials: list = field(default_factory=list) # [Credentials, ...]
    created_users: list = field(default_factory=list)  # [CreatedUser, ...]
    # Forged MYSAPSSO2 logon tickets — signed by THIS system's
    # SAPSYS.pse and usable across its STRUSTSSO2 trust subgraph.
    # See ForgedTicket / sap_mysapsso2.forge_ticket for details.
    forged_tickets: list = field(default_factory=list)  # [ForgedTicket, ...]
    # ICM HTTP/HTTPS service ports discovered from this AS's
    # ``icm/server_port_<N>`` profile entries.  Populated by the
    # SSO2 pre-flight check (RFC PFL_GET_SINGLE_PARAMETER or the
    # profile-file fallback — either path produces the same
    # list).  Read by ``sap_ticket_propagate`` to pick the right
    # ports for cookie replay — strictly more reliable than the
    # SAP-convention guess (80NN/443NN) or the scanner's tag
    # heuristic (which sometimes promotes ICM admin ports
    # 1128/1129 to "http"/"https" service candidates).
    # Each entry: {port: int, protocol: 'http'|'https', index: int,
    #              raw: <original profile value>}
    icm_ports: list = field(default_factory=list)
    sapology_data: dict = field(default_factory=dict)
    gw_vulnerable: bool = False         # True if SAPXPG gateway exploit works
    gw_vulnerable_port: int = 0         # The specific gateway port that is vulnerable
    ms_port: int = 0                    # MS internal port found (39NN), 0 = not found
    ms_vulnerable: bool = False         # True if MS lacks ACL protection (CVE-2020-6207)
    ms_acl_protected: bool = False      # True if MS port reachable but ACL blocks our IP
    # 10KBLAZE NAT escape hatch — the IP the TARGET sees us as, when
    # SAPMAP runs behind a SNAT'ing router (VPN / Docker bridge /
    # off-subnet host).  When set, try_betrusted_chain uses this
    # verbatim instead of the kernel's auto-detected local IP, and
    # — when attacker_ip_force is also True — suppresses betrusted()'s
    # auto-swap to sock.getsockname()[0] so the DP blob carries the
    # operator-chosen value.  Operator sets both via the per-node
    # ctx-menu "Set 10KBLAZE Attacker IP..." entry.
    attacker_ip_override: str = ""
    attacker_ip_force: bool = False
    # PR #407: per-node hostname override for the 10KBLAZE betrusted
    # AS registration.  When set, the rogue AS registers as
    # "<this>_<SID>_<NN>" instead of the default derived from the
    # operator's socket.gethostname().  Use when the TARGET's
    # resolver already maps this specific name to your attacker IP
    # (corporate DNS / AD, /etc/hosts alias, compromised pivot box)
    # — the NILIST entry's hostname label then round-trips on the
    # target's forward-DNS and the GW classifies our source as
    # USER-HOST=internal.  Empty = use socket.gethostname().
    betrusted_our_hostname: str = ""
    # Gateway-visible source IP for the GW SAPXPG F_SAP_INIT ncpic_lu
    # (issue #79 / #232).  DISTINCT from attacker_ip_override above: that
    # one records the IP the TARGET sees as the TCP peer for the 10KBLAZE
    # MS-betrusted trust list; THIS one pins the CPIC LU name our side
    # declares in F_SAP_INIT, which the gateway's reginfo matches against.
    # When GW SAPXPG is tunnelled through a SAProuter/NAT (saprouter set),
    # the auto-detected local socket IP is wrong — the gateway sees the
    # router's IP as the peer — so if reginfo is pinned to that
    # router-visible IP, F_SAP_INIT silently fails and P3 hangs.  Set this
    # to the gateway-visible IP (usually the SAProuter's own IP).  Empty =
    # auto-detect (correct for a direct connection).  Operator sets it via
    # the per-node ctx-menu "Set GW Source IP (SAProuter/NAT)".
    gw_source_ip: str = ""
    # kloris/SAPMAP#41 — True when the MS internal port speaks TLS
    # (system/secure_communication = ON).  Detected via a TLS
    # ClientHello probe in sap_ms_betrusted.probe_ms_tls_required.
    # When True, both 10KBLAZE betrusted (SAP Note 2890213) and CVE-2026-58240
    # ASCS_GW rogue registration are BLOCKED at the wire layer —
    # SAPMAP does not speak SNC/SystemPKI yet.
    ms_secure_comms_required: bool = False
    # CVE-2026-58240 — MS ASCS_GW rogue registration (trust-list pollution).
    # Set by sap_cve_2026_58240.check_ascs_gw_registration() on any node
    # with an MS internal port (39NN) reachable + ABAP stack.
    cve_2026_58240_checked: bool = False
    cve_2026_58240_vulnerable: bool = False       # opcode 82/83 recognised
    cve_2026_58240_ms_port: int = 0               # port that answered
    cve_2026_58240_ascs_identity: str = ""        # leaked <host>_<SID>_<inst>
    cve_2026_58240_registered: bool = False       # write path exercised
    cve_2026_58240_rogue_port: int = 0             # port we advertised when registering
    cve_2026_58240_evidence: str = ""             # verdict from probe
    # CVE-2025-31324 — Java VisualComposer metadatauploader unauth RCE
    cve_2025_31324_checked: bool = False
    cve_2025_31324_vulnerable: bool = False
    cve_2025_31324_port: int = 0        # HTTP port that answered (50000 + nn*100)
    cve_2025_31324_https: bool = False  # True if probed via HTTPS
    cve_2025_31324_evidence: str = ""   # short reason string
    cve_2025_31324_shells: list = field(default_factory=list)  # [{url, name, dropped_at}]
    # CVE-2025-42884 — Java EP PCM admin WS unauth JNDI injection -> RCE
    cve_2025_42884_checked: bool = False
    cve_2025_42884_vulnerable: bool = False   # JNDI_INJECTION_LIVE (env consumed, unpatched)
    cve_2025_42884_port: int = 0              # HTTP port the PCM admin WS answered on
    cve_2025_42884_verdict: str = ""          # Posture verdict (JNDI_INJECTION_LIVE / PRESENT_BUT_ENV_IGNORED / …)
    cve_2025_42884_operations: list = field(default_factory=list)  # WS ops exposed (lookup/search/list)
    cve_2025_42884_evidence: str = ""         # short reason string
    # CVE-2020-6287 (RECON) — LM Configuration Wizard unauth user creation
    cve_2020_6287_checked: bool = False
    cve_2020_6287_vulnerable: bool = False
    cve_2020_6287_port: int = 0
    cve_2020_6287_https: bool = False
    cve_2020_6287_evidence: str = ""
    # CVE-2022-22536 (ICMAD) — ICM/Web Dispatcher HTTP request smuggling.
    # Per SAP Note 3123396, the bug ONLY exploits when a gateway (Web
    # Dispatcher or 3rd-party reverse proxy) sits in front; direct ICM
    # access is detectable on the wire but the loopback-trust ACL bypass
    # has nowhere to land.  Severity therefore differentiates "kernel
    # behind patch table" (info) vs "smuggle probe confirmed on the
    # wire" (high) vs "ACL bypass confirmed reaching a sensitive path"
    # (critical) — see docs/research/10_icmad_implementation_plan.md.
    cve_2022_22536_checked: bool = False
    cve_2022_22536_vulnerable: bool = False
    cve_2022_22536_port: int = 0
    cve_2022_22536_https: bool = False
    cve_2022_22536_evidence: str = ""           # ≤256 bytes of the 2nd response
    cve_2022_22536_acl_bypass: dict = field(default_factory=dict)
    # {path: {"status": int, "snippet": str, "via": "smuggle"|"baseline"}}
    # WD fingerprint flag — populated by a tiny TLS/HTTP probe.  Drives
    # ICMAD severity escalation (gateway-fronted = real exploit chain).
    is_web_dispatcher: bool = False
    # WD cache state — drives ICMAD severity (cache-poisoning chain
    # only fires when the WD has wdisp/cache_enabled=1).  Discovered by
    # detect_wd_cache() via Age/x-cache header + timing comparison on a
    # cacheable static asset.  See _WD_CACHE_PROBES in sapmap_scanner.
    wd_cache_enabled: bool = False
    wd_cache_evidence: str = ""
    # WD-to-backend routing topology — populated by discover_wd_backends().
    # Each entry is a dict: {signature, url_prefixes, server_header,
    # wd_version_hint, likely_sid, linked_node_sid, is_suppressed}.
    # `linked_node_sid` is filled in post-discovery when one of the
    # observed backends matches a SAPNode already on the map (matched
    # by server-header substring or shared kernel).  Drives the
    # WD → backend edges in the landscape SVG.
    wd_backends: list = field(default_factory=list)
    # Set when this SAPNode is a SYNTHETIC PLACEHOLDER auto-created
    # from a WD's backend topology — i.e. we know SOMETHING is behind
    # the WD (because the WD's Server header was different from the
    # WD-local handler's), but we don't know its real SID/IP/hostname.
    # Holds the SID of the WD that revealed it.  GUI renders these
    # placeholder nodes with a dashed border + lower opacity.
    discovered_via_wd_sid: str = ""
    # Telnet console endpoint override (e.g. "127.0.0.1:50008" when the
    # target's admin telnet is localhost-bound and the operator has an
    # SSH tunnel).  Empty => derive from node.ip + default 5NN08.
    telnet_override: str = ""
    # Set to True after a post-RECON deploy attempt (CTC ConfigServlet
    # and Telnet console) is confirmed unavailable.  Used by the GUI
    # to grey out data-extraction actions that require JSP deployment
    # — RECON alone (user-creation only) is not enough for SecStore /
    # table dumps / impact probes.
    java_deploy_blocked: bool = False
    # Central User Administration (CUA) role + hash-harvest state (issue #337).
    # Populated by modules.postex.sapmap_cua_hash_harvest.harvest_cua_hashes.
    #   cua_role                  "central" | "child" | "standalone" | ""
    #   cua_hashes_harvested      True once a harvest run completed on this node
    #                             (independent of how many users were extracted)
    #   cua_hash_loot_paths       absolute paths of loot files written
    cua_role: str = ""
    cua_hashes_harvested: bool = False
    cua_hash_loot_paths: list = field(default_factory=list)

    # Java Secure Store extraction state (SecStoreFS + J2EE_CONFIGENTRY)
    java_secstore_checked: bool = False
    java_secstore_version: str = ""
    java_secstore_algorithm: str = ""
    java_secstore_entries: list = field(default_factory=list)  # [{name,kind,target_sid,client,value,is_downstream}]
    java_ume_jsps: list = field(default_factory=list)  # [{url, deployed_at}] — cached UME create-user JSPs
    java_destinations: list = field(default_factory=list)  # [{name,target_sid,ashost,sysnr,client,user,password,...}]
    secstore_entries: list = field(default_factory=list)  # [{ident, password, category, ...}]
    soap_consumer_bindings: list = field(default_factory=list)  # [{binding_key, lp_name, proxy_class, endpoint_url, side, ...}] resolved from SRT_CFG_CLI/SRV_ASGN (issue #376)
    impact_results: list = field(default_factory=list)   # [ImpactResult.to_dict(), ...]
    saprouter: str = ""                 # SAProuter route string prefix (e.g., "/H/router/S/3299/W/pass")
    saprouter_info: dict = field(default_factory=dict)  # SAProuter info leak results
    # SNC (Secure Network Communications) posture — info only, no Finding.
    # Populated by modules.protocols.sap_snc (scan_snc_diag / scan_snc_router).
    # Shape: {checked, protocol, host, port, enabled, enforced, qop_use,
    #         qop_max, qop_min, qop_flag, mech_id, mech_label, cryptolib,
    #         error}.  Empty dict = never probed.
    snc_info: dict = field(default_factory=dict)
    # Operator-supplied SNC partner name (my_name) used when establishing
    # authenticated SNC connections to this node.  Set via the GUI
    # (/api/node/<sid>/set_snc_name); empty string = not configured.
    snc_partnername: str = ""
    # SNC reachability classifier verdict (issue #167).  Values:
    #   ""                          -> never classified (default; older .sapmap)
    #   "no_sap_signal"             -> classifier ran; 3300 blank + 4800 closed
    #   "none"                      -> plain RFCSI SID; 4800 closed
    #   "optional"                  -> plain RFCSI SID; 4800 open
    #   "enforced_no_creds"         -> plain blocked; 4800 open; our-side can't
    #                                   attempt SNC-auth (no creds / no partner /
    #                                   no SNC posture / looted PSE not staged)
    #   "enforced_handshake_failed" -> SNC-auth tried; crypto/handshake rejected
    #   "enforced_logon_failed"     -> SNC-auth tried; app-layer logon rejected
    #   "reachable_auth"            -> SNC-auth succeeded with real creds
    # See modules/core/sapmap_report._SNC_POSTURE_LABEL for display labels.
    snc_posture: str = ""
    # MS text/dump info-disclosure results (issue #48).  Populated by
    # sapmap_scanner.check_ms_info_disclosure — the Message Server HTTP
    # port (81NN) exposes /msgserver/text/dump?<section>=1 to any
    # unauthenticated client when the ACL is at its default.  Sections
    # 3 (ms/* profile params) and 8 (kernel release + git hash) leak
    # instance identity, log-file paths, and precise patch information.
    # Shape: {checked, vulnerable, http_port, sid, instance, host, ip,
    #         kernel_rel, patch_level, git_hash, git_vers, params_count,
    #         params_loot_path, kernel_loot_path, evidence, error}.
    # Empty dict = never probed.
    ms_info_leak: dict = field(default_factory=dict)
    # WebSocket RFC posture (issue #305).  Populated by
    # ``sapmap_scanner.check_wsrfc_endpoint`` which runs the pre-auth WS
    # upgrade probe at ``/sap/bc/rfc`` on the ICM HTTP/HTTPS ports.
    # ``wsrfc_checked`` = probe has run; ``wsrfc_available`` = at least one
    # ICM port returned HTTP 101 Switching Protocols with a crypto-valid
    # ``Sec-WebSocket-Accept``.  Details live in ``wsrfc_info``:
    #   {endpoint_url, host, port, scheme ("wss"/"ws"), path,
    #    classification, tls_version, cipher, cert_sha256_fp,
    #    cert_subject_cn, server_header, checked_at, error}.
    # ``wsrfc_override`` lets an operator pin a non-default endpoint URL
    # or path for proxies that rewrite ``/sap/bc/rfc`` (empty = none).
    # ``wsrfc_rfcdes_entries`` holds authenticated SM59 type-``W`` entries
    # pulled by a later authenticated-RFCDES scan.
    wsrfc_checked: bool = False
    wsrfc_available: bool = False
    wsrfc_info: dict = field(default_factory=dict)
    wsrfc_override: str = ""
    wsrfc_rfcdes_entries: list = field(default_factory=list)
    # PR 2 of #305 — TLS verify switch for authenticated wsRFC dials.
    # Default True (fail-closed per project memory btp_tls_certifi_238).
    # Operator can toggle to False via scripting / MCP configure_system
    # when a lab target serves wsRFC with a self-signed cert the SAPMAP
    # trust store doesn't recognise.
    wsrfc_tls_verify: bool = True
    # PR 5f of #305 — node-level "never use wsRFC" switch.  Default
    # False.  When True, ``_wsrfc_resolve_route`` returns LEGACY even
    # when the operator has opted in (PR 5g) or pinned an override
    # (hard-off semantic).  Operators toggle this via GUI ctx-menu
    # "Disable wsRFC for this host" / scripting / MCP / REST.  After
    # PR 5g this is a belt-and-braces guard (wsRFC is already off
    # by default), but kept so an operator can disable a node that
    # ALSO carries an override they don't want cleared.
    wsrfc_disabled: bool = False
    # Per-node OPT-IN for wsRFC (#305).  Default False — classic CPIC
    # runs every authenticated RFC call unless the operator explicitly
    # opts this node into wsRFC (or pins a ``wsrfc_override`` URL —
    # pinning an endpoint is itself an opt-in).  Motivation: classic
    # CPIC is the universal fallback that works everywhere; wsRFC is
    # newer and still accumulating field-tested edge cases (self-
    # signed lab certs and auth-method mismatches have both bitten
    # operators who left auto-promotion on).  Operator opts in when
    # they want wsRFC on a given host.  GUI ctx-menu "Enable wsRFC
    # for this host" toggles this; honoured by scripting / MCP / REST.
    # (Historical note: an earlier revision attributed the opt-in to
    # a wsRFC CODVN=H / CODVN=G hash-version enforcement hypothesis —
    # that story was disconfirmed by the JORIS-user lab on A4H
    # 2026-12-14 and should NOT be reintroduced here.)
    wsrfc_opt_in: bool = False
    # PR 5f of #305 — last authenticated-wsRFC dial failure, surfaced
    # on the node detail panel so an operator doesn't have to grep the
    # log to see WHY wsRFC hard-failed (e.g. CERTIFICATE_VERIFY_FAILED
    # on a self-signed cert).  Freeform string (``"<ExceptionName>: <msg>"``)
    # or empty when the last dial succeeded / none attempted.  Cleared
    # by the dispatcher when the next wsRFC dial succeeds.
    wsrfc_last_dial_error: str = ""
    scc_links: list = field(default_factory=list)       # SCC hosts whose mappings reach this node
    # Inbound trusted-RFC ACL (from RFCSYSACL table).  Each entry:
    # {rfcsysid, rfcclient, rfcequser, rfcuser, rfcsnc, rfcsameusr}
    rfcsysacl_entries: list = field(default_factory=list)
    # SAPSYS PSE certificate provenance — populated when the PSE is
    # extracted (extract_and_forge_ticket).  Used to cross-reference
    # STRUSTSSO2 trust entries on OTHER systems so we can identify
    # them as "trust THIS system's signer key" → forgery targets.
    sapsys_cert_subject_dn: str = ""
    sapsys_cert_issuer_dn: str = ""
    sapsys_cert_serial: str = ""
    # Read-only OPSEC posture: SAL on/off, integrity, source-IP enforcement,
    # rec/client, stat/level, gw/log_level, rdisp/TRACE.  Populated by
    # ``sapmap_telemetry.read_abap_telemetry`` after SAP_ALL acquisition.
    telemetry_profile: Optional[AbapTelemetryProfile] = None
    position: Optional[tuple] = None    # (x, y) on map — None = auto-layout

    # Linux LPE state.  Four techniques covered today:
    #   * Copy Fail (CVE-2026-31431) — pure-Python AF_ALG AEAD bug
    #   * Dirty Frag (no CVE, embargo broke 2026) — vendored static
    #     binary chaining xfrm-ESP + RxRPC page-cache writes
    #   * pedit-COW (CVE-2026-46331) — net/sched/act_pedit partial COW
    #   * DirtyWrap (CVE-2026-145930) — net/tls kTLS splice page-cache
    #     write.  Deterministic, widest coverage (every kernel v4.20+
    #     through v7.4-rc5 + RHEL 8/9 4.18/5.14 backports).
    # ``linux_lpe_method`` records which technique the auto-picker
    # selected on the most recent check
    # ("copyfail" / "dirtyfrag" / "peditcow" / "dirtywrap" / "").
    copyfail_vulnerable: bool = False    # True if kernel + authencesn + python3
    copyfail_root_obtained: bool = False # True after successful root cmd exec
    copyfail_kernel: str = ""            # kernel version string from uname -r
    dirtyfrag_vulnerable: bool = False   # True if esp_path_ok || rxrpc_path_ok
    dirtyfrag_root_obtained: bool = False
    dirtyfrag_kernel: str = ""
    # pedit-COW (CVE-2026-46331) — partial-COW write in net/sched/
    # act_pedit.c.  Vulnerable kernel range 5.18 → 7.1-rc6.  Needs
    # user.max_user_namespaces > 0 to get CAP_NET_ADMIN inside the
    # new netns.  Deterministic (single-shot, not a race) which is
    # the operator-visible advantage over the other two.
    peditcow_vulnerable: bool = False
    peditcow_root_obtained: bool = False
    peditcow_kernel: str = ""
    # DirtyWrap (CVE-2026-145930) — kTLS splice page-cache write.
    # Widest coverage of the four: every upstream kernel v4.20+ (2018)
    # through v7.4-rc5, plus RHEL 8.10's 4.18 and RHEL 9.9's 5.14
    # backports.  Deterministic single-shot, targets /bin/su.
    # Detection-only until _dirtywrap_blob.py is vendored.
    dirtywrap_vulnerable: bool = False
    dirtywrap_root_obtained: bool = False
    dirtywrap_kernel: str = ""
    linux_lpe_method: str = ""           # "copyfail" / "dirtyfrag" / "peditcow" / "dirtywrap" / ""

    # Virtual SAP Death Star arm state — public so the GUI can gate the
    # Disarm menu on ``death_star_hook_pid > 0`` (only enable Disarm
    # when a hook is actually running).  Set by
    # ``tier3_sal_death_star_launch`` after a successful arm, cleared
    # to 0 by ``tier3_sal_death_star_stop`` after a clean disarm.
    # Deployment paths + pidfile stay on the private ``_death_star_state``
    # attribute — this field only exposes the "is it armed?" bit.
    death_star_hook_pid: int = 0

    # SSH key harvest + lateral movement state
    ssh_keys_harvested: bool = False     # True after sap_ssh_lateral.ssh_harvest()
    ssh_keys_planted: bool = False       # True after sap_ssh_lateral.ssh_plant_key()
    ssh_access: list = None              # SSH lateral movement entries (from_sid, key, user)

    # Windows LPE state.  Currently one technique:
    #   * MiniPlasma — cldflt.sys race (CVE-2020-17103, silently un-patched
    #     per Nightmare-Eclipse's 2025 reinvestigation).  Vendored .NET
    #     4.7.2 single-file binary; SAPXPG-delivered, runs the wrapper
    #     batch as NT AUTHORITY\SYSTEM via WER scheduled-task hijack.
    # ``windows_lpe_method`` records which technique the auto-picker
    # selected on the most recent check ("miniplasma" / "").
    miniplasma_vulnerable: bool = False  # True if Win10 1709+ + cldflt.sys + .NET 4.7.2
    miniplasma_system_obtained: bool = False  # True after successful SYSTEM cmd
    miniplasma_os_build: str = ""        # e.g. "10.0.19045" — from cmd /C ver
    # GodPotato — SeImpersonate → SYSTEM via DCOM/RPC unmarshal trick.
    # Works on Server 2012-2022 + Win10/11; needs the calling user to
    # hold SeImpersonatePrivilege (SAP service accounts <sid>adm /
    # SAPService<SID> always do by default).  Covers the gap below the
    # cldflt.sys threshold where MiniPlasma can't fire.
    godpotato_vulnerable: bool = False   # True iff SeImpersonate held + .NET 2.0+
    godpotato_system_obtained: bool = False
    godpotato_os_build: str = ""
    godpotato_has_impersonate: bool = False
    # EfsPotato — SeImpersonate → SYSTEM via MS-EFSR coercion of lsass.
    # Works on Server 2012-2022 + Win10/11 AND handles NETWORK SERVICE
    # token contexts where GodPotato's DCOM trick can't promote the
    # impersonation level.  Same prerequisites: SeImpersonate +
    # .NET 4.7.2+.  Preferred over GodPotato for the broadest
    # service-account coverage.
    efspotato_vulnerable: bool = False
    efspotato_system_obtained: bool = False
    efspotato_os_build: str = ""
    efspotato_has_impersonate: bool = False
    windows_lpe_method: str = ""         # "miniplasma" / "godpotato" / "efspotato" / ""

    # dpmon virtual SAP* activation (SAP Note 3303172, kernel >= 790).
    # OS-exec primitive that lets any process running as <sid>adm
    # request a 10-30 min one-time password for the virtual super-user
    # SAP* in a chosen ABAP client.  Used by both the LPE chain
    # (escalate existing creds via the OTP) and the Phase-2 exploit
    # chain (create SAPMAP00 via the OTP after BAPI_USER_CREATE1).
    # ABAP-only feature — pure-Java AS has no ABAP runtime; gate on
    # is_dpmon_sap_star_available(kernel, system_type).
    dpmon_sap_star_available: bool = False  # True iff kernel>=790 AND ABAP stack
    dpmon_sap_star_used: bool = False       # True after a successful OTP-driven create

    # Discovery provenance.  Set when a node is materialised purely
    # from a BTP destination (no scanner / RFC observation yet) so the
    # GUI can render it as an unverified placeholder until the
    # operator runs Test Connection / scan against it.
    discovered_via_btp: bool = False
    # True when this node was auto-materialised from a Type-G RFC
    # destination on another SAP system (source's RFCDES points at
    # this host).  Same GUI treatment as discovered_via_btp — dashed
    # outline until an active scan promotes it.
    discovered_via_rfc_g: bool = False
    # True when this node was materialised from a DBCON direct-DB
    # pivot (issue #21) — a source ABAP had a /DBCON/<name>
    # secstore entry pointing at THIS host's HANA and probe found
    # USR02 present.  Renders like the other _via_ discovery flags.
    discovered_via_dbcon: bool = False
    # Which source SAP + DBCON entry name led us here.  Purely
    # informational — used by the map to draw the trust line from
    # the source cylinder to this node once it's promoted.
    dbcon_parent_sid: str = ""
    dbcon_parent_con_name: str = ""
    # Which SAPMAP enrichment stage produced the authoritative
    # sysinfo (SID / hostname / DB type / kernel / release / OS).
    # Values today: "rfcsi_anon" (Stage 0 pure-stdlib RFC_SYSTEM_INFO
    # probe, from Julian's sap-rfm-enum), "sapcontrol",
    # "public_info", "diag", "ms_http", or "" when unknown / mixed.
    # Shown in the engagement report + GUI detail panel so an
    # operator can tell where a field came from.
    sysinfo_source: str = ""
    # Similar flag for the CTS/TMS pivot (Bundle 1).  True when this
    # node was auto-materialised by probing a TMSADM RFC destination
    # from another SAP system — parent = the ABAP that owned the
    # /RFC/TMSADM@<us>.DOMAIN_<x> secstore entry.
    discovered_via_tms: bool = False
    tms_parent_sid: str = ""
    # True when this node was materialised from a SAPGUILandscape.xml /
    # SAP UI Landscape XML import (issue #105) with a PLACEHOLDER SID —
    # either a direct-connect `<Service server="host:port"/>` entry (no
    # messageserver link, so SID unknown until a scan runs) or a
    # messageserver-linked `<Service systemid="@01" .../>` entry where
    # "@01" is SAP Logon's "SID not yet determined" sentinel.  Treated
    # as a placeholder by the Standard Scan path: once the scanner
    # fingerprints the real SID via RFC_SYSTEM_INFO, the node is
    # promoted in-place (same code path as discovered_via_btp /
    # discovered_via_rfc_g).  Renders dashed on the map until promoted.
    discovered_via_xml: bool = False
    # True when this placeholder was materialized by same-host co-location
    # discovery (issue #70): another SAP SID found under /usr/sap on a host we
    # already own, not yet scanned on its own.  Renders dashed in the host
    # zone until promoted (same treatment as the other discovered_via_* flags).
    discovered_via_colocation: bool = False
    # Other SAP SIDs found installed on THIS node's host (via /usr/sap listing
    # after OS-command access).  Each entry: {"sid","ip","plotted": bool}
    # (issue #70 — same-host lateral candidates).
    colocated_sids: list = field(default_factory=list)
    # True when this node is the transport-domain controller.  Set
    # when TMSMCONF.DOMAINCTL matches this SID.  Rendered as a
    # "CTRL" pill on the map (like the "SAP" badge on DBCON).
    is_tms_controller: bool = False
    tms_domain: str = ""

    # USREXTID external-identity → ABAP user mappings.  Two populate
    # paths write here (row shape differs per source):
    #   * Data Extraction → Read USREXTID (download_usrextid): the raw
    #     USREXTID table rows, dicts with MANDT/BNAME/EXTID/TYPE/SEQNO.
    #     Pairs with the SCC PP analyser
    #     (sapmap_scc_pp_analyzer.analyze_pp_impersonation) to answer
    #     "which ABAP users can a cloud caller impersonate through this
    #     SCC tunnel".
    #   * STRUSTSSO2 trust scan, user-kind entries: intelligence-only
    #     dicts {extid, bname, trusting_client, source} (NOT forgery
    #     trust edges — that needs system-level trust).
    usrextid_entries: list = field(default_factory=list)
    usrextid_read_at: str = ""   # ISO timestamp — empty = never read
    pp_impersonation: dict = field(default_factory=dict)
    # Live PP-impersonation verification (sap_pp_probe.verify_pp).
    # ``pp_verification`` is the full bundle returned by the probe;
    # ``pp_verification_confirmed`` is the quick boolean for badge /
    # report rendering.  Last verification timestamp is inside the
    # bundle as ``verified_at``.
    pp_verification: dict = field(default_factory=dict)
    pp_verification_confirmed: bool = False
        # {ok, rule_template, rule_caller_controlled, matched_users:[],
        #  privileged_users:[], exploitability:"trivial"|"constrained"
        #  |"blocked", notes, scc_host:"<host>"}

    # OAuth2 client profiles configured on this ABAP system (transaction
    # OA2C_CONFIG).  Each row joins OA2C_CLIENT (client_id, token
    # endpoint, …) with OA2C_CLIENT_EXT (grant_type) by CLIENT_UUID;
    # the matching client_secret lives in RSECTAB under
    # /OA2C/CS_<CLIENT_UUID-no-hyphens>_<NN>.  Populated by
    # /api/node/<sid>/read_oa2c.  Each entry is a plain dict so
    # to_dict() stays JSON-safe.
    oauth2_profiles: list = field(default_factory=list)
    # Auto-test results for OA2C client_secret → BTP token mint.
    # Each entry: {client_uuid, client_id, token_endpoint, valid, error}
    oa2c_test_results: list = field(default_factory=list)

    # Capability analyser results — what each pwned/credentialed user
    # on this node can actually read/do, mapped from raw auth-object
    # rows (AGR_USERS / AGR_1251 / UST04) to human-readable
    # capabilities ("Vendor bank read", "GL detail read", "OS command
    # execution").  Populated by sapmap_capability_analyser.analyse().
    # One entry per user we own:
    #   {username, client, capabilities: [{auth_object, fields,
    #     capability, tables, severity}], blast_radius, summary}
    capability_results: list = field(default_factory=list)
    # Per-table COUNT(*) cache populated lazily by the row-count
    # probe so a CISO-facing line "BSEG = 20.7M rows" stays cheap on
    # repeat opens (BSEG is huge; uncached COUNT(*) burns seconds).
    capability_row_counts: dict = field(default_factory=dict)

    # Password-spraying (issue #69) — cached ABAP kernel lockout
    # policy from the pre-flight probe (TH_GET_PARAMETER on
    # login/fails_to_user_lock + login/failed_user_auto_unlock) +
    # the audit-profile knobs read at the same time.  Keeps repeat
    # waves cheap and lets the GUI render the attempt-math preview
    # without re-probing.  Keys: fails_to_user_lock,
    # failed_user_auto_unlock, rsau_enable, rsau_ip_only,
    # probed_at, probed_with_user, ucon_state_at_probe.
    lockout_profile: dict = field(default_factory=dict)
    # Short summary of the last spray run that touched this node —
    # drives the tooltip surface on the map node + the Set-DB-Type
    # style card detail row.  Keys: run_id, ts, attempts, hits,
    # locked_users (list of unames), coverage_notes.
    spray_last_run: dict = field(default_factory=dict)
    # Purple-mode per-attempt signal rows written only when
    # SprayConfig.purple_mode is on — pairs each spray attempt with
    # its expected SAL class/number + the observed USR02 counter
    # delta.  Drives the "Defender View" tab in the results modal.
    spray_purple_signals: list = field(default_factory=list)
    # Per-node idempotency set (issue #69, PR5) — keyed as
    # ``"client|user|pw_sha256_prefix"`` strings.  Written by the
    # engine on every real attempt (hit / miss / locked) so a
    # multi-wave AutoPwn doesn't re-fire the same triple on the
    # next wave — the per-user cap and the lockout budget would
    # otherwise effectively multiply by wave_count.  Persisted via
    # to_dict as a sorted list; from_dict converts back to a set.
    _pwspray_tested_triples: set = field(default_factory=set)
    # Password-spray hit summaries (issue #69, PR5-de-gate).  One
    # entry per HIT recorded during this engagement; the engine's
    # post-hit authority probe populates ``authority_level`` as one
    # of 'sap_all' / 'privileged' / 'unprivileged' / 'probe_failed'
    # so the GUI can colour the node rim correctly:
    #   sap_all        -> node.pwned = True + red rim (PWNED)
    #   privileged     -> orange rim (working logon + roles, needs
    #                     escalation)
    #   unprivileged   -> yellow rim (working logon but no observed
    #                     authorizations — probably dialog-only)
    #   probe_failed   -> yellow rim (authority unknown)
    # Each entry: {client, user, source_kind, source_sid,
    #              pw_sha256_prefix, authority_level, profiles: list,
    #              roles: list, note: str, ts: iso, run_id: str}
    spray_hit_users: list = field(default_factory=list)

    # Issue #68 — DIAG login-banner scan.
    # ``logon_banner_scan`` is the last-run summary dict (keys: run_id,
    # ts, instance_nr, port, elapsed_s, pair_count, raw_text_bytes,
    # hits_by_severity, loot_text_path, loot_json_path, error_kind,
    # error, terminal).  ``logon_banner_findings`` is the per-finding
    # list from ``scan_text`` (keys: severity, pattern_name, category,
    # match, snippet, offset, context, attack_capability).  Both are
    # overwritten on each rescan — the loot files on disk are the
    # cross-session audit trail.
    logon_banner_scan: dict = field(default_factory=dict)
    logon_banner_findings: list = field(default_factory=list)
    # Issue #322 — SICF / ICM webservice enumeration summary.  Keys:
    # ts (UTC YYYYMMDD_HHMMSS), focused (bool), scanned_ports (list of
    # per-port dicts), total_paths (int), total_hits (int),
    # interesting_hits (capped at 500 — ``truncated=True`` when the
    # cap bit), verb_tampered (int), server_headers (dict),
    # loot_paths (list of per-port 0600 JSON files), truncated (bool),
    # findings_emitted (int), errors (list).
    #
    # Full per-URL dump lives in the loot files — this dict is the
    # state-file-safe summary.  Round-trip pinned by
    # tests/test_sicf_enum_322.py::test_state_backward_compat_322.
    webservice_scan: dict = field(default_factory=dict)
    # Per-port TLS / post-quantum posture from the unauthenticated
    # ClientHello+HRR probe (issue #381).  Keyed by port int; each value is a
    # probe_tls_pq() result dict {tls_version, negotiated_group, group_name,
    # pq_hybrid, cert_curve, cert_sig_alg, classification, ...}.  Distinct
    # from the SCC-style single-handshake fingerprint — this records the
    # NEGOTIATED key-exchange group (the PQ-readiness axis) per endpoint.
    tls_posture: dict = field(default_factory=dict)

    # Computed helpers
    def has_access(self) -> bool:
        """True if we have any working credentials or created users."""
        return self.pwned or any(c.verified for c in self.credentials)

    def is_exploitable(self) -> bool:
        """True if the system can potentially be exploited (GW vuln or creds available)."""
        return self.gw_vulnerable or self.has_access()

    def highest_severity(self) -> Optional[Severity]:
        if not self.findings:
            return None
        return max(f.severity for f in self.findings)

    def instance_nrs(self) -> list:
        return sorted(set(i.instance_nr for i in self.instances if i.instance_nr != "XX"))

    def all_ips(self) -> set:
        ips = set()
        if self.ip:
            ips.add(self.ip)
        for inst in self.instances:
            if inst.ip:
                ips.add(inst.ip)
        return ips

    # ---- Issue #92: per-instance suppression (durable manual cleanup) ----
    @staticmethod
    def _norm_inst_nr(nr) -> str:
        """Canonical compare/key form for an instance number.

        Numeric instance numbers are zero-padded to 2 digits ('4' -> '04')
        so the suppression gate matches regardless of whether a producer
        formats via ``%02d`` or passes the raw string; non-numeric
        sentinels (e.g. 'XX') pass through unchanged.
        """
        s = str(nr or "").strip()
        return s.zfill(2) if s.isdigit() else s

    def is_instance_suppressed(self, nr) -> bool:
        """True if ``nr`` has been operator-suppressed on this node."""
        return self._norm_inst_nr(nr) in self.suppressed_instance_nrs

    def suppress_instance(self, nr) -> int:
        """Record ``nr`` as suppressed, drop its InstanceInfo row(s) and
        reconcile now-stale cached ports.  Returns the number of
        InstanceInfo rows removed from ``self.instances``.

        The removed row(s) are stashed in ``suppressed_instance_cache`` so
        ``unsuppress_instance`` ('restore') can re-add them to System
        Details immediately — an instant undo that needs no re-scan.  Only
        the ROW is cached: node-level vuln scalars/flags are shared state,
        not per-instance, so restoring them per-nr would resurrect a
        finding owned by a different instance or clobber a newer scan's
        verdict.  Restore is therefore purely additive; a vuln flag that
        suppression legitimately cleared is re-confirmed by a re-scan, not
        by undo (conservative — undo can never materialise a false
        finding).
        """
        norm = self._norm_inst_nr(nr)
        removed_rows = [
            i for i in self.instances
            if self._norm_inst_nr(getattr(i, "instance_nr", "")) == norm
        ]
        self.instances = [
            i for i in self.instances
            if self._norm_inst_nr(getattr(i, "instance_nr", "")) != norm
        ]
        removed = len(removed_rows)
        self.suppressed_instance_nrs.add(norm)
        # Cache the removed row(s) for restore.  Overwrite ONLY when this
        # call actually removed rows — a repeat suppress of an already-
        # suppressed nr (removed_rows == []) must not clobber the rows the
        # first removal cached (else restore would re-add nothing).
        if removed_rows:
            self.suppressed_instance_cache[norm] = removed_rows
        self._reconcile_ports_after_suppress(norm)
        return removed

    def unsuppress_instance(self, nr) -> bool:
        """Lift suppression for ``nr`` (operator re-asserting it, e.g. via
        Set Instance Number or the panel 'restore' link) and re-add the
        instance row(s) it removed.  Returns True if ``nr`` was previously
        suppressed.

        Re-adds the cached InstanceInfo row(s) so the instance reappears in
        System Details at once.  Purely additive: a scan may already have
        re-added the row (live lab), so a row whose nr is already present is
        skipped (no duplicate); node-level vuln scalars/flags are left
        exactly as they are (see suppress_instance — undo never resurrects
        or clobbers a finding).
        """
        norm = self._norm_inst_nr(nr)
        was = norm in self.suppressed_instance_nrs
        self.suppressed_instance_nrs.discard(norm)
        cached = self.suppressed_instance_cache.pop(norm, None)
        if cached:
            present = {
                self._norm_inst_nr(getattr(i, "instance_nr", ""))
                for i in self.instances
            }
            for row in cached:
                if self._norm_inst_nr(
                        getattr(row, "instance_nr", "")) not in present:
                    self.instances.append(row)
        return was

    def forget_suppression(self, nr) -> bool:
        """Issue #92 follow-up — discard the suppression record for ``nr``
        (both the ban and the cached row) WITHOUT re-adding anything to
        ``self.instances``.  Returns True iff ``nr`` was previously
        suppressed.

        The distinction from ``unsuppress_instance`` is deliberate: when
        an instance was mis-attributed in the first place (e.g. a port on
        this host that actually belongs to a different SID was folded onto
        NN 01), the operator wants the ban cleared so a follow-up scan can
        re-discover NN 01 from scratch, but does NOT want the stale cached
        row brought back.  Forget is the clean escape hatch for that case.

        Safe to call on a non-suppressed nr (idempotent no-op).  Like
        unsuppress, this never touches node-level vuln scalars/flags —
        those are shared state, never per-instance (see suppress_instance).
        Because ``self.instances`` is untouched, no port reconcile is
        needed either; forget changes only the suppression bookkeeping.
        """
        norm = self._norm_inst_nr(nr)
        was = norm in self.suppressed_instance_nrs
        self.suppressed_instance_nrs.discard(norm)
        self.suppressed_instance_cache.pop(norm, None)
        return was

    def prune_suppressed_instances(self) -> int:
        """Drop any InstanceInfo whose nr is currently suppressed.  Called
        after a wholesale-replace / overwrite producer path (add_node
        carry-forward, deep-rescan) rebuilds the list from fresh scan
        data.  Returns the number of rows pruned.
        """
        if not self.suppressed_instance_nrs:
            return 0
        before = len(self.instances)
        self.instances = [
            i for i in self.instances
            if not self.is_instance_suppressed(getattr(i, "instance_nr", ""))
        ]
        return before - len(self.instances)

    def _suppressed_cache_to_dict(self) -> dict:
        """Serialize the Issue #92 restore undo-cache ({nr: [InstanceInfo]}).
        Kept OUT of ``to_dict``'s own literal so the #218 key-symmetry guard
        keeps scanning only real constructor keys."""
        out = {}
        for k, rows in (self.suppressed_instance_cache or {}).items():
            out[k] = [r.to_dict() for r in (rows or [])]
        return out

    @classmethod
    def _suppressed_cache_from_dict(cls, raw) -> dict:
        """Rehydrate the Issue #92 restore undo-cache from a .sapmap dict,
        tolerating legacy / hand-edited / corrupt shapes without ever
        crashing the whole state load: a non-dict container, a non-list
        entry, a non-dict row, or an InstanceInfo dict missing/invalid
        ``instance_nr``/``ports`` are each skipped — matching the
        robustness of the sibling ``suppressed_instance_nrs`` loader."""
        out = {}
        if not isinstance(raw, dict):
            return out
        for k, rows in raw.items():
            # Tolerate the transient {instances, scalars} shape too.
            if isinstance(rows, dict):
                rows = rows.get("instances", [])
            parsed = []
            if isinstance(rows, list):
                for r in rows:
                    if not isinstance(r, dict):
                        continue
                    try:
                        parsed.append(InstanceInfo.from_dict(r))
                    except (KeyError, ValueError, TypeError):
                        continue
            out[cls._norm_inst_nr(k)] = parsed
        return out

    def _reconcile_ports_after_suppress(self, norm: str) -> None:
        """Clear cached scalar ports that were discovered on the just-
        removed instance, then re-derive the vuln flags.

        A cached scalar port encodes its instance in the last two digits
        (gateway 33NN, internal Message Server 39NN), so a match of
        ``port % 100 == NN`` means the finding belonged to the removed
        instance and is now stale.  Java / ambiguous CVE ports
        (VisualComposer 5NN00, RECON, ICMAD) and the dict-shaped
        icm_ports list are left as-is — their encoding differs and the
        next scan re-derives them.  The paired ``*_vulnerable`` bool is
        handled conservatively by reconcile_vuln_flags (never dropped
        while any locus survives).
        """
        if norm.isdigit():
            nn = int(norm)
            if self.gw_vulnerable_port and self.gw_vulnerable_port % 100 == nn:
                self.gw_vulnerable_port = 0
            if self.ms_port and self.ms_port % 100 == nn:
                self.ms_port = 0
            if (self.cve_2026_58240_ms_port
                    and self.cve_2026_58240_ms_port % 100 == nn):
                self.cve_2026_58240_ms_port = 0
        self.reconcile_vuln_flags()

    def reconcile_vuln_flags(self) -> None:
        """Clear a node-level vuln flag only when NO evidence of it
        remains — neither its cached scalar port NOR any surviving
        instance port of the same family.  Conservative by design: a flag
        with any surviving locus (a non-zero scalar OR a family port on a
        surviving instance) is KEPT, so neither a manual instance cleanup
        nor a scan merge can silently drop a still-valid finding.

        The vuln-defining port frequently lives ONLY in the node-level
        scalar (gw_vulnerable_port / ms_port), never mirrored into any
        instance.ports — so a flag must not be cleared merely because no
        surviving instance happens to carry a family port.  Called after
        suppress (so removing the instance a vuln was confirmed on can
        disable host-level actions once its scalar is cleared) AND after a
        wholesale scan merge re-lights the bool (deep-rescan), keeping the
        flag consistent with the curated instance list.

        Families: gateway = 33NN; Message Server = internal 39NN (plus the
        external 36NN sapms port that set_instance_nr seeds).
        """
        remaining = set()
        for inst in self.instances:
            for p in (inst.ports or {}):
                try:
                    remaining.add(int(p))
                except (TypeError, ValueError):
                    pass
        if (self.gw_vulnerable and not self.gw_vulnerable_port
                and not any(3300 <= p <= 3399 for p in remaining)):
            self.gw_vulnerable = False
        if (self.ms_vulnerable and not self.ms_port
                and not any((3600 <= p <= 3699) or (3900 <= p <= 3999)
                            for p in remaining)):
            self.ms_vulnerable = False

    def all_hostnames(self) -> set:
        names = set()
        if self.hostname:
            names.add(self.hostname.lower())
        return names

    def best_credentials(self) -> Optional[Credentials]:
        """Return the best available credentials (created user preferred)."""
        # Prefer created users (they have SAP_ALL)
        for cu in self.created_users:
            return Credentials(
                username=cu.username,
                password=cu.password,
                client=cu.client,
                instance_nr=cu.instance_nr,
                verified=True,
            )
        # Then verified provided credentials
        for c in self.credentials:
            if c.verified:
                return c
        # Then any credentials
        if self.credentials:
            return self.credentials[0]
        return None

    def recompute_instance_roles(self) -> None:
        """Derive each instance's SAP role (instance_type / role_source) from
        its SAP instance name when known, else from its port fingerprint + the
        node's stack (#248).

        Idempotent and purely derived — safe to call whenever instances change
        or before serialization.  Producers never hand-set instance_type; this
        is the single source of truth.
        """
        stype = (self.system_type or "").upper()
        # SAProuter relays carry no SAP application instances / roles.
        if "SAPROUTER" in stype:
            for inst in self.instances:
                inst.instance_type = ""
                inst.role_source = ""
            return
        for inst in self.instances:
            name_role = _role_from_instance_name(
                getattr(inst, "instance_name", "") or "")
            if name_role:
                inst.instance_type = name_role
                inst.role_source = "name"
            else:
                port_role = _instance_port_role(inst, stype)
                inst.instance_type = port_role
                inst.role_source = "inferred" if port_role else ""
        # Resolve PAS vs AAS node-wide.  Rules, highest-priority first:
        #   1. A legacy central-instance name (DVEBMGS) is ALWAYS the PAS;
        #      every other PAS/AAS on the host becomes AAS.  (A `D` prefix
        #      legitimately applies to either role, but DVEBMGS is the SAP
        #      central instance — SAP imposes no ordering vs `D` instance_nrs,
        #      so a `D00` additional app server next to `DVEBMGS01` must not
        #      demote the central instance by a numeric-rank race (#248
        #      adversarial review, finding #1).)
        #   2. Otherwise the lowest-numbered app server is the PAS.
        #   3. When the rank or the DVEBMGS override demotes a name-derived
        #      role (e.g. `D00` named PAS → AAS because DVEBMGS exists), mark
        #      role_source as `inferred` so the GUI tooltip stays honest
        #      ("Additional Application Server — inferred from ports"
        #      rather than the misleading "— from SAP instance name")
        #      (adversarial review, finding #6).
        app_servers = [i for i in self.instances
                       if i.instance_type in ("PAS", "AAS")]
        if app_servers:
            app_servers.sort(key=lambda i: _inst_nr_sort_key(i.instance_nr))
            dvebmgs = [i for i in app_servers
                       if (getattr(i, "instance_name", "") or "").upper()
                           .startswith("DVEBMGS")]
            pas = dvebmgs[0] if dvebmgs else app_servers[0]
            for inst in app_servers:
                new_role = "PAS" if inst is pas else "AAS"
                if inst.instance_type != new_role and inst.role_source == "name":
                    inst.role_source = "inferred"
                inst.instance_type = new_role

    def to_dict(self) -> dict:
        return {
            "sid": self.sid,
            "system_type": self.system_type,
            "hostname": self.hostname,
            "ip": self.ip,
            "reported_ip": self.reported_ip,
            "instances": [i.to_dict() for i in self.instances],
            "os_type": self.os_type,
            "db_type": self.db_type,
            "kernel": self.kernel,
            "kernel_patch": self.kernel_patch,
            "sap_release": self.sap_release,
            "dbcon_edges": [e.to_dict() for e in (self.dbcon_edges or [])],
            "cua_role": self.cua_role,
            "cua_hashes_harvested": self.cua_hashes_harvested,
            "cua_hash_loot_paths": list(self.cua_hash_loot_paths or []),
            "clients": self.clients,
            "is_production": self.is_production,
            "findings": [f.to_dict() for f in self.findings],
            "has_critical_finding": self.has_critical_finding,
            "pwned": self.pwned,
            "cert_auth_trusted": self.cert_auth_trusted,
            "credentials": [c.to_dict() for c in self.credentials],
            "created_users": [u.to_dict() for u in self.created_users],
            "forged_tickets": [t.to_dict()
                               for t in self.forged_tickets],
            "icm_ports": list(self.icm_ports),
            "sapology_data": self.sapology_data,
            "gw_vulnerable": self.gw_vulnerable,
            "gw_vulnerable_port": self.gw_vulnerable_port,
            "ms_port": self.ms_port,
            "ms_vulnerable": self.ms_vulnerable,
            "ms_acl_protected": self.ms_acl_protected,
            "attacker_ip_override": self.attacker_ip_override,
            "attacker_ip_force":    bool(self.attacker_ip_force),
            "betrusted_our_hostname": self.betrusted_our_hostname,
            "gw_source_ip":         self.gw_source_ip,
            "ms_secure_comms_required": self.ms_secure_comms_required,
            "cve_2025_31324_checked": self.cve_2025_31324_checked,
            "cve_2026_58240_checked": self.cve_2026_58240_checked,
            "cve_2026_58240_vulnerable": self.cve_2026_58240_vulnerable,
            "cve_2026_58240_ms_port": self.cve_2026_58240_ms_port,
            "cve_2026_58240_ascs_identity": self.cve_2026_58240_ascs_identity,
            "cve_2026_58240_registered": self.cve_2026_58240_registered,
            "cve_2026_58240_rogue_port": self.cve_2026_58240_rogue_port,
            "cve_2026_58240_evidence": self.cve_2026_58240_evidence,
            "cve_2025_31324_vulnerable": self.cve_2025_31324_vulnerable,
            "cve_2025_31324_port": self.cve_2025_31324_port,
            "cve_2025_31324_https": self.cve_2025_31324_https,
            "cve_2025_31324_evidence": self.cve_2025_31324_evidence,
            "cve_2025_31324_shells": self.cve_2025_31324_shells,
            "cve_2025_42884_checked": self.cve_2025_42884_checked,
            "cve_2025_42884_vulnerable": self.cve_2025_42884_vulnerable,
            "cve_2025_42884_port": self.cve_2025_42884_port,
            "cve_2025_42884_verdict": self.cve_2025_42884_verdict,
            "cve_2025_42884_operations": self.cve_2025_42884_operations,
            "cve_2025_42884_evidence": self.cve_2025_42884_evidence,
            "cve_2020_6287_checked": self.cve_2020_6287_checked,
            "cve_2020_6287_vulnerable": self.cve_2020_6287_vulnerable,
            "cve_2020_6287_port": self.cve_2020_6287_port,
            "cve_2020_6287_https": self.cve_2020_6287_https,
            "cve_2020_6287_evidence": self.cve_2020_6287_evidence,
            "cve_2022_22536_checked": self.cve_2022_22536_checked,
            "cve_2022_22536_vulnerable": self.cve_2022_22536_vulnerable,
            "cve_2022_22536_port": self.cve_2022_22536_port,
            "cve_2022_22536_https": self.cve_2022_22536_https,
            "cve_2022_22536_evidence": self.cve_2022_22536_evidence,
            "cve_2022_22536_acl_bypass": dict(self.cve_2022_22536_acl_bypass or {}),
            "is_web_dispatcher": self.is_web_dispatcher,
            "wd_cache_enabled": self.wd_cache_enabled,
            "wd_cache_evidence": self.wd_cache_evidence,
            "wd_backends": list(self.wd_backends or []),
            "discovered_via_wd_sid": self.discovered_via_wd_sid,
            "telnet_override": self.telnet_override,
            "java_deploy_blocked": self.java_deploy_blocked,
            "java_secstore_checked": self.java_secstore_checked,
            "java_secstore_version": self.java_secstore_version,
            "java_secstore_algorithm": self.java_secstore_algorithm,
            "java_secstore_entries": self.java_secstore_entries,
            "java_ume_jsps": self.java_ume_jsps,
            "java_destinations": self.java_destinations,
            "secstore_entries": self.secstore_entries,
            "soap_consumer_bindings": self.soap_consumer_bindings,
            "impact_results": self.impact_results,
            "saprouter": self.saprouter,
            "saprouter_info": self.saprouter_info,
            "snc_info": dict(self.snc_info or {}),
            "snc_partnername": self.snc_partnername,
            "snc_posture": self.snc_posture,
            "ms_info_leak": dict(self.ms_info_leak or {}),
            "wsrfc_checked": self.wsrfc_checked,
            "wsrfc_available": self.wsrfc_available,
            "wsrfc_info": dict(self.wsrfc_info or {}),
            "wsrfc_override": self.wsrfc_override,
            "wsrfc_rfcdes_entries": list(self.wsrfc_rfcdes_entries),
            "wsrfc_tls_verify": self.wsrfc_tls_verify,
            "wsrfc_disabled": self.wsrfc_disabled,
            "wsrfc_opt_in": self.wsrfc_opt_in,
            "wsrfc_last_dial_error": self.wsrfc_last_dial_error,
            "scc_links": list(self.scc_links),
            "rfcsysacl_entries": list(self.rfcsysacl_entries),
            "sapsys_cert_subject_dn": self.sapsys_cert_subject_dn,
            "sapsys_cert_issuer_dn": self.sapsys_cert_issuer_dn,
            "sapsys_cert_serial": self.sapsys_cert_serial,
            "telemetry_profile": (self.telemetry_profile.to_dict()
                                   if self.telemetry_profile else None),
            "position": list(self.position) if self.position else None,
            "copyfail_vulnerable": self.copyfail_vulnerable,
            "copyfail_root_obtained": self.copyfail_root_obtained,
            "copyfail_kernel": self.copyfail_kernel,
            "dirtyfrag_vulnerable": self.dirtyfrag_vulnerable,
            "dirtyfrag_root_obtained": self.dirtyfrag_root_obtained,
            "dirtyfrag_kernel": self.dirtyfrag_kernel,
            "peditcow_vulnerable": self.peditcow_vulnerable,
            "peditcow_root_obtained": self.peditcow_root_obtained,
            "peditcow_kernel": self.peditcow_kernel,
            "dirtywrap_vulnerable": self.dirtywrap_vulnerable,
            "dirtywrap_root_obtained": self.dirtywrap_root_obtained,
            "dirtywrap_kernel": self.dirtywrap_kernel,
            "death_star_hook_pid": self.death_star_hook_pid,
            "linux_lpe_method": self.linux_lpe_method,
            "ssh_keys_harvested": self.ssh_keys_harvested,
            "ssh_keys_planted": self.ssh_keys_planted,
            "ssh_access": self.ssh_access or [],
            "miniplasma_vulnerable": self.miniplasma_vulnerable,
            "miniplasma_system_obtained": self.miniplasma_system_obtained,
            "miniplasma_os_build": self.miniplasma_os_build,
            "godpotato_vulnerable": self.godpotato_vulnerable,
            "godpotato_system_obtained": self.godpotato_system_obtained,
            "godpotato_os_build": self.godpotato_os_build,
            "godpotato_has_impersonate": self.godpotato_has_impersonate,
            "efspotato_vulnerable": self.efspotato_vulnerable,
            "efspotato_system_obtained": self.efspotato_system_obtained,
            "efspotato_os_build": self.efspotato_os_build,
            "efspotato_has_impersonate": self.efspotato_has_impersonate,
            "windows_lpe_method": self.windows_lpe_method,
            "dpmon_sap_star_available": self.dpmon_sap_star_available,
            "dpmon_sap_star_used": self.dpmon_sap_star_used,
            "discovered_via_btp": self.discovered_via_btp,
            "discovered_via_rfc_g": self.discovered_via_rfc_g,
            "discovered_via_dbcon": self.discovered_via_dbcon,
            "dbcon_parent_sid": self.dbcon_parent_sid,
            "dbcon_parent_con_name": self.dbcon_parent_con_name,
            "sysinfo_source": self.sysinfo_source,
            "discovered_via_tms": self.discovered_via_tms,
            "discovered_via_xml": self.discovered_via_xml,
            "discovered_via_colocation": self.discovered_via_colocation,
            "colocated_sids": list(self.colocated_sids),
            "tms_parent_sid": self.tms_parent_sid,
            "is_tms_controller": self.is_tms_controller,
            "tms_domain": self.tms_domain,
            "tms_destinations": [d.to_dict() for d in (self.tms_destinations or [])],
            "oauth2_profiles": list(self.oauth2_profiles),
            "oa2c_test_results": list(self.oa2c_test_results),
            "usrextid_entries": list(self.usrextid_entries),
            "usrextid_read_at": self.usrextid_read_at,
            "pp_impersonation": dict(self.pp_impersonation or {}),
            "pp_verification": dict(self.pp_verification or {}),
            "pp_verification_confirmed": self.pp_verification_confirmed,
            "capability_results": list(self.capability_results),
            "capability_row_counts": dict(self.capability_row_counts),
            "lockout_profile": dict(self.lockout_profile or {}),
            "spray_last_run": dict(self.spray_last_run or {}),
            "spray_purple_signals": list(self.spray_purple_signals or []),
            "_pwspray_tested_triples": sorted(
                self._pwspray_tested_triples or set()),
            "spray_hit_users": list(self.spray_hit_users or []),
            "logon_banner_scan": dict(self.logon_banner_scan or {}),
            "logon_banner_findings": list(
                self.logon_banner_findings or []),
            "webservice_scan": dict(self.webservice_scan or {}),
            "tls_posture": {str(k): v for k, v in (self.tls_posture or {}).items()},
            "suppressed_instance_nrs": sorted(
                self.suppressed_instance_nrs or set()),
            "suppressed_instance_cache": self._suppressed_cache_to_dict(),
        }

    @classmethod
    def from_dict(cls, d: dict) -> SAPNode:
        node = cls(
            sid=d["sid"],
            system_type=d.get("system_type", ""),
            hostname=d.get("hostname", ""),
            ip=d.get("ip", ""),
            reported_ip=d.get("reported_ip", ""),
            instances=[InstanceInfo.from_dict(i) for i in d.get("instances", [])],
            os_type=d.get("os_type", ""),
            db_type=d.get("db_type", ""),
            kernel=d.get("kernel", ""),
            kernel_patch=d.get("kernel_patch", ""),
            sap_release=d.get("sap_release", ""),
            dbcon_edges=[DBCONConnection.from_dict(e)
                         for e in d.get("dbcon_edges", [])],
            cua_role=d.get("cua_role", "") or "",
            cua_hashes_harvested=bool(d.get("cua_hashes_harvested", False)),
            cua_hash_loot_paths=list(d.get("cua_hash_loot_paths", []) or []),
            clients=d.get("clients", []),
            is_production=d.get("is_production", False),
            findings=[Finding.from_dict(f) for f in d.get("findings", [])],
            has_critical_finding=d.get("has_critical_finding", False),
            pwned=d.get("pwned", False),
            cert_auth_trusted=d.get("cert_auth_trusted", False),
            credentials=[Credentials.from_dict(c) for c in d.get("credentials", [])],
            created_users=[CreatedUser.from_dict(u) for u in d.get("created_users", [])],
            forged_tickets=[ForgedTicket.from_dict(t)
                            for t in d.get("forged_tickets", [])],
            icm_ports=list(d.get("icm_ports", [])),
            sapology_data=d.get("sapology_data", {}),
            gw_vulnerable=d.get("gw_vulnerable", False),
            gw_vulnerable_port=d.get("gw_vulnerable_port", 0),
            ms_port=d.get("ms_port", 0),
            ms_vulnerable=d.get("ms_vulnerable", False),
            ms_acl_protected=d.get("ms_acl_protected", False),
            attacker_ip_override=d.get("attacker_ip_override", "") or "",
            attacker_ip_force=bool(d.get("attacker_ip_force", False)),
            betrusted_our_hostname=d.get("betrusted_our_hostname", "") or "",
            gw_source_ip=d.get("gw_source_ip", "") or "",
            ms_secure_comms_required=d.get("ms_secure_comms_required", False),
            cve_2025_31324_checked=d.get("cve_2025_31324_checked", False),
            cve_2026_58240_checked=d.get("cve_2026_58240_checked", False),
            cve_2026_58240_vulnerable=d.get("cve_2026_58240_vulnerable", False),
            cve_2026_58240_ms_port=d.get("cve_2026_58240_ms_port", 0),
            cve_2026_58240_ascs_identity=d.get("cve_2026_58240_ascs_identity", ""),
            cve_2026_58240_registered=d.get("cve_2026_58240_registered", False),
            cve_2026_58240_rogue_port=d.get("cve_2026_58240_rogue_port", 0),
            cve_2026_58240_evidence=d.get("cve_2026_58240_evidence", ""),
            cve_2025_31324_vulnerable=d.get("cve_2025_31324_vulnerable", False),
            cve_2025_31324_port=d.get("cve_2025_31324_port", 0),
            cve_2025_31324_https=d.get("cve_2025_31324_https", False),
            cve_2025_31324_evidence=d.get("cve_2025_31324_evidence", ""),
            cve_2025_31324_shells=d.get("cve_2025_31324_shells", []),
            cve_2025_42884_checked=d.get("cve_2025_42884_checked", False),
            cve_2025_42884_vulnerable=d.get("cve_2025_42884_vulnerable", False),
            cve_2025_42884_port=d.get("cve_2025_42884_port", 0),
            cve_2025_42884_verdict=d.get("cve_2025_42884_verdict", ""),
            cve_2025_42884_operations=d.get("cve_2025_42884_operations", []),
            cve_2025_42884_evidence=d.get("cve_2025_42884_evidence", ""),
            cve_2020_6287_checked=d.get("cve_2020_6287_checked", False),
            cve_2020_6287_vulnerable=d.get("cve_2020_6287_vulnerable", False),
            cve_2020_6287_port=d.get("cve_2020_6287_port", 0),
            cve_2020_6287_https=d.get("cve_2020_6287_https", False),
            cve_2020_6287_evidence=d.get("cve_2020_6287_evidence", ""),
            cve_2022_22536_checked=d.get("cve_2022_22536_checked", False),
            cve_2022_22536_vulnerable=d.get("cve_2022_22536_vulnerable", False),
            cve_2022_22536_port=d.get("cve_2022_22536_port", 0),
            cve_2022_22536_https=d.get("cve_2022_22536_https", False),
            cve_2022_22536_evidence=d.get("cve_2022_22536_evidence", ""),
            cve_2022_22536_acl_bypass=d.get("cve_2022_22536_acl_bypass", {}),
            is_web_dispatcher=d.get("is_web_dispatcher", False),
            wd_cache_enabled=d.get("wd_cache_enabled", False),
            wd_cache_evidence=d.get("wd_cache_evidence", ""),
            wd_backends=d.get("wd_backends", []),
            discovered_via_wd_sid=d.get("discovered_via_wd_sid", ""),
            telnet_override=d.get("telnet_override", ""),
            java_deploy_blocked=d.get("java_deploy_blocked", False),
            java_secstore_checked=d.get("java_secstore_checked", False),
            java_secstore_version=d.get("java_secstore_version", ""),
            java_secstore_algorithm=d.get("java_secstore_algorithm", ""),
            java_secstore_entries=d.get("java_secstore_entries", []),
            java_ume_jsps=d.get("java_ume_jsps", []),
            java_destinations=d.get("java_destinations", []),
            secstore_entries=d.get("secstore_entries", []),
            soap_consumer_bindings=d.get("soap_consumer_bindings", []),
            impact_results=d.get("impact_results", []),
            saprouter=d.get("saprouter", ""),
            saprouter_info=d.get("saprouter_info", {}),
            snc_info=dict(d.get("snc_info", {})),
            snc_partnername=d.get("snc_partnername", ""),
            snc_posture=d.get("snc_posture", ""),
            ms_info_leak=dict(d.get("ms_info_leak", {})),
            wsrfc_checked=d.get("wsrfc_checked", False),
            wsrfc_available=d.get("wsrfc_available", False),
            wsrfc_info=dict(d.get("wsrfc_info", {})),
            wsrfc_override=d.get("wsrfc_override", ""),
            wsrfc_rfcdes_entries=list(d.get("wsrfc_rfcdes_entries", [])),
            wsrfc_tls_verify=d.get("wsrfc_tls_verify", True),
            wsrfc_disabled=d.get("wsrfc_disabled", False),
            wsrfc_opt_in=d.get("wsrfc_opt_in", False),
            wsrfc_last_dial_error=d.get("wsrfc_last_dial_error", ""),
            scc_links=list(d.get("scc_links", [])),
            rfcsysacl_entries=list(d.get("rfcsysacl_entries", [])),
            sapsys_cert_subject_dn=d.get("sapsys_cert_subject_dn", ""),
            sapsys_cert_issuer_dn=d.get("sapsys_cert_issuer_dn", ""),
            sapsys_cert_serial=d.get("sapsys_cert_serial", ""),
            usrextid_entries=list(d.get("usrextid_entries", []) or []),
            # USREXTID / PP-impersonation cluster — to_dict() has always
            # serialized these, but from_dict() dropped them, so a reload
            # lost the "last read" timestamp and the whole PP-impersonation
            # analysis (which the #167 Phase-F report renders).  Restored
            # alongside the #218 dedup since the round-trip test surfaced it.
            usrextid_read_at=d.get("usrextid_read_at", "") or "",
            pp_impersonation=dict(d.get("pp_impersonation") or {}),
            pp_verification=dict(d.get("pp_verification") or {}),
            pp_verification_confirmed=d.get("pp_verification_confirmed", False),
            telemetry_profile=(
                AbapTelemetryProfile.from_dict(d["telemetry_profile"])
                if d.get("telemetry_profile") else None),
            position=tuple(d["position"]) if d.get("position") else None,
            copyfail_vulnerable=d.get("copyfail_vulnerable", False),
            copyfail_root_obtained=d.get("copyfail_root_obtained", False),
            copyfail_kernel=d.get("copyfail_kernel", ""),
            dirtyfrag_vulnerable=d.get("dirtyfrag_vulnerable", False),
            dirtyfrag_root_obtained=d.get("dirtyfrag_root_obtained", False),
            dirtyfrag_kernel=d.get("dirtyfrag_kernel", ""),
            peditcow_vulnerable=d.get("peditcow_vulnerable", False),
            peditcow_root_obtained=d.get("peditcow_root_obtained", False),
            peditcow_kernel=d.get("peditcow_kernel", ""),
            dirtywrap_vulnerable=d.get("dirtywrap_vulnerable", False),
            dirtywrap_root_obtained=d.get("dirtywrap_root_obtained", False),
            dirtywrap_kernel=d.get("dirtywrap_kernel", ""),
            death_star_hook_pid=int(d.get("death_star_hook_pid", 0) or 0),
            linux_lpe_method=d.get("linux_lpe_method", ""),
            ssh_keys_harvested=d.get("ssh_keys_harvested", False),
            ssh_keys_planted=d.get("ssh_keys_planted", False),
            ssh_access=d.get("ssh_access") or None,
            miniplasma_vulnerable=d.get("miniplasma_vulnerable", False),
            miniplasma_system_obtained=d.get(
                "miniplasma_system_obtained", False),
            miniplasma_os_build=d.get("miniplasma_os_build", ""),
            godpotato_vulnerable=d.get("godpotato_vulnerable", False),
            godpotato_system_obtained=d.get(
                "godpotato_system_obtained", False),
            godpotato_os_build=d.get("godpotato_os_build", ""),
            godpotato_has_impersonate=d.get(
                "godpotato_has_impersonate", False),
            efspotato_vulnerable=d.get("efspotato_vulnerable", False),
            efspotato_system_obtained=d.get(
                "efspotato_system_obtained", False),
            efspotato_os_build=d.get("efspotato_os_build", ""),
            efspotato_has_impersonate=d.get(
                "efspotato_has_impersonate", False),
            windows_lpe_method=d.get("windows_lpe_method", ""),
            dpmon_sap_star_available=d.get(
                "dpmon_sap_star_available", False),
            dpmon_sap_star_used=d.get("dpmon_sap_star_used", False),
            discovered_via_btp=d.get("discovered_via_btp", False),
            discovered_via_rfc_g=d.get("discovered_via_rfc_g", False),
            discovered_via_dbcon=d.get("discovered_via_dbcon", False),
            dbcon_parent_sid=d.get("dbcon_parent_sid", ""),
            dbcon_parent_con_name=d.get("dbcon_parent_con_name", ""),
            sysinfo_source=d.get("sysinfo_source", ""),
            discovered_via_tms=d.get("discovered_via_tms", False),
            discovered_via_xml=d.get("discovered_via_xml", False),
            discovered_via_colocation=d.get("discovered_via_colocation", False),
            colocated_sids=list(d.get("colocated_sids", [])),
            tms_parent_sid=d.get("tms_parent_sid", ""),
            is_tms_controller=d.get("is_tms_controller", False),
            tms_domain=d.get("tms_domain", ""),
            tms_destinations=[TMSDestination.from_dict(t)
                for t in d.get("tms_destinations", [])],
            oauth2_profiles=list(d.get("oauth2_profiles", [])),
            oa2c_test_results=list(d.get("oa2c_test_results", [])),
            capability_results=list(d.get("capability_results", [])),
            capability_row_counts=dict(
                d.get("capability_row_counts", {})),
            lockout_profile=dict(d.get("lockout_profile", {})),
            spray_last_run=dict(d.get("spray_last_run", {})),
            spray_purple_signals=list(d.get("spray_purple_signals", [])),
            _pwspray_tested_triples=set(
                d.get("_pwspray_tested_triples", []) or []),
            spray_hit_users=list(
                d.get("spray_hit_users", []) or []),
            logon_banner_scan=dict(d.get("logon_banner_scan", {}) or {}),
            logon_banner_findings=list(
                d.get("logon_banner_findings", []) or []),
            webservice_scan=dict(d.get("webservice_scan", {}) or {}),
            tls_posture={_tls_posture_key(k): v
                         for k, v in (d.get("tls_posture", {}) or {}).items()},
            suppressed_instance_nrs=set(
                cls._norm_inst_nr(x)
                for x in (d.get("suppressed_instance_nrs", []) or [])),
            suppressed_instance_cache=cls._suppressed_cache_from_dict(
                d.get("suppressed_instance_cache", {})),
        )
        return node


# ---------------------------------------------------------------------------
# DBCONConnection — an external DB the source ABAP calls via NATIVE_SQL.
# Discovered by pairing RSECTAB `/DBCON/<CONNAME>` entries with the
# DBCON table row of the same CON_NAME.  When the paired credential
# opens successfully and the target schema carries USR02, SAPMAP can
# create SAPMAP00 there directly via the DB driver — no RFC hop, no
# SAPXPG on the target.  Non-SAP targets get a data-dump path.  Issue #21.
# ---------------------------------------------------------------------------

@dataclass
class DBCONConnection:
    source_sid:   str = ""     # SID of the ABAP node that owns this DBCON entry
    con_name:     str = ""     # /DBCON/<con_name>  — DBCON.CON_NAME
    dbms:         str = ""     # HDB | ORA | MSS | DB6 | ADA | SYB (upper)
    host:         str = ""     # parsed from DBCON.CON_ENV
    port:         int = 0
    user:         str = ""     # DBCON.USER_NAME
    password:     str = ""     # from RSECTAB (plaintext — matches secstore precedent)
    dbname:       str = ""     # HANA MDC tenant / DB2 DB name / MSSQL initial catalog
    tested:       bool = False
    reachable:    bool = False
    is_sap_shape: bool = False  # target schema has USR02 → SAP-side DB
    # WHY we came to the SAP-shape verdict.  One of:
    #   "usr02_present"    — probe ran, USR02 found (definitive SAP)
    #   "usr02_missing"    — HANA 259 invalid_table (definitive non-SAP)
    #   "no_permission"    — HANA 258 insufficient_privilege (INCONCLUSIVE)
    #   "unknown_error"    — probe raised, unrecognised error code
    #   ""                 — not yet probed
    sap_shape_reason: str = ""
    target_sid:   str = ""     # T000-SYSID on the other side (once tested)
    pwned:        bool = False  # SAPMAP00 created on the target via direct SQL
    error:        str = ""
    tested_at:    str = ""
    # Non-SAP data-extraction: cached table enumeration from
    # SYS.M_TABLES (HANA), populated by dbcon/enumerate_tables.
    # Each row: {schema, table, rows, table_type}
    enumerated_tables: list = field(default_factory=list)
    # HANA reconnaissance sweep results (M_LICENSE, M_HOST_INFORMATION,
    # M_DATABASE, M_SYSTEM_LIMITS...) — keyed dict of facts populated
    # by dbcon/recon_sweep.
    recon_facts: dict = field(default_factory=dict)
    # Loot file path if we've dumped USR02 hashes from this target.
    usr02_hashes_loot_path: str = ""

    def to_dict(self) -> dict:
        return {
            "source_sid":   self.source_sid,
            "con_name":     self.con_name,
            "dbms":         self.dbms,
            "host":         self.host,
            "port":         self.port,
            "user":         self.user,
            "password":     self.password,
            "dbname":       self.dbname,
            "tested":       self.tested,
            "reachable":    self.reachable,
            "is_sap_shape": self.is_sap_shape,
            "sap_shape_reason": self.sap_shape_reason,
            "target_sid":   self.target_sid,
            "pwned":        self.pwned,
            "error":        self.error,
            "tested_at":    self.tested_at,
            "enumerated_tables": list(self.enumerated_tables or []),
            "recon_facts": dict(self.recon_facts or {}),
            "usr02_hashes_loot_path": self.usr02_hashes_loot_path,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "DBCONConnection":
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in known})


# ---------------------------------------------------------------------------
# TMSDestination — a TMSADM RFC destination for the CTS/TMS pivot
# (CTS/TMS epic Bundle 1).  Pairs a /RFC/TMSADM@<SID>.DOMAIN_<X>
# RSECTAB entry with a row in TMSCSYS (transport-system config)
# so we know host + client + controller flag for each domain member.
# ---------------------------------------------------------------------------

@dataclass
class TMSDestination:
    source_sid:     str = ""    # owner ABAP that has /RFC/TMSADM@... in RSECTAB
    target_sid:     str = ""    # TMSADM@<SID> — the transport-domain member
    target_host:    str = ""    # from TMSCSYS.HOSTNAME / SYS_NAME
    target_client:  str = "000" # TMSADM lives in 000 by convention
    domain:         str = ""    # transport domain (TMSMCONF.DOMAIN)
    is_controller:  bool = False  # this target owns TMS config for the domain
    password:       str = ""    # from RSECTAB (plaintext — same precedent as DBCON)
    tested:         bool = False
    logon_ok:       bool = False
    tmsadm_roles:   list = field(default_factory=list)   # profile names observed
    tmsadm_has_sap_all: bool = False
    buffer_count:   int = 0     # pending imports on target (TMSBUFFER count)
    recent_transports: list = field(default_factory=list)  # E070/E071 rows
    pwned:          bool = False   # write primitive succeeded (Bundle 2)
    error:          str = ""
    tested_at:      str = ""

    # Fallback reachability — when TMSADM logon fails (wrong password,
    # user locked, S_RFC missing) but another credential we already
    # hold DID succeed against the target host + client 000, we record
    # it here.  This proves the host is up and gives us an alternative
    # path (e.g. SAPMAP00 → BAPI_USER_CREATE1, or OS-exec via a
    # privileged user).  ``logon_ok`` stays False in this case — only
    # TMSADM logon success sets logon_ok True.
    host_reachable: bool = False
    reachable_via:  str = ""    # "<user>@<client>" or "" if not reached
    fallback_error: str = ""    # last fallback error if none worked

    # STMS Secure-Trust bypass (SINSON=1 landscapes).  When the
    # domain enforces "caller username must exist in target client
    # 000", we run a test-import via XBP as a candidate user; the
    # first one that both (a) satisfies the target's trust check
    # AND (b) actually lands the transport gets pinned here.
    # Subsequent Propagate runs against this destination reuse the
    # same impersonation user automatically — no re-picker.
    # Empty means "not yet tested" or "SINSON=0 (no need)".
    impersonation_user:   str = ""
    impersonation_verified_at: str = ""
    sinson_active:        bool = False   # cached TMSMCONF.SINSON

    def to_dict(self) -> dict:
        return {
            "source_sid":     self.source_sid,
            "target_sid":     self.target_sid,
            "target_host":    self.target_host,
            "target_client":  self.target_client,
            "domain":         self.domain,
            "is_controller":  self.is_controller,
            "password":       self.password,
            "tested":         self.tested,
            "logon_ok":       self.logon_ok,
            "tmsadm_roles":   list(self.tmsadm_roles or []),
            "tmsadm_has_sap_all": self.tmsadm_has_sap_all,
            "buffer_count":   self.buffer_count,
            "recent_transports": list(self.recent_transports or []),
            "pwned":          self.pwned,
            "error":          self.error,
            "tested_at":      self.tested_at,
            "host_reachable": self.host_reachable,
            "reachable_via":  self.reachable_via,
            "fallback_error": self.fallback_error,
            "impersonation_user":       self.impersonation_user,
            "impersonation_verified_at": self.impersonation_verified_at,
            "sinson_active":            self.sinson_active,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "TMSDestination":
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in known})


# ---------------------------------------------------------------------------
# RFCConnection — a Type-3 RFC destination link between two systems
# ---------------------------------------------------------------------------

@dataclass
class RFCConnection:
    """A Type-3 (ABAP) RFC connection between two SAP systems."""

    source_sid: str
    source_host: str
    target_sid: str = ""
    target_host: str = ""
    target_ip: str = ""
    reported_ip: str = ""       # target's self-reported IP (RFCIPADDR) when it
                                # differs from the reachable target_host/target_ip
    target_instance_nr: str = ""
    destination_name: str = ""
    rfc_user: str = ""
    client: str = ""

    # User authorization details (from BAPI_USER_GET_DETAIL)
    profiles: list = field(default_factory=list)       # profile names
    roles: list = field(default_factory=list)           # ACTIVITYGROUPS
    has_sap_all: bool = False
    user_detail_error: str = ""  # e.g. "No authorization for BAPI_USER_GET_DETAIL"

    # Fine-grained "can this RFC user create a target-side user?"
    # reach signal — issue #23.  Distinct from has_sap_all so a user
    # who holds S_USER_GRP + S_USER_PRO without SAP_ALL still lights
    # up the Create Remote User path.  None = never probed.
    can_create_user:      Optional[bool] = None
    can_assign_sap_all:   Optional[bool] = None    # S_USER_PRO 22/SAP_ALL
    can_assign_role:      Optional[bool] = None    # S_USER_AGR 22/*
    create_user_probe:    str = ""    # "sap_all" | "role_heuristic"
                                       # | "authority_check" | "canary"
    create_user_evidence: str = ""    # human-readable reason
    create_user_probe_at: str = ""    # ISO timestamp of last probe
    create_user_probe_error: str = ""

    # /SDF/RFC_CHECK results
    logon_successful: bool = False
    logon_tested: bool = False   # True after explicit logon test (Test RFCs)
    ping_ok: bool = False
    latency_ms: int = 0
    check_error: str = ""
    tested: bool = False

    # sapxpg remote test
    sapxpg_remote_works: bool = False

    # Trusted RFC
    trusted_system: bool = False     # SM59 "Trusted System" flag set on this destination
    trust_type: str = ""             # "" | "trusted_rfc" | "strustsso2"

    # Connection type.  Default "rfc" covers classic Type-3 RFC plus
    # Type-T (where sapxpg_remote_works is the active marker).  "http"
    # is set for AS Java HTTP destinations pulled from J2EE_CONFIGENTRY
    # — Java→Java admin / service calls using BASICAUTH etc.  "wsrfc"
    # (issue #305 PR 3) tags SM59 type-W destinations — RFC over
    # WebSocket.  A wsRFC destination uses the same ABAP ``CALL FUNCTION``
    # dispatch as a classic Type-3 call (``is_rfc_like()`` returns True)
    # but the transport is HTTPS/WSS on ``/sap/bc/rfc`` instead of CPIC
    # on 33NN.  Use the ``is_wsrfc`` / ``is_http_like`` / ``is_rfc_like``
    # helpers below rather than open-coding string comparisons so new
    # conn_type values pick up the right semantics automatically.
    conn_type: str = "rfc"          # "rfc" | "http" | "wsrfc"
    # Raw RFCTYPE from the SM59 / RFCDES row.  Kept separately from
    # conn_type so the operator can tell "G = HTTP to external
    # server" apart from "H = HTTP to ABAP system" — the
    # exploitation surface differs (H targets can do SOAP-RFC
    # RFC_PING; G targets typically can't).  Empty when the
    # connection wasn't sourced from an RFCDES row (e.g. BTP
    # destination-service enumeration, Java SecStoreFS parse).
    rfc_type: str = ""              # "3" | "G" | "H" | "T" | "L" | ""
    http_url: str = ""              # full target URL for HTTP destinations
    http_auth_type: str = ""        # BASICAUTHENTICATION | SSO2 | X509 | NONE
    # STRUST SSL Client Application (PSE name).  Populated from the
    # RFCOPTIONS ``t=`` field for cert-authenticated Type G/H rows —
    # e.g. ``DFAULT`` for the standard SSL Client PSE.  When set,
    # ``http_auth_type`` is ``X509`` and the destination authenticates
    # via that PSE's client cert instead of a stored password.  Enables
    # kernel-proxied HTTP calls through HTTP_CLIENT_CREATE_BY_DESTINATION
    # without ever handling the private key ourselves.
    http_cert_pse: str = ""
    http_proxy: str = ""            # "host:port" if the destination uses one
    # Target platform stack for HTTP destinations.  BTP-sourced edges
    # carry this from the destination's sap-platform additional
    # property ("ABAP" | "JAVA"); on-prem-sourced edges may leave it
    # empty.  Used by the HTTP modal to render platform-specific
    # exploitation tips and to decide whether to fetch ABAP profiles
    # after a successful basic-auth probe.
    http_target_platform: str = ""

    # SecStore
    secstore_password: str = ""  # Decrypted password from RSECTAB (if matched)

    # Phase 3a: True when SOAP-RFC RFC_PING with conn.rfc_user +
    # secstore_password succeeded against the target's ICM HTTP port.
    # Distinguishes the "credentials work over HTTP" state from the
    # stronger has_sap_all (which requires a profile read we don't yet
    # have an HTTP equivalent for — that's Phase 3b).
    soap_rfc_verified: bool = False

    # Type G / HTTP-destination target classification.  Populated by
    # _classify_type_g_target during _build_rfcdes_conn so downstream
    # code can route: SAPControl+<sid>adm gets an OS-exec path, ADS
    # gets the Note 1177315 test interpretation, BTP-shaped hosts get
    # the BTPDISC materialisation.
    #
    #   os_access_type — highest-value classification:
    #     "sapcontrol_sidadm"  — /SAPControl.CGI + <sid>adm user
    #                              → OS shell one hop away via OSExecute
    #     "sapcontrol_generic" — /SAPControl.CGI, non-sidadm user
    #     "hostagent_sapadm"   — /SAPHostControl.CGI + sapadm user
    #                              → OS shell for EVERY SID on the host
    #     ""                    — regular Type G
    #   is_ads_dest — Adobe Document Services (Note 1177315 applies)
    #   is_btp_dest — target hostname matches *.hana.ondemand.com
    #                  → materialise as BTPDISC_ placeholder, not RFCDISC_
    #   http_status — last-observed HTTP status from a test/probe
    #   note_1177315_hit — True when a 4xx/5xx test result was
    #                       reinterpreted as "target answered" per
    #                       Note 1177315
    #   os_exec_verified — True after a live OSExecute call returned
    #                       exit code 0 against SAPControl / Host Agent
    os_access_type: str = ""
    is_ads_dest: bool = False
    is_btp_dest: bool = False
    http_status: int = 0
    note_1177315_hit: bool = False
    os_exec_verified: bool = False
    # Which SOAP channel actually confirmed OS execution.  "" (unknown /
    # legacy field), "sapcontrol" (SAPControl OSExecute), or "ctcws"
    # (CTCWebService/FileSystemConfig).  Lets the auth-probe pass in
    # AutoPwn Phase 3 skip re-verification when a prior wave already
    # confirmed the channel, and lets execute_os_command pick the
    # cached pivot without re-detecting.
    os_exec_channel: str = ""
    # OS detected via the Test Connection uname probe: "unix" | "windows" | "".
    # Empty when the probe hasn't run yet OR failed inconclusively;
    # the OSExecute wrap layer falls back to target_node.os_type in
    # that case.  Populated by sapcontrol_auth_probe stage 3.
    target_os_hint: str = ""

    def risk_level(self) -> str:
        """Return risk assessment for this connection.

        os_exec_verified beats has_sap_all: SAP_ALL is
        application-level (still gated by S_RFC / S_TCODE and the ABAP
        auth engine), while a proven OSExecute channel gives shell as
        <sid>adm on the target host — full kernel-level control,
        bypasses the entire SAP auth model.
        """
        if self.os_exec_verified:
            return "CRITICAL"
        if self.has_sap_all and self.logon_successful:
            return "CRITICAL"
        if self.trusted_system:
            return "HIGH"
        if self.logon_successful:
            return "MEDIUM"
        if self.tested and not self.logon_successful:
            return "LOW"
        return "UNKNOWN"

    def to_dict(self) -> dict:
        return {
            "source_sid": self.source_sid,
            "source_host": self.source_host,
            "target_sid": self.target_sid,
            "target_host": self.target_host,
            "target_ip": self.target_ip,
            "reported_ip": self.reported_ip,
            "target_instance_nr": self.target_instance_nr,
            "destination_name": self.destination_name,
            "rfc_user": self.rfc_user,
            "client": self.client,
            "profiles": self.profiles,
            "roles": self.roles,
            "has_sap_all": self.has_sap_all,
            "user_detail_error": self.user_detail_error,
            "logon_successful": self.logon_successful,
            "logon_tested": self.logon_tested,
            "ping_ok": self.ping_ok,
            "latency_ms": self.latency_ms,
            "check_error": self.check_error,
            "tested": self.tested,
            "sapxpg_remote_works": self.sapxpg_remote_works,
            "trusted_system": self.trusted_system,
            "trust_type": self.trust_type,
            "conn_type": self.conn_type,
            "http_url": self.http_url,
            "http_auth_type": self.http_auth_type,
            "http_cert_pse": self.http_cert_pse,
            "http_proxy": self.http_proxy,
            "http_target_platform": self.http_target_platform,
            "secstore_password": self.secstore_password,
            "soap_rfc_verified": self.soap_rfc_verified,
            "os_access_type": self.os_access_type,
            "is_ads_dest": self.is_ads_dest,
            "is_btp_dest": self.is_btp_dest,
            "http_status": self.http_status,
            "note_1177315_hit": self.note_1177315_hit,
            "os_exec_verified": self.os_exec_verified,
            "os_exec_channel": self.os_exec_channel,
            "rfc_type": self.rfc_type,
            "target_os_hint": self.target_os_hint,
            "can_create_user": self.can_create_user,
            "can_assign_sap_all": self.can_assign_sap_all,
            "can_assign_role": self.can_assign_role,
            "create_user_probe": self.create_user_probe,
            "create_user_evidence": self.create_user_evidence,
            "create_user_probe_at": self.create_user_probe_at,
            "create_user_probe_error": self.create_user_probe_error,
        }

    @classmethod
    def from_dict(cls, d: dict) -> RFCConnection:
        # Filter out unknown keys for forward compatibility
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in known})


# ---------------------------------------------------------------------------
# RFCConnection transport-kind predicates (issue #305 PR 3)
# ---------------------------------------------------------------------------
#
# Centralising the ``conn_type`` interpretation rules in a handful of
# predicates — rather than letting every caller open-code
# ``conn.conn_type == "http"`` — buys two things:
#
#   1. Semantics stay in ONE place.  A reader who wants to know "does
#      wsRFC belong to the HTTP family?" reads ``is_http_like`` once
#      and gets the answer, rather than scanning 17 call sites and
#      discovering some treat wsRFC as HTTP-like while others don't.
#   2. Adding a new transport in the future (SOAP-RFC over gRPC, say)
#      only needs these predicates updated — the 17 call sites keep
#      working.
#
# Sorted by "narrowest first": ``is_wsrfc`` is the most specific,
# ``is_rfc_like`` covers both RFC families, ``is_http_like`` is the
# HTTP-destination family.  No predicate returns True for an unknown
# conn_type value — that's the safe default: a caller that would have
# dispatched to an HTTP-specific handler on the old ``== "http"`` check
# continues to dispatch there only when conn_type is EXACTLY "http".


def is_wsrfc(conn) -> bool:
    """Return True iff ``conn`` is a WebSocket-RFC destination (SM59 type W).

    A wsRFC destination uses the same ABAP ``CALL FUNCTION`` dispatch as
    a classic Type-3 RFC, so ``is_rfc_like()`` also returns True for it.
    """
    return (getattr(conn, "conn_type", "") or "").lower() == "wsrfc"


def is_http_like(conn) -> bool:
    """Return True iff ``conn`` is an HTTP destination (SM59 type G / H).

    Covers the ICF-routed REST / SOAP use cases (``conn.http_url``,
    ``conn.http_auth_type``, Java admin BASICAUTH, BTP sap-platform
    http destinations).  Deliberately does NOT include wsRFC: wsRFC
    carries RFC payload over an HTTP tunnel but the dispatch is still
    ``CALL FUNCTION``, not a REST / SOAP call.
    """
    return (getattr(conn, "conn_type", "") or "").lower() == "http"


def is_rfc_like(conn) -> bool:
    """Return True iff ``conn`` is dispatched via ABAP ``CALL FUNCTION``.

    True for classic Type-3 RFC (``"rfc"``) AND WebSocket RFC
    (``"wsrfc"``).  Used by the exploitation / enrichment paths that
    need to know "can I run a BAPI through this edge?" — the answer
    is yes for both transports (the ABAP side is identical; only the
    wire layer under ``CALL FUNCTION`` differs).  False for HTTP
    destinations and for unknown ``conn_type`` values.
    """
    return (getattr(conn, "conn_type", "") or "").lower() in ("rfc", "wsrfc")


# ---------------------------------------------------------------------------
# SAP Cloud Connector (SCC) — sibling node type
# ---------------------------------------------------------------------------

@dataclass
class SCCMapping:
    """One row of the SCC 'Cloud To On-Premise' table.

    Stored on SCCNode.mappings as plain dicts (so state.to_dict() stays JSON-safe).
    Use to_dict() / from_dict() to round-trip.
    """
    virtual_host: str = ""
    virtual_port: int = 0
    internal_host: str = ""
    internal_port: int = 0
    protocol: str = ""           # HTTP | HTTPS | RFC | TCP | LDAP | MAIL
    path_allowlist: list = field(default_factory=list)
    path_wildcards: bool = False
    backend_type: str = ""       # abapSys | abapCloud | javaSys | hanaCloud | ...
    principal_propagation: bool = False
    # v1 config API extras (round-tripped through state file)
    authentication_mode: str = ""    # KERBEROS | X509_GENERAL | NONE | ...
    sid: str = ""
    host_in_header: str = ""         # VIRTUAL | INTERNAL
    description: str = ""
    total_resources: int = 0
    enabled_resources: int = 0
    # Tunnel-relay smoke-test results (sapmap_scc_relay.probe_mapping).
    reachable: Optional[bool] = None      # None = not yet probed
    last_probed_at: str = ""              # ISO timestamp of latest probe
    probe_latency_ms: int = 0             # round-trip of last successful probe
    probe_signature: str = ""             # short HTTP banner / TLS / TCP-OK string
    probe_error: str = ""                 # populated when reachable is False

    def to_dict(self) -> dict:
        return {
            "virtual_host": self.virtual_host,
            "virtual_port": self.virtual_port,
            "internal_host": self.internal_host,
            "internal_port": self.internal_port,
            "protocol": self.protocol,
            "path_allowlist": list(self.path_allowlist),
            "path_wildcards": self.path_wildcards,
            "backend_type": self.backend_type,
            "principal_propagation": self.principal_propagation,
            "authentication_mode": self.authentication_mode,
            "sid": self.sid,
            "host_in_header": self.host_in_header,
            "description": self.description,
            "total_resources": self.total_resources,
            "enabled_resources": self.enabled_resources,
            "reachable": self.reachable,
            "last_probed_at": self.last_probed_at,
            "probe_latency_ms": self.probe_latency_ms,
            "probe_signature": self.probe_signature,
            "probe_error": self.probe_error,
        }

    @classmethod
    def from_dict(cls, d: dict) -> SCCMapping:
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in known})


def _scc_richness(sn) -> int:
    """Rough "how much loot does this SCC node carry" score, used to
    pick the survivor when merging two alias duplicates.  Higher wins."""
    s = 0
    if getattr(sn, "keystore_extracted", False):    s += 100
    if getattr(sn, "ssfs_decrypted", False):        s += 50
    if getattr(sn, "admin_session_obtained", False):s += 30
    if getattr(sn, "pwned", False):                 s += 30
    s += 10 * len(getattr(sn, "credentials", []) or [])
    s += 5  * len(getattr(sn, "mappings", []) or [])
    s += 5  * len(getattr(sn, "unlocked_keystores", []) or [])
    s += 3  * len(getattr(sn, "ssfs_secrets_keys", []) or [])
    s += 2  * len(getattr(sn, "cves_confirmed", []) or [])
    s += 1  * len(getattr(sn, "cves_suspected", []) or [])
    if getattr(sn, "version", ""):                  s += 5
    return s


def _merge_scc_fields(dst, src) -> None:
    """Copy every field on `src` into `dst` when `dst` has no value.
    Never overwrites existing data on the survivor."""
    scalar_defaults = {
        "": ["ip", "version", "version_source", "bundle_hash",
             "favicon_sha256", "server_header", "tunnel_region",
             "ha_role", "ha_peer_role", "ha_shadow_host",
             "keystore_loot_path", "tunnel_privkey_fp",
             "pp_ca_privkey_fp", "ssfs_secrets_path",
             "users_xml_loot_path", "backup_password", "notes",
             "pp_analysis_at"],
    }
    for empty, names in scalar_defaults.items():
        for name in names:
            if not getattr(dst, name, empty):
                v = getattr(src, name, empty)
                if v:
                    setattr(dst, name, v)
    for name in ("admin_ui_reachable", "admin_session_obtained",
                 "default_creds_live", "keystore_extracted",
                 "tunnel_replayed", "ssfs_decrypted",
                 "principal_propagation_enabled", "pwned"):
        if not getattr(dst, name, False) and getattr(src, name, False):
            setattr(dst, name, True)
    if not getattr(dst, "favicon_mmh3", 0):
        dst.favicon_mmh3 = getattr(src, "favicon_mmh3", 0)
    if not getattr(dst, "pp_weak_count", 0):
        dst.pp_weak_count = getattr(src, "pp_weak_count", 0)
    if not getattr(dst, "tls_fingerprint", {}):
        dst.tls_fingerprint = dict(getattr(src, "tls_fingerprint", {}) or {})
    if not getattr(dst, "pp_analysis", {}):
        dst.pp_analysis = dict(getattr(src, "pp_analysis", {}) or {})
    # List-of-dict / list-of-str merges — dedup by string repr so
    # re-runs are idempotent.
    for name in ("cves_confirmed", "cves_suspected", "cve_details",
                 "subaccount_uuids", "location_ids", "mappings",
                 "ssfs_secrets_keys", "unlocked_keystores",
                 "findings", "credentials"):
        dst_list = list(getattr(dst, name, []) or [])
        src_list = list(getattr(src, name, []) or [])
        seen = {repr(x) for x in dst_list}
        for item in src_list:
            if repr(item) not in seen:
                dst_list.append(item)
                seen.add(repr(item))
        setattr(dst, name, dst_list)
    # Preserve either node's on-map position if the survivor has none.
    if not getattr(dst, "position", None) and getattr(src, "position", None):
        dst.position = src.position


@dataclass
class SCCNode:
    """A SAP Cloud Connector instance — sibling to SAPNode on the map.

    Identifier: ``host`` (string).  Lives in SAPMAPState.scc_nodes keyed by host.
    """
    host: str = ""                              # acts as identifier
    ip: str = ""
    admin_ui_port: int = 8443
    version: str = ""                           # "2.17.1"
    version_source: str = ""                    # "favicon" | "bundle" | "api" | "header"
    bundle_hash: str = ""
    favicon_sha256: str = ""
    favicon_mmh3: int = 0
    tls_fingerprint: dict = field(default_factory=dict)  # {alpn, cipher, version, cert_subject, ...}
    server_header: str = ""
    admin_ui_reachable: bool = False
    admin_session_obtained: bool = False
    default_creds_live: bool = False
    cves_confirmed: list = field(default_factory=list)
    cves_suspected: list = field(default_factory=list)
    cve_details: list = field(default_factory=list)   # [{cve, severity, headline, ref, status}, ...]
    subaccount_uuids: list = field(default_factory=list)
    location_ids: list = field(default_factory=list)
    tunnel_region: str = ""
    principal_propagation_enabled: bool = False
    mappings: list = field(default_factory=list)         # [SCCMapping.to_dict(), ...]
    keystore_extracted: bool = False
    keystore_loot_path: str = ""
    tunnel_privkey_fp: str = ""
    pp_ca_privkey_fp: str = ""
    tunnel_replayed: bool = False
    # SSFS decryption + p12 unlock (sapmap_scc_ssfs_decrypt).
    ssfs_decrypted: bool = False
    ssfs_secrets_path: str = ""             # plaintext side-file (mode 0600)
    ssfs_secrets_keys: list = field(default_factory=list)   # KEY NAMES only
    unlocked_keystores: list = field(default_factory=list)  # [{path, cert_subject, cert_sha256, ...}]
    pwned: bool = False
    findings: list = field(default_factory=list)
    credentials: list = field(default_factory=list)      # SCC local users (Credentials objects)
    position: Optional[tuple] = None
    ha_shadow_host: str = ""
    ha_role: str = ""               # "master" | "shadow" | "" (no HA / unknown)
    ha_peer_role: str = ""          # role of ha_shadow_host ("shadow" if we are master, etc.)
    notes: str = ""
    # In-memory only — not persisted. Set when Extract Keystore is run.
    backup_password: str = field(default="", repr=False)
    users_xml_loot_path: str = ""   # path to cached plaintext users.xml on disk
    # Principal-Propagation analyser result (sapmap_scc_pp_analyzer).
    # Populated after every keystore extract / mapping harvest, plus
    # on-demand via the "Analyse Principal Propagation" menu action.
    # Shape: {ok, method, findings: [...], summary: {critical, high, medium},
    #         pp_config: {...}, trust: {...}, analyzed_at: "..."}.
    pp_analysis: dict = field(default_factory=dict)
    pp_analysis_at: str = ""        # ISO timestamp of last analyse run
    pp_weak_count: int = 0          # critical+high count for badge rendering

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "ip": self.ip,
            "admin_ui_port": self.admin_ui_port,
            "version": self.version,
            "version_source": self.version_source,
            "bundle_hash": self.bundle_hash,
            "favicon_sha256": self.favicon_sha256,
            "favicon_mmh3": self.favicon_mmh3,
            "tls_fingerprint": dict(self.tls_fingerprint),
            "server_header": self.server_header,
            "admin_ui_reachable": self.admin_ui_reachable,
            "admin_session_obtained": self.admin_session_obtained,
            "default_creds_live": self.default_creds_live,
            "cves_confirmed": list(self.cves_confirmed),
            "cves_suspected": list(self.cves_suspected),
            "cve_details": [dict(d) for d in (self.cve_details or [])],
            "subaccount_uuids": list(self.subaccount_uuids),
            "location_ids": list(self.location_ids),
            "tunnel_region": self.tunnel_region,
            "principal_propagation_enabled": self.principal_propagation_enabled,
            "mappings": list(self.mappings),
            "keystore_extracted": self.keystore_extracted,
            "keystore_loot_path": self.keystore_loot_path,
            "tunnel_privkey_fp": self.tunnel_privkey_fp,
            "pp_ca_privkey_fp": self.pp_ca_privkey_fp,
            "tunnel_replayed": self.tunnel_replayed,
            "ssfs_decrypted": self.ssfs_decrypted,
            "ssfs_secrets_path": self.ssfs_secrets_path,
            "ssfs_secrets_keys": list(self.ssfs_secrets_keys),
            "unlocked_keystores": [dict(k) for k in (self.unlocked_keystores or [])],
            "pwned": self.pwned,
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f
                         for f in self.findings],
            "credentials": [c.to_dict() if hasattr(c, "to_dict") else c
                            for c in self.credentials],
            "position": list(self.position) if self.position else None,
            "ha_shadow_host": self.ha_shadow_host,
            "ha_role": self.ha_role,
            "ha_peer_role": self.ha_peer_role,
            "notes": self.notes,
            "users_xml_loot_path": self.users_xml_loot_path,
            "pp_analysis": dict(self.pp_analysis or {}),
            "pp_analysis_at": self.pp_analysis_at,
            "pp_weak_count": self.pp_weak_count,
            "kind": "scc",
        }

    @classmethod
    def from_dict(cls, d: dict) -> SCCNode:
        known = {f.name for f in fields(cls)}
        clean = {k: v for k, v in d.items() if k in known}
        # backup_password is session-only — never load from persisted state
        clean.pop("backup_password", None)
        if isinstance(clean.get("position"), list):
            clean["position"] = tuple(clean["position"])
        findings_d = clean.get("findings", [])
        clean["findings"] = [Finding.from_dict(f) if isinstance(f, dict) and "severity" in f else f
                             for f in findings_d]
        creds_d = clean.get("credentials", [])
        clean["credentials"] = [Credentials.from_dict(c) if isinstance(c, dict) else c
                                for c in creds_d]
        return cls(**clean)


@dataclass
class HostControlNode:
    """SAP Host Agent / SAP(Host)Control on a host — sibling to SAPNode.

    Issue #91.  The Host Agent (SAPHostControl, TCP 1128 HTTP / 1129 HTTPS)
    is a HOST-level service: one per box, managing every SAP instance on it.
    Historically its ports were folded onto whichever SAP SID happened to
    share the host (the "Inst XX / 1128,1129" symptom), which mis-attributes
    a host service to an application instance.  This entity gives it its own
    map box so discovery, topology and vuln attribution stay honest.

    Identifier: ``host`` (string).  Lives in SAPMAPState.host_control_nodes
    keyed by host.  Deliberately NOT a SAPNode (keeps it out of state.nodes,
    so no SAP-node iterator, menu, count, chain-BFS or deep-rescan merge
    touches it).
    """
    host: str = ""                              # acts as identifier
    ip: str = ""
    http_port: int = 1128                       # SAPHostControl HTTP
    https_port: int = 1129                      # SAPHostControl HTTPS
    ports: dict = field(default_factory=dict)   # {1128: "saphost_http", 1129: "saphost_https"}
    reachable: bool = False
    # Enrichment from a positive GetSystemInstanceList (query_host_agent_sid).
    version: str = ""                           # host-agent / kernel patch
    sid_primary: str = ""                       # SID the agent fronts (informational, never a key)
    managed_sids: list = field(default_factory=list)   # SIDs the agent reports on this host
    linked_sids: list = field(default_factory=list)    # co-located SAPNode SIDs — drives the map edge
    fingerprint_source: str = ""                # "scan" | "hostagent_soap" | "exploit_probe"
    # The genuine host-agent capability SAPMAP already models: OS shell as
    # sapadm via /SAPHostControl.CGI (os_access_type on an RFCConnection).
    os_access_type: str = ""                    # "hostagent_sapadm" | "hostagent_generic" | ""
    os_exec_capable: bool = False
    pwned: bool = False
    cves_confirmed: list = field(default_factory=list)
    cves_suspected: list = field(default_factory=list)
    cve_details: list = field(default_factory=list)   # [{cve, severity, headline, ref, status}, ...]
    findings: list = field(default_factory=list)
    credentials: list = field(default_factory=list)
    position: Optional[tuple] = None
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "ip": self.ip,
            "http_port": self.http_port,
            "https_port": self.https_port,
            "ports": {str(k): v for k, v in (self.ports or {}).items()},
            "reachable": self.reachable,
            "version": self.version,
            "sid_primary": self.sid_primary,
            "managed_sids": list(self.managed_sids),
            "linked_sids": list(self.linked_sids),
            "fingerprint_source": self.fingerprint_source,
            "os_access_type": self.os_access_type,
            "os_exec_capable": self.os_exec_capable,
            "pwned": self.pwned,
            "cves_confirmed": list(self.cves_confirmed),
            "cves_suspected": list(self.cves_suspected),
            "cve_details": [dict(d) for d in (self.cve_details or [])],
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f
                         for f in self.findings],
            "credentials": [c.to_dict() if hasattr(c, "to_dict") else c
                            for c in self.credentials],
            "position": list(self.position) if self.position else None,
            "notes": self.notes,
            "kind": "hostcontrol",
        }

    @classmethod
    def from_dict(cls, d: dict) -> "HostControlNode":
        known = {f.name for f in fields(cls)}
        clean = {k: v for k, v in (d or {}).items() if k in known}
        if isinstance(clean.get("position"), list):
            clean["position"] = tuple(clean["position"])
        # Ports round-trip with string keys in JSON — restore int keys.
        if isinstance(clean.get("ports"), dict):
            fixed = {}
            for k, v in clean["ports"].items():
                try:
                    fixed[int(k)] = v
                except (TypeError, ValueError):
                    fixed[k] = v
            clean["ports"] = fixed
        findings_d = clean.get("findings", [])
        clean["findings"] = [Finding.from_dict(f) if isinstance(f, dict) and "severity" in f else f
                             for f in findings_d]
        creds_d = clean.get("credentials", [])
        clean["credentials"] = [Credentials.from_dict(c) if isinstance(c, dict) else c
                                for c in creds_d]
        return cls(**clean)


# ---------------------------------------------------------------------------
# BTP — Subaccount + Destination
# ---------------------------------------------------------------------------

@dataclass
class BTPDestination:
    """A destination defined in an SAP BTP subaccount.

    The high-value field is `password` — when the API token has the
    ``destination_configuration.ApiAccess`` scope, BTP returns it in
    cleartext for `BasicAuthentication` / `OAuth2Password` /
    `OAuth2ClientCredentials` / `OAuth2SAMLBearerAssertion` flows.
    Capturing it gives an attacker (or a SAPMAP operator) a plaintext
    on-prem credential without touching the on-prem network.
    """
    subaccount_uuid: str = ""
    name: str = ""
    type: str = ""                       # "HTTP" | "RFC" | "MAIL" | "LDAP"
    url: str = ""                        # http(s)://target.example or ashost
    proxy_type: str = ""                 # "Internet" | "OnPremise" | "PrivateLink"
    authentication: str = ""             # "BasicAuthentication" | "OAuth2..." | "PrincipalPropagation" | "NoAuthentication"
    user: str = ""
    # Cleartext password / secret captured via ApiAccess scope.  Empty
    # when the scope is absent or the auth type doesn't expose creds
    # (PrincipalPropagation, NoAuthentication).
    password: str = ""
    cleartext_captured: bool = False
    # Inferred linkage to an on-prem SAP system on the map — populated
    # by sap_btp.link_destinations_to_onprem() once the subaccount is
    # enumerated.  Empty when the destination's URL doesn't match any
    # known SAPNode IP/hostname.
    linked_target_sid: str = ""
    linked_via: str = ""                 # "ashost" | "url-host" | "scc-mapping"
    # Audit fields
    description: str = ""
    additional_properties: dict = field(default_factory=dict)
    captured_at: str = ""

    def to_dict(self) -> dict:
        return {
            "subaccount_uuid":      self.subaccount_uuid,
            "name":                 self.name,
            "type":                 self.type,
            "url":                  self.url,
            "proxy_type":           self.proxy_type,
            "authentication":       self.authentication,
            "user":                 self.user,
            "password":             self.password,
            "cleartext_captured":   self.cleartext_captured,
            "linked_target_sid":    self.linked_target_sid,
            "linked_via":           self.linked_via,
            "description":          self.description,
            "additional_properties": self.additional_properties,
            "captured_at":          self.captured_at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "BTPDestination":
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in (data or {}).items() if k in known})


@dataclass
class BTPSubaccountNode:
    """An SAP BTP subaccount discovered via a `cf oauth-token`.

    Drawn on the map as a "cloud" node above the on-prem layer, with
    edges to the SCCs that tunnel into it and red edges to any on-prem
    SAPNode whose credentials the BTP destinations leaked.
    """
    uuid: str = ""                       # GUID — primary identifier
    display_name: str = ""
    region: str = ""                     # "eu10" | "us10" | "ap10" | etc.
    subdomain: str = ""
    parent_global_account: str = ""
    # SCC tunnel information — which Cloud Connectors register against
    # this subaccount.  Each entry = a host string from
    # /connectivity/v1/cloudConnectorMappings; cross-referenced against
    # state.scc_nodes for the visual edge.
    scc_locations: list = field(default_factory=list)   # [{location_id, scc_host_uuid}]
    # Destinations harvested via /destinations.  Each one gets its own
    # BTPDestination row with optional cleartext password captured.
    destinations: list = field(default_factory=list)     # [BTPDestination.to_dict(), ...]
    # IAS tenant FQDN attached to this subaccount (optional, populated
    # in a follow-up Week-5 step).  Carried here as a forward slot so
    # serialisation stays stable.
    ias_tenant: str = ""
    # Token telemetry — the token itself NEVER serialises (live in
    # SAPMAPApi memory only).  These fields just carry whatever the
    # token's `userInfo` claim revealed about *who* extracted what.
    enumerated_via_user: str = ""
    enumerated_via_email: str = ""
    enumerated_at: str = ""
    # Visual position on the map (cloud tier)
    position: Optional[tuple] = None
    # Truthy when at least one destination password was captured in
    # cleartext, OR a custom IdP / wildcard PP rule was found.  Drives
    # the ⚡ overlay on the cloud node.
    pwned: bool = False
    # Set True when a source SAP system's X.509 identity (STRUST PSE)
    # authenticated at the TLS layer against this BTP tenant but the
    # kernel-proxied HTTP call came back non-2xx (401 / 403 / 404).
    # Meaning: the cert IS trusted at the transport layer, we just
    # weren't authorized for that specific endpoint.  Distinct from
    # ``pwned`` because we haven't demonstrably enumerated resources
    # yet; still worth surfacing so the operator knows this on-prem
    # → cloud trust bridge exists.
    cert_auth_trusted: bool = False
    # Critical-finding flag mirrors the SAPNode field so the frontend
    # can style BTP tenants that received a CRITICAL finding (e.g. a
    # 2xx cert-auth response = full kernel-proxied access).
    has_critical_finding: bool = False
    findings: list = field(default_factory=list)    # [Finding, ...]

    def to_dict(self) -> dict:
        return {
            "uuid":                  self.uuid,
            "display_name":          self.display_name,
            "region":                self.region,
            "subdomain":             self.subdomain,
            "parent_global_account": self.parent_global_account,
            "scc_locations":         list(self.scc_locations),
            "destinations":          [
                d.to_dict() if hasattr(d, "to_dict") else d
                for d in (self.destinations or [])
            ],
            "ias_tenant":            self.ias_tenant,
            "enumerated_via_user":   self.enumerated_via_user,
            "enumerated_via_email":  self.enumerated_via_email,
            "enumerated_at":         self.enumerated_at,
            "position":              list(self.position) if self.position else None,
            "pwned":                 self.pwned,
            "cert_auth_trusted":     self.cert_auth_trusted,
            "has_critical_finding":  self.has_critical_finding,
            "findings":              [f.to_dict() if hasattr(f, "to_dict") else f
                                       for f in (self.findings or [])],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "BTPSubaccountNode":
        d = dict(data or {})
        d["destinations"] = [BTPDestination.from_dict(x)
                              for x in d.get("destinations", [])]
        d["findings"] = [Finding(**x) if isinstance(x, dict) else x
                          for x in d.get("findings", [])]
        if d.get("position") and isinstance(d["position"], list):
            d["position"] = tuple(d["position"])
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in known})


_BARE_AWS_DEFAULT_HOST_RE = _re.compile(
    r'^(ec2|s3)([.-][a-z0-9.-]+)?\.amazonaws\.com$', _re.IGNORECASE)


def _is_bare_aws_default_node(node, state=None) -> bool:
    """Return True when `node` is a placeholder auto-materialised
    from one of the two SAP-shipped Type-G HTTP destinations
    (CSI_AWS_EC2, CSI_AWS_S3) that ship with every S/4 system and
    point at ec2.amazonaws.com / s3.amazonaws.com — with no stored
    credentials and no other enrichment.

    Mirrors the JS-side `_isBareAwsDefaultNode` filter that hides
    these placeholders from the map.  Called from `add_node` so we
    don't emit the misleading "New SAP system plotted" INFO
    finding for a node the operator will never see on the map.

    Issue #85 force-show: when ``state`` is supplied and the node is on a
    LOCKED host (e.g. auto-locked via the ec2/s3 whitelist seed), it is NOT
    treated as bare — a quarantined placeholder must stay VISIBLE so the
    operator can see what was excluded from contact.  Mirrors folding
    ``n.locked`` into the JS twin's enrichment check.
    """
    if node is None:
        return False
    host = (getattr(node, "hostname", "") or "").lower()
    ip = (getattr(node, "ip", "") or "").lower()
    if (not _BARE_AWS_DEFAULT_HOST_RE.match(host)
            and not _BARE_AWS_DEFAULT_HOST_RE.match(ip)):
        return False
    # A locked placeholder must stay on the map — never hide a quarantined
    # host (issue #85).  Best-effort: only when a state is passed in.
    if state is not None:
        try:
            import sapmap_lock as _lock
            if _lock.is_locked(state, node):
                return False
        except Exception:
            pass
    # If anything real has already landed on the node, it stops
    # being a "bare" default — pwn state, credentials, findings,
    # real open ports.
    any_real_port = any(
        i and getattr(i, "ports", None) and len(i.ports) > 0
        for i in (getattr(node, "instances", None) or []))
    return not (
        getattr(node, "pwned", False)
        or (getattr(node, "credentials", None) or [])
        or (getattr(node, "created_users", None) or [])
        or (getattr(node, "findings", None) or [])
        or getattr(node, "gw_vulnerable", False)
        or getattr(node, "ms_vulnerable", False)
        or getattr(node, "cve_2025_31324_vulnerable", False)
        or getattr(node, "cve_2020_6287_vulnerable", False)
        or getattr(node, "cve_2022_22536_vulnerable", False)
        or any_real_port)


# ---------------------------------------------------------------------------
# SNCCredential — a looted PSE used as the SNC *client* identity (issue #137)
# ---------------------------------------------------------------------------

@dataclass
class SNCCredential:
    """A looted PSE usable as the SNC client identity for RFC-over-SNC.

    SAPMAP's default SNC client identity is the single global operator
    posture (``SAPMAPState.snc_secudir`` / ``snc_sapcryptolib`` /
    ``snc_identity``).  An ``SNCCredential`` is an *alternative* identity
    minted from a PSE pulled off a pwned box — typically that box's own
    ``SAPSYS.pse``, which the landscape's SNC ACL already trusts — so
    SAPMAP can speak RFC-over-SNC to every system that trusts it.  The
    classic "pwn one box → loot its PSE → RFC everywhere it is trusted"
    pivot.

    The wallet lives on ``SAPMAPState.snc_credentials`` (keyed by
    ``cred_id``); ``SAPMAPState.active_snc_cred_id`` selects which one is
    live.  When an entry is active, the connection layer presents this
    PSE as the client identity instead of the operator posture.

    ``key_is_rsa`` drives the connection path.  saprfclib's native
    pure-Python SNC (``snc_pse``) supports RSA keys only, so an RSA PSE
    can connect with *no* CommonCryptoLib binary; an EC PSE (common for
    system PSEs) routes to the CommonCryptoLib (``snc_lib``) path.
    ``None`` = not yet probed.  ``path_pref`` lets the operator override
    the automatic choice: ``"auto"`` (default), ``"native"`` or
    ``"cryptolib"``.

    The PIN is stored alongside the path the same way credential
    passwords already live in the ``.sapmap`` state — the state file is
    operator loot and must be protected accordingly.
    """
    cred_id: str = ""            # stable id, e.g. "<source_sid>:SAPSYS"
    source_sid: str = ""         # SID of the box the PSE was looted from
    pse_path: str = ""           # path to the looted .pse on the operator host
    cred_v2_path: str = ""       # optional cred_v2 (seclogin) alongside it
    # PSE PIN ('' = empty PIN).  repr=False so the secret never lands in a
    # stray print(cred)/log/traceback-locals dump — it is still serialized
    # by to_dict() for the .sapmap round-trip (the state file is loot and is
    # protected accordingly, like credential passwords already are).
    pin: str = field(default="", repr=False)
    snc_identity: str = ""       # this PSE's SNC name (p:CN=...), the my_name
    key_is_rsa: Optional[bool] = None   # True RSA / False EC / None unprobed
    path_pref: str = "auto"      # "auto" | "native" | "cryptolib"
    source_label: str = ""       # free-text origin note (host, loot path, …)
    looted_at: str = ""

    def __post_init__(self):
        # Derive a stable id when the caller didn't supply one so wallet
        # keys stay deterministic across reloads.  Incorporate the PSE
        # file stem (not a hardcoded ":SAPSYS") so two different PSEs
        # looted from the same box get distinct ids instead of colliding.
        if not self.cred_id:
            base = (self.source_sid or "PSE").strip() or "PSE"
            stem = ""
            if self.pse_path:
                tail = self.pse_path.strip().replace("\\", "/").rsplit("/", 1)[-1]
                stem = tail.rsplit(".", 1)[0]
            self.cred_id = f"{base}:{stem or 'SAPSYS'}"
        if (self.path_pref or "").strip().lower() not in (
                "auto", "native", "cryptolib"):
            self.path_pref = "auto"

    def to_dict(self) -> dict:
        return {
            "cred_id":      self.cred_id,
            "source_sid":   self.source_sid,
            "pse_path":     self.pse_path,
            "cred_v2_path": self.cred_v2_path,
            "pin":          self.pin,
            "snc_identity": self.snc_identity,
            "key_is_rsa":   self.key_is_rsa,
            "path_pref":    self.path_pref,
            "source_label": self.source_label,
            "looted_at":    self.looted_at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SNCCredential":
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in (data or {}).items() if k in known})


# ---------------------------------------------------------------------------
# SAPMAPState — full session state (serializable)
# ---------------------------------------------------------------------------

# Issue #85 — default auto-lock whitelist (editable).  Any discovered host
# matching one of these patterns is auto-locked on discovery (excluded from
# all further automated contact) while staying visible.  Seeded with the
# reporter's examples: SAP's own download / support infrastructure and the
# AWS service endpoints that shipped SAP landscapes resolve Type-G CSI
# placeholders to — none of which are legitimate pentest targets.  Patterns
# are dot-anchored hostnames/domains (see sapmap_lock.host_matches); operators
# edit the live list via /api/lock_whitelist (a removed entry makes an unlock
# permanent, since auto-lock re-locks a still-whitelisted host on rediscovery).
DEFAULT_LOCK_WHITELIST = [
    "notesdownloads.sap.com",
    "documents.support.sap.com",
    "apps.support.sap.com",
    "s3.amazonaws.com",
    "ec2.amazonaws.com",
]


# Issue #268 — characters that let an attacker-controlled identifier break
# out of an HTML attribute or an inline-handler JS string in the GUI.  A
# .sapmap is untrusted input; its SIDs / hosts / connection names flow into
# ~200 render sinks across the single-page app (many of them raw ``${sid}``
# interpolations or variable-indirected), so rather than output-encode every
# sink we neutralise these characters once, at the load trust boundary.
# Legitimate SAP identifiers (SIDs, hostnames, RFC/DB connection names,
# subaccount UUIDs, regions, domains) never contain any of them, so this is a
# no-op on real engagement data.
_XSS_UNSAFE_IDENT = str.maketrans("", "", "'\"\\<>`\r\n\t\x00")


def _safe_ident(v):
    """Strip HTML/JS-breakout characters from one identifier value.

    No-op on non-strings and on legitimate identifiers; see
    ``_XSS_UNSAFE_IDENT``.  Applied by
    :meth:`SAPMAPState._harden_imported_identifiers` to every identifier
    field (and dict key) that reaches a GUI render sink when loading an
    untrusted ``.sapmap``.
    """
    return v.translate(_XSS_UNSAFE_IDENT) if isinstance(v, str) else v


@dataclass
class SAPMAPState:
    """Complete SAPMAP session state — nodes, connections, tracking, config."""

    nodes: dict = field(default_factory=dict)           # sid -> SAPNode
    connections: list = field(default_factory=list)      # [RFCConnection, ...]
    created_users: list = field(default_factory=list)    # global [CreatedUser, ...]
    created_destinations: list = field(default_factory=list)  # [{dest_name, source_sid, target_sid, ...}]
    rfc_check_cache: dict = field(default_factory=dict)  # {dest_name: result_dict}
    # Forged MYSAPSSO2 logon tickets — mirror of every issuer's
    # SAPNode.forged_tickets so the UI can enumerate the full set
    # without iterating every node.  See ForgedTicket dataclass.
    forged_tickets: list = field(default_factory=list)   # global [ForgedTicket, ...]
    # STRUSTSSO2 trust edges discovered across the landscape.
    # Each entry: TrustRelation(trusting_sid → issuer_sid).
    # Drives the TRUSTS_ISSUER edges in chain analysis and the
    # auto-fanout target list when a PSE is stolen.
    trust_relations: list = field(default_factory=list)  # [TrustRelation, ...]
    scc_nodes: dict = field(default_factory=dict)        # host -> SCCNode (Cloud Connectors)
    btp_subaccounts: dict = field(default_factory=dict)  # uuid -> BTPSubaccountNode
    host_control_nodes: dict = field(default_factory=dict)  # host -> HostControlNode (SAP Host Agent, #91)
    scan_config: dict = field(default_factory=dict)
    # Tier 2 OPSEC settings (terminal-name spoof, etc.).  Stored as a
    # plain dict on the SAPMAPState boundary to keep import order light
    # — the postex module that owns EvasionConfig already depends on
    # sapmap_models; reversing it would create a cycle.
    evasion: dict = field(default_factory=dict)
    # Password-spraying bookkeeping (issue #69).
    # ``spray_attempts_counter`` is keyed as ``"sid|client|user"`` and
    # survives .sapmap round-trips so a crash-restart does NOT re-burn
    # the per-user lockout budget.  Each value:
    #   {count: int, last_result: str, last_at: iso,
    #    locked_observed: bool, cap_computed: int, cap_source: str,
    #    baseline_counter_at_probe: int}
    spray_attempts_counter: dict = field(default_factory=dict)
    # Landscape-wide locked-user cache.  ANY USER_LOCKED observation
    # on ANY target adds the username here and REFUSES that user on
    # every subsequent target in the engagement until the operator
    # explicitly resets via /api/actions/password_spray/reset_history.
    # Each value: {username: str, locked_on: list[[sid, client, at]],
    #              unlock_eta: iso|None}
    pwspray_locked_users: dict = field(default_factory=dict)
    # Per-run summaries.  Full attempt streams live on disk under
    # loot/spray/<run_id>/attempts.jsonl — keeps .sapmap small.  Each
    # entry: {run_id, started_at, finished_at, config_snapshot,
    #         totals, hits_count, locked_count, loot_path,
    #         purple_report_generated}
    spray_runs: list = field(default_factory=list)

    # Per-sweep summaries for the issue #68 DIAG logon-banner scanner.
    # Each entry: {run_id, started_at, finished_at, scope, targets_total,
    #              targets_done, findings_by_severity, errors_count,
    #              loot_dir, aborted}
    # Full per-finding data stays on the per-node ``logon_banner_findings``
    # (so the GUI side-panel keeps rendering) + on the on-disk loot
    # bundle at ``loot/logon_banners/<run_id>/``.
    logon_banner_runs: list = field(default_factory=list)
    # Landscape-wide SNC (Secure Network Communications) client config,
    # set via the GUI (/api/snc/save) and mirrored into sapmap_rfc so
    # authenticated connections can negotiate SNC.  Top-level globals
    # (siblings of ``nodes``) that round-trip with the .sapmap file.
    # Empty string = not configured.
    snc_secudir: str = ""           # SECUDIR (PSE/cred_v2 directory)
    snc_sapcryptolib: str = ""      # path to libsapcrypto.so / sapcrypto.dll
    snc_identity: str = ""          # SNC identity (my_name, e.g. "p:CN=...")
    # Looted-PSE SNC client identities (issue #137).  A wallet of PSEs
    # pulled off pwned boxes, each an ALTERNATIVE SNC client identity to
    # the global operator posture above.  ``active_snc_cred_id`` selects
    # which one is live; "" = use the operator posture.  Keyed by cred_id.
    snc_credentials: dict = field(default_factory=dict)  # cred_id -> SNCCredential
    active_snc_cred_id: str = ""
    # Issue #85 — host-scoped lock guardrail.  A locked HOST is excluded
    # from ALL further automated contact (scan/probe/RFC/vuln/exploit/
    # propagate) while staying fully visible in the map/inventory/diff/
    # report.  Host-scoped, NOT per-SID: on a shared host every node/SID on
    # it is covered, and because the state lives here (not on a node) it
    # survives the wholesale node-replace in add_node for free.  Enforcement
    # + matching live in modules/core/sapmap_lock.py; this is just the
    # persisted state.  Each record:
    #   {host, reason, auto: bool, whitelist_pattern, locked_at, locked_by}
    # A LIST (not a set) to carry that metadata and avoid the #92 set-
    # rehydration dance.  Legacy .sapmap files load with an empty list
    # (unlocked) — back-compat, no migration.
    locked_hosts: list = field(default_factory=list)
    # Audit trail of explicit unlock actions (issue #85).  Unlocking REQUIRES
    # a recorded reason — team/compliance traceability, so a new operator
    # inheriting shared state can see a protection was deliberately lifted
    # and by whom.  Each entry: {host, reason, at, by}.
    unlock_log: list = field(default_factory=list)
    # Issue #85 — auto-lock whitelist: hostname / domain / CIDR patterns; a
    # discovered host matching one is auto-locked (excluded from contact) on
    # discovery.  Seeded with DEFAULT_LOCK_WHITELIST; editable at runtime.  A
    # fresh state starts seeded; a loaded .sapmap honours its stored list
    # (even an empty one — so an operator who cleared it keeps it cleared),
    # while a legacy file WITHOUT the key is seeded on load (new protection).
    lock_whitelist: list = field(
        default_factory=lambda: list(DEFAULT_LOCK_WHITELIST))
    # Issue #85 follow-up — patterns that came from the persistent global
    # whitelist file (``states/.sapmap_lock_whitelist.json``).  Non-serialized:
    # it's a runtime index onto the dotfile, repopulated at __post_init__ /
    # from_dict time via ``sapmap_state.apply_global_lock_whitelist``.  Kept as
    # a lower-cased set so remove/add can tell a global-origin pattern from a
    # session-only one (and update the file accordingly).
    global_lock_whitelist_patterns: set = field(
        default_factory=set, repr=False, compare=False)
    # Issue #85 — BTP subaccounts are identified only by a UUID (no host/IP
    # the host matcher can key on), so a locked subaccount gets its own
    # UUID-keyed store parallel to locked_hosts.  Each record:
    #   {uuid, reason, locked_at, locked_by}
    # Legacy .sapmap files without the key load unlocked.  The host whitelist
    # does not apply here (no host to match) — subaccounts are manual-lock
    # only; enforcement + matching live in modules/core/sapmap_lock.py.
    locked_btp_subaccounts: list = field(default_factory=list)
    timestamp: str = ""
    version: str = "1.0"

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()
        # Issue #85 follow-up — fold the persistent global auto-lock
        # whitelist into this state so a rule the operator saved on an
        # earlier run applies on EVERY launch, independent of which .sapmap
        # they loaded (or whether they loaded one at all).  Lazy import +
        # swallow errors: a missing / unreadable dotfile must never block
        # state construction (defensive, like `_auto_lock`).
        try:
            import sapmap_state as _state
            _state.apply_global_lock_whitelist(self)
        except Exception:
            pass

    # -- Looted-PSE SNC client identities (issue #137) --

    def add_snc_credential(self, cred: "SNCCredential") -> "SNCCredential":
        """Add (or update) a looted PSE in the SNC wallet, keyed by its
        ``cred_id``.  Returns the stored credential (whose ``cred_id`` may
        have been disambiguated).

        Re-adding the SAME PSE (same ``pse_path``) overwrites in place —
        normal update semantics.  But a *different* PSE that collides on
        the same id (e.g. two auto-id'd PSEs from one box that still map to
        the same key) is given a ``#N`` suffix rather than silently
        clobbering the existing entry.  The stored entry's ``cred_id`` is
        kept equal to its wallet key so the round-trip invariant holds.
        """
        key = cred.cred_id
        existing = self.snc_credentials.get(key)
        if existing is not None and existing.pse_path != cred.pse_path:
            n = 2
            while f"{key}#{n}" in self.snc_credentials:
                n += 1
            key = f"{key}#{n}"
            cred.cred_id = key
        self.snc_credentials[key] = cred
        return cred

    def active_snc_credential(self) -> "Optional[SNCCredential]":
        """Return the live looted-PSE client identity, or ``None`` when
        the operator posture (``snc_identity`` etc.) is in effect.

        Defensive: a stale ``active_snc_cred_id`` that no longer names a
        wallet entry resolves to ``None`` (operator posture), never an
        error.
        """
        if not self.active_snc_cred_id:
            return None
        return self.snc_credentials.get(self.active_snc_cred_id)

    def set_active_snc_credential(self, cred_id: str = "") -> bool:
        """Select the active looted-PSE identity by id (``""`` clears it,
        reverting to the operator posture).  Returns ``True`` when the
        selection is valid (empty, or a known wallet entry)."""
        if not cred_id:
            self.active_snc_cred_id = ""
            return True
        if cred_id in self.snc_credentials:
            self.active_snc_cred_id = cred_id
            return True
        return False

    def reach_targets_for_snc_identity(self, source_sid: str) -> list:
        """Likely-reach SIDs for an SNC client identity looted from
        ``source_sid`` (#137 reach hint).

        A looted PSE IS ``source_sid``'s SAPSYS signing identity.  The
        STRUSTSSO2 trust graph records which landscape systems accept
        tickets signed by that identity (``trust_relations`` rows where
        ``issuer_sid == source_sid``) — those systems also trust the
        underlying X.509 identity, so presenting that identity at the SNC
        layer is a well-founded *likely-reach* hint (not a guarantee —
        SNC acceptance also depends on ``snc/permit/*`` ACLs which SAPMAP
        does not model yet, so flag this in UI copy).

        Returns sorted SIDs, deduplicated, and excluding ``source_sid``
        itself (reaching back to yourself isn't a pivot).
        """
        src = (source_sid or "").strip()
        if not src:
            return []
        seen = set()
        for r in (self.trust_relations or []):
            if getattr(r, "issuer_sid", "") == src:
                t = getattr(r, "trusting_sid", "") or ""
                if t and t != src:
                    seen.add(t)
        return sorted(seen)

    # -- Node management --

    def _resolve_add_node_key(self, node: SAPNode) -> str:
        """Return the storage key add_node should use for ``node``.

        Same SID + same physical host → the bare SID (merge/overwrite).
        Same SID + different host → mangled ``<sid>@<anchor>`` so both
        systems survive on the map.  Empty anchors (placeholder waiting
        to be filled) merge into the existing entry.
        """
        n_ip = (node.ip or "").strip()
        n_host = (node.hostname or "").strip().lower()
        existing = self.nodes.get(node.sid)
        if existing is None:
            return node.sid
        e_ip = (existing.ip or "").strip()
        e_host = (existing.hostname or "").strip().lower()
        # Merge when either side has no physical anchor at all
        # (placeholder cases).
        if not (e_ip or e_host) or not (n_ip or n_host):
            return node.sid
        # Merge when any anchor matches — same physical host.
        if (e_ip and e_ip == n_ip) or (e_host and e_host == n_host):
            return node.sid
        # Genuine collision on a different host — mangle deterministically.
        anchor = n_ip or n_host
        return f"{node.sid}@{anchor}"

    def _auto_lock(self, node) -> None:
        """Issue #85 — auto-lock-on-discovery funnel hook.  If any of
        ``node``'s canonical hosts matches ``lock_whitelist``, lock those
        hosts (host-scoped, idempotent).  Called from every node-creation
        site — ``add_node`` and the direct-write sites that bypass it
        (``rename_node_sid``, ``materialise_type_g_target``, the gui/autopwn
        placeholder-promotion writes) — so auto-lock also RE-locks a
        whitelisted host that was manually unlocked, on its next discovery
        (remove the whitelist entry to make an unlock permanent).  Lazily
        imports the policy module and never raises: a lock failure must not
        break node admission (defensive, like the other funnel hooks)."""
        try:
            import sapmap_lock as _lock
            _lock.apply_auto_lock(self, node)
        except Exception:
            pass

    def add_node(self, node: SAPNode) -> None:
        # Resolve storage key: usually node.sid, but split same-SID
        # collisions on different physical hosts (SAP Diagnostics
        # Agent 'DAA' replicates on every host; SIDs like JP1 can span
        # multiple app servers).  Without the split the second write
        # silently overwrites the first, keeping its stale map
        # position — which drags its new zone's siblings into the
        # wrong column on the map.
        key = self._resolve_add_node_key(node)
        if key != node.sid:
            print(f"[!] SID collision: '{node.sid}' already stored for a "
                  f"different host; new instance keyed as '{key}'")
            node.sid = key
        is_new = key not in self.nodes
        # Issue #92 — carry operator instance-suppressions forward across
        # the wholesale node replace below.  A full re-discovery builds a
        # fresh SAPNode (empty suppression set) and REPLACES the stored
        # one; without this merge+prune a removed instance silently
        # returns.  The in-place rescan paths (_merge_scan_into_existing,
        # deep-rescan) keep the stored node object and so carry the set
        # for free — this covers the replace path they don't hit.
        prior = self.nodes.get(key)
        if prior is not None and (
                getattr(prior, "suppressed_instance_nrs", None)
                or getattr(prior, "suppressed_instance_cache", None)):
            node.suppressed_instance_nrs = (
                set(node.suppressed_instance_nrs or set())
                | set(prior.suppressed_instance_nrs or set()))
            # Carry the restore-cache forward too, so 'restore' still works
            # after this wholesale replace (prior's removed rows win; a
            # fresh scan node has none of its own).
            merged_cache = dict(
                getattr(prior, "suppressed_instance_cache", {}) or {})
            merged_cache.update(
                getattr(node, "suppressed_instance_cache", {}) or {})
            node.suppressed_instance_cache = merged_cache
            node.prune_suppressed_instances()
        self.nodes[key] = node
        # #248 — derive per-instance SAP roles for the (re)added node so any
        # in-memory reader (autopwn, report, scripting) sees them immediately,
        # not only after the next serialization.  Idempotent; never fatal.
        try:
            node.recompute_instance_roles()
        except Exception:
            pass
        # Issue #85 — auto-lock-on-discovery / auto-relock.  Runs on EVERY
        # add_node (new or re-discovered), so a whitelisted host the operator
        # manually unlocked re-locks on its next discovery pass.
        self._auto_lock(node)
        if is_new:
            # Suppress the "New system plotted" finding for the two
            # SAP-shipped ec2/s3 CSI Type-G placeholders that the
            # front-end explicitly hides — otherwise the operator
            # sees an INFO ping about a system that never appears
            # on the map, which is confusing.
            _visible_on_map = not _is_bare_aws_default_node(node, self)
            if _visible_on_map:
                try:
                    from sapmap_findings import emit_finding
                    host = node.ip or node.hostname or "?"
                    sys_type = node.system_type or "SAP"
                    kernel = f" K:{node.kernel}" if node.kernel else ""
                    emit_finding(
                        "INFO", node.sid,
                        f"New {sys_type} system plotted — {host}{kernel}",
                    )
                except Exception:
                    pass
            # Re-link any WD-discovered backend placeholders that
            # match the newly-added node's kernel/release/hostname.
            # Without this, a WD-only first scan + a separate scan of
            # the backend IP leaves the WD's wd_backends entry stuck
            # on the placeholder.  Cheap (in-memory string match);
            # bails silently if the scanner module isn't importable
            # (keeps the model module dependency-free for tests).
            try:
                import sapmap_scanner as _scanner
                _scanner.match_wd_backends_to_nodes(
                    list(self.nodes.values()),
                    promote_unmatched=False,    # don't create new
                                                  # placeholders here;
                                                  # only RE-link.
                )
            except Exception:
                pass
        # Re-match unresolved RFC connections against the new node
        node_ips = node.all_ips()
        node_names = node.all_hostnames()
        node_instances = set(node.instance_nrs())
        for conn in self.connections:
            if conn.target_sid:
                continue
            candidates = [s.strip() for s in (conn.target_host, conn.target_ip)
                          if s and s.strip()]
            for val in candidates:
                if val in node_ips or val.lower() in node_names:
                    # If the connection has an instance nr, verify it matches
                    conn_inst = (conn.target_instance_nr or "").strip()
                    if conn_inst and node_instances:
                        if conn_inst.zfill(2) not in node_instances:
                            break  # host matches but wrong instance
                    conn.target_sid = node.sid
                    break

    def remove_node(self, sid: str) -> bool:
        """Remove a node and all associated connections/created users.

        Also detaches any WD `wd_backends` entries that pointed at this
        SID via `linked_node_sid`, so the WD's backend list doesn't
        carry phantom references that would re-create the placeholder
        on the next rediscover.
        """
        if sid not in self.nodes:
            return False
        del self.nodes[sid]
        self.connections = [c for c in self.connections
                           if c.source_sid != sid and c.target_sid != sid]
        self.created_users = [u for u in self.created_users if u.sid != sid]
        # Drop forged tickets issued by the deleted node — they're
        # tied to that node's signing PSE and become orphans.  Tickets
        # FROM other systems that target this SID via recipient pinning
        # are kept (the SID may come back; users can still re-test).
        self.forged_tickets = [t for t in self.forged_tickets
                               if t.sid != sid]
        # Detach WD backend links pointing at the now-deleted node so
        # an operator-initiated delete doesn't surface as a phantom
        # reference on the next rediscover.  The corresponding URL
        # prefixes / admin-table data stay on the WD's wd_backends so
        # the operator can re-promote if they delete by accident.
        for wd in self.nodes.values():
            for bk in (getattr(wd, "wd_backends", None) or []):
                if bk.get("linked_node_sid", "") == sid:
                    bk["linked_node_sid"] = ""
        return True

    def get_node(self, sid: str) -> Optional[SAPNode]:
        return self.nodes.get(sid)

    def rename_node_sid(self, old_sid: str, new_sid: str) -> str:
        """Rename a node's SID and update every referring field.

        Called by the operator-facing "Set SID" action — used most often
        to replace a placeholder Wxx / UNK_<ip> generated by the
        discovery cascade with the real three-letter SID once the
        operator has confirmed it.

        Returns "" on success, or an error string the caller can show.

        Side-effects: re-keys self.nodes, rewrites node.sid, then walks
        every collection that stores SIDs by value (connections,
        created_users, forged_tickets, created_destinations,
        secstore_entries, WD backend links) and rewrites matches.
        """
        if old_sid == new_sid:
            return ""
        if old_sid not in self.nodes:
            return f"Node {old_sid} not found"
        if new_sid in self.nodes:
            return f"Node {new_sid} already exists on the map"

        node = self.nodes.pop(old_sid)
        node.sid = new_sid
        self.nodes[new_sid] = node
        # Issue #85 — a rename is usually a placeholder→real promotion that
        # fills in the hostname; re-check the whitelist (idempotent).
        self._auto_lock(node)

        for c in self.connections:
            if c.source_sid == old_sid:
                c.source_sid = new_sid
            if c.target_sid == old_sid:
                c.target_sid = new_sid

        for u in self.created_users:
            if getattr(u, "sid", "") == old_sid:
                u.sid = new_sid

        for t in self.forged_tickets:
            if getattr(t, "sid", "") == old_sid:
                t.sid = new_sid
            if getattr(t, "recipient_sid", "") == old_sid:
                t.recipient_sid = new_sid
            if getattr(t, "issuer_sid", "") == old_sid:
                t.issuer_sid = new_sid
            if getattr(t, "trusting_sid", "") == old_sid:
                t.trusting_sid = new_sid

        for d in (self.created_destinations or []):
            if d.get("source_sid") == old_sid:
                d["source_sid"] = new_sid
            if d.get("target_sid") == old_sid:
                d["target_sid"] = new_sid

        for n in self.nodes.values():
            for e in (getattr(n, "secstore_entries", None) or []):
                if e.get("source_sid") == old_sid:
                    e["source_sid"] = new_sid
            for e in (getattr(n, "java_secstore_entries", None) or []):
                if e.get("target_sid") == old_sid:
                    e["target_sid"] = new_sid
            for e in (getattr(n, "java_destinations", None) or []):
                if e.get("target_sid") == old_sid:
                    e["target_sid"] = new_sid
            for bk in (getattr(n, "wd_backends", None) or []):
                if bk.get("linked_node_sid") == old_sid:
                    bk["linked_node_sid"] = new_sid
            if getattr(n, "discovered_via_wd_sid", "") == old_sid:
                n.discovered_via_wd_sid = new_sid
            if getattr(n, "linked_target_sid", "") == old_sid:
                n.linked_target_sid = new_sid
            for s in (getattr(n, "ssh_access", None) or []):
                if isinstance(s, dict) and s.get("from_sid") == old_sid:
                    s["from_sid"] = new_sid

        # Password-spray bookkeeping (#69): keys embed the sid as
        # "sid|client|user" — rewrite them so the per-user attempt
        # budget survives a rename and the operator doesn't quietly
        # get a fresh budget after a placeholder → real-SID swap.
        if self.spray_attempts_counter:
            renamed = {}
            prefix = f"{old_sid}|"
            for k, v in self.spray_attempts_counter.items():
                if k.startswith(prefix):
                    renamed[f"{new_sid}|{k[len(prefix):]}"] = v
                else:
                    renamed[k] = v
            self.spray_attempts_counter = renamed
        # The landscape-wide locked-users cache references sids inside
        # each entry's locked_on list — rewrite in place.
        for entry in (self.pwspray_locked_users or {}).values():
            for row in (entry.get("locked_on") or []):
                if row and len(row) >= 1 and row[0] == old_sid:
                    row[0] = new_sid

        # SAP(Host)Control entities (#91) reference the SAP SIDs they
        # manage by value — keep the host↔agent↔system links correct
        # across a placeholder → real-SID rename.
        for hc in (getattr(self, "host_control_nodes", None) or {}).values():
            hc.linked_sids = [new_sid if s == old_sid else s
                              for s in (hc.linked_sids or [])]
            hc.managed_sids = [new_sid if s == old_sid else s
                               for s in (hc.managed_sids or [])]
            if getattr(hc, "sid_primary", "") == old_sid:
                hc.sid_primary = new_sid

        return ""

    def find_node_by_host(self, hostname: str = "", ip: str = "",
                          instance_nr: str = "") -> Optional[SAPNode]:
        """Find a node matching a hostname or IP.

        Both parameters are checked against both IPs and hostnames,
        since RFC destinations often store an IP in the host field.

        When *instance_nr* is provided, prefer the node whose instances
        contain that number.  If multiple nodes share the same host but
        only one has the matching instance, that one wins.  Without an
        instance_nr (or when only one node matches) the first match is
        returned — preserving backward-compatible behaviour.
        """
        candidates = [s.strip() for s in (hostname, ip) if s and s.strip()]
        matches = []
        for node in self.nodes.values():
            node_ips = node.all_ips()
            node_names = node.all_hostnames()
            for val in candidates:
                if val in node_ips or val.lower() in node_names:
                    matches.append(node)
                    break

        if not matches:
            return None
        if not instance_nr:
            return matches[0]

        # Validate instance number against candidates
        inst = instance_nr.strip().zfill(2)
        for node in matches:
            if inst in node.instance_nrs():
                return node

        # Single match but wrong instance — not the same system
        if len(matches) == 1:
            node_insts = matches[0].instance_nrs()
            if node_insts and inst not in node_insts:
                return None
            return matches[0]  # no instances known yet, accept it

        # Multiple matches, none with matching instance — no match
        return None

    def find_node_by_instance(self, host: str, instance_nr: str) -> Optional[SAPNode]:
        """Find a node matching host + instance number."""
        return self.find_node_by_host(hostname=host, ip=host,
                                      instance_nr=instance_nr)

    def find_scc_by_alias(self, candidate: str):
        """Look up an existing SCC node by host OR ip alias.

        SCC HA-peer discovery paths get the peer's *host* string from
        different sources (REST API returns the operator-configured
        hostname like "s4hanadev"; backup zip returns whatever was in
        scc_config.ini).  Meanwhile the peer may already be on the map
        under its IP because it was in the original scan target list.
        A raw dict-key lookup misses this and materialises a duplicate
        SCC node — the exact bug where a Master↔Shadow link ends up
        pointing at a new "s4hanadev" node instead of the existing
        "192.168.2.209" one.

        Match rules, checked in order:
          1. Exact key match (fastest — the common case)
          2. Any existing node's .host or .ip equals candidate
          3. DNS: gethostbyname(candidate) matches an existing .ip,
             or gethostbyaddr(candidate) matches an existing .host

        Returns (key, SCCNode) on a hit; None otherwise.
        """
        if not candidate:
            return None
        c = candidate.strip()
        if not c:
            return None
        # 1. Exact key
        if c in self.scc_nodes:
            return c, self.scc_nodes[c]
        # 2. Host / ip field on any existing node
        cl = c.lower()
        for k, n in self.scc_nodes.items():
            if (n.host or "").lower() == cl or (n.ip or "").lower() == cl:
                return k, n
        # 3. Cross-reference SAP nodes on the map — a SAP node at
        #    the same IP as an SCC will typically know the local
        #    hostname (e.g. "s4hanadev") that the SCC's HA-peer
        #    payload uses.  This is the common case: the target
        #    reports its own bare hostname, which never resolves
        #    from the operator's machine.
        try:
            sap_ips = set()
            for sn in getattr(self, "nodes", {}).values():
                names = {h.lower() for h in
                         (getattr(sn, "all_hostnames", lambda: [])() or [])}
                ips = set(getattr(sn, "all_ips", lambda: [])() or [])
                # Fallbacks in case a SAPNode lacks the helpers.
                if not names and getattr(sn, "hostname", ""):
                    names = {sn.hostname.lower()}
                if not ips and getattr(sn, "ip", ""):
                    ips = {sn.ip}
                if cl in names or c in ips:
                    sap_ips.update(ips)
                    sap_ips.update(names)
            if sap_ips:
                for k, n in self.scc_nodes.items():
                    if ((n.host or "").lower() in sap_ips
                            or (n.ip or "") in sap_ips):
                        return k, n
        except Exception:
            pass
        # 4. DNS round-trip — swallow every socket error so a lookup
        #    against an internal-only host never blocks or raises.
        try:
            import socket
            resolved_ip = ""
            try:
                resolved_ip = socket.gethostbyname(c)
            except Exception:
                pass
            resolved_host = ""
            try:
                resolved_host = socket.gethostbyaddr(c)[0]
            except Exception:
                pass
            for k, n in self.scc_nodes.items():
                if resolved_ip and (n.ip or "") == resolved_ip:
                    return k, n
                if resolved_host and (n.host or "").lower() == resolved_host.lower():
                    return k, n
                # And symmetrically: resolve the existing node's alias
                # too, so an existing "s4hanadev" node matches a peer
                # given as "192.168.2.209".
                try:
                    if n.host and n.host != n.ip:
                        n_ip = socket.gethostbyname(n.host)
                        if n_ip == c:
                            return k, n
                except Exception:
                    pass
        except Exception:
            pass
        return None

    def upsert_host_control_node(self, hc) -> "HostControlNode":
        """Add or MERGE a SAP(Host)Control entity for its host (issue #242).

        A discovery pass (fast scan, SAPology deep scan, deep rescan) carries
        only discovery fields.  Blindly doing ``host_control_nodes[host] = hc``
        would clobber an existing entity's enrichment / exploitation state and
        the operator's map position on the next scan — exactly the clobber the
        separate HostControl family (#91) exists to avoid.  So merge:

          * refresh/accumulate discovery fields (ports, linked/managed SIDs,
            reachable, version, sid_primary — fill-only so a blank rescan can't
            wipe them);
          * NEVER overwrite pwned / CVE buckets / os-exec capability /
            credentials / findings / position / notes from a discovery pass.

        Returns the stored node (the merged existing one, or ``hc`` when new).
        """
        host = getattr(hc, "host", "") or ""
        if not host:
            return hc
        existing = self.host_control_nodes.get(host)
        if existing is None:
            self.host_control_nodes[host] = hc
            self._attach_hostcontrol_attack_findings(hc)
            return hc
        # Discovery fields — accumulate / fill-only.
        for p, lbl in (getattr(hc, "ports", None) or {}).items():
            existing.ports[p] = lbl
        for s in (getattr(hc, "linked_sids", None) or []):
            if s and s not in existing.linked_sids:
                existing.linked_sids.append(s)
        for s in (getattr(hc, "managed_sids", None) or []):
            if s and s not in existing.managed_sids:
                existing.managed_sids.append(s)
        if getattr(hc, "reachable", False):
            existing.reachable = True
        if getattr(hc, "version", "") and not existing.version:
            existing.version = hc.version
        if getattr(hc, "sid_primary", "") and not existing.sid_primary:
            existing.sid_primary = hc.sid_primary
        if getattr(hc, "os_access_type", "") and not existing.os_access_type:
            existing.os_access_type = hc.os_access_type
        if getattr(hc, "fingerprint_source", "") and not existing.fingerprint_source:
            existing.fingerprint_source = hc.fingerprint_source
        # Carry a fresh discovery finding over if the entity had none.
        if getattr(hc, "findings", None) and not existing.findings:
            existing.findings = list(hc.findings)
        self._attach_hostcontrol_attack_findings(existing)
        return existing

    def _attach_hostcontrol_attack_findings(self, hc) -> None:
        """Attach ATT&CK-tagged findings to a Host Agent so its activity
        shows on the ATT&CK heatmap / Navigator layer / report coverage (#91).

        HostControlNodes live OUTSIDE state.nodes, so the global findings
        bus' ``_persist_to_node`` (which resolves via ``get_node`` against
        state.nodes) can never reach them.  These findings are therefore
        written directly onto ``hc.findings``, deduped by name, with the
        technique IDs resolved from the capability key so the ATT&CK /
        compliance catalogs stay the single source of truth.  Idempotent:
        safe to re-run on every discovery/merge pass.
        """
        if hc is None:
            return
        host = getattr(hc, "host", "") or "?"
        try:
            from sapmap_attack import techniques_for
        except Exception:
            return
        try:
            from sapmap_compliance import frameworks_for
        except Exception:
            frameworks_for = lambda _k: []   # noqa: E731

        def _add(name: str, severity, capability: str) -> None:
            for f in (hc.findings or []):
                if getattr(f, "name", "") == name:
                    # Already present — upgrade severity when this pass is
                    # higher (the OS-exec finding goes HIGH -> CRITICAL once
                    # the box is pwned), but never downgrade.  Dedup-by-name
                    # alone would otherwise freeze the first severity.
                    try:
                        if int(getattr(f, "severity", 0) or 0) < int(severity):
                            f.severity = severity
                    except (TypeError, ValueError):
                        pass
                    return
            tids = list(techniques_for(capability) or [])
            if not tids:
                return
            try:
                tags = list(frameworks_for(capability) or [])
            except Exception:
                tags = []
            hc.findings.append(Finding(
                name=name,
                severity=severity,
                description=f"SAP Host Agent (SAPHostControl) on {host}",
                detail=capability,
                attack_techniques=tids,
                compliance_tags=tags,
            ))

        # Discovery — the Host Agent was fingerprinted on the host.
        _add(f"SAP Host Agent discovered on {host} "
             f"(SAPHostControl 1128/1129)",
             Severity.INFO, "recon.hostagent_fingerprint")
        # OS-exec capability / pwn — an OS shell as <sid>adm/sapadm owns
        # every co-located SAP instance on the box.
        if getattr(hc, "os_exec_capable", False) or getattr(hc, "pwned", False):
            sev = (Severity.CRITICAL if getattr(hc, "pwned", False)
                   else Severity.HIGH)
            _add(f"SAP Host Agent OS-exec (sapadm) on {host} "
                 f"— owns every co-located SAP system",
                 sev, "exploit.hostagent_osexec")

    def dedupe_scc_nodes(self) -> list:
        """Collapse duplicate SCC nodes that reference the same host
        under different aliases (e.g. "s4hanadev" and "192.168.2.209"
        both being the same physical Cloud Connector).

        Runs the same alias-matching logic as find_scc_by_alias — for
        each pair that resolves to the same host, keep the "richer"
        node (the one with a backup pulled, credentials captured,
        mappings, PP analysis, …) and merge missing fields from the
        sparser one before dropping it.

        Returns a list of (dropped_key, merged_into_key) tuples so
        callers can log what changed.  Safe to call repeatedly.
        """
        if len(self.scc_nodes) < 2:
            return []
        merged = []
        # Iterate over a copy of the keys so we can mutate the dict.
        keys = list(self.scc_nodes.keys())
        seen = set()
        # For each key, find every OTHER key that aliases to it.
        for k in keys:
            if k in seen or k not in self.scc_nodes:
                continue
            base = self.scc_nodes[k]
            # Collect every peer key that resolves to the same host as
            # base (by field match or by DNS).
            for other_key in list(self.scc_nodes.keys()):
                if other_key == k or other_key in seen:
                    continue
                if not self._scc_keys_alias(k, other_key):
                    continue
                other = self.scc_nodes[other_key]
                # Pick the richer node as the survivor.
                if _scc_richness(other) > _scc_richness(base):
                    survivor, loser = other, base
                    survivor_key, loser_key = other_key, k
                else:
                    survivor, loser = base, other
                    survivor_key, loser_key = k, other_key
                _merge_scc_fields(survivor, loser)
                del self.scc_nodes[loser_key]
                seen.add(loser_key)
                merged.append((loser_key, survivor_key))
                if loser_key == k:
                    # We dropped the outer iteration's node — stop
                    # aliasing against it.
                    base = survivor
                    k = survivor_key
        return merged

    def _scc_keys_alias(self, a: str, b: str) -> bool:
        """True iff SCC dict keys a and b reference the same physical
        Cloud Connector (host or IP alias, incl. DNS resolution)."""
        if a == b:
            return True
        na = self.scc_nodes.get(a)
        nb = self.scc_nodes.get(b)
        if na is None or nb is None:
            return False
        aliases_a = {s.lower() for s in (na.host or "", na.ip or "", a) if s}
        aliases_b = {s.lower() for s in (nb.host or "", nb.ip or "", b) if s}
        if aliases_a & aliases_b:
            return True
        # SAP-node cross-reference: a SAP node co-located with either
        # SCC contributes its hostname/IP aliases to that SCC's set.
        try:
            for sn in getattr(self, "nodes", {}).values():
                names = {h.lower() for h in
                         (getattr(sn, "all_hostnames", lambda: [])() or [])}
                ips = set(getattr(sn, "all_ips", lambda: [])() or [])
                if not names and getattr(sn, "hostname", ""):
                    names = {sn.hostname.lower()}
                if not ips and getattr(sn, "ip", ""):
                    ips = {sn.ip}
                node_aliases = names | ips
                touches_a = bool(node_aliases & aliases_a)
                touches_b = bool(node_aliases & aliases_b)
                if touches_a:
                    aliases_a |= node_aliases
                if touches_b:
                    aliases_b |= node_aliases
            if aliases_a & aliases_b:
                return True
        except Exception:
            pass
        # DNS both directions.
        try:
            import socket
            for x in list(aliases_a):
                try:
                    if socket.gethostbyname(x).lower() in aliases_b:
                        return True
                except Exception:
                    pass
            for x in list(aliases_b):
                try:
                    if socket.gethostbyname(x).lower() in aliases_a:
                        return True
                except Exception:
                    pass
        except Exception:
            pass
        return False

    # -- Connection management --

    def materialise_type_g_target(self, conn: "RFCConnection",
                                     allow_placeholder: bool = True) -> None:
        """Attach a target node to a Type-G / HTTP RFCConnection.

        First tries to link to an existing node via find_node_by_host
        against the URL's hostname (Phase 3).  When no match exists
        AND ``allow_placeholder=True``, synthesises a placeholder
        node so the connection line has somewhere to end on the map
        (Phase 3b):

          * conn.is_btp_dest → reuse the existing BTPDISC_<slug>
            path for uniformity with BTP-sourced destinations.
          * otherwise         → RFCDISC_<slug> with
            discovered_via_rfc_g=True.

        ``allow_placeholder=False`` is the safe default used by
        ``add_connection``: we don't know yet whether the target is
        actually reachable, so plotting a placeholder for every
        RFCDES row would litter the map with dead-URL boxes.  Callers
        that have just verified reachability (ping_ok=True) pass
        allow_placeholder=True to promote the target.

        No-op for Type-3 connections (conn.conn_type != 'http') or
        when target_sid is already populated (e.g. by an earlier
        active probe in the retrieval pipeline).
        """
        if (getattr(conn, "conn_type", "rfc") or "rfc") != "http":
            return
        if conn.target_sid:
            return
        url = (conn.http_url or "").strip()
        if not url:
            return
        try:
            from urllib.parse import urlparse
            host = (urlparse(url).hostname or "").strip()
        except Exception:
            host = ""
        if not host:
            return

        # BTP-cloud short-circuit — hostnames matching *.hana.ondemand.com
        # (and the other BTP suffixes recognised by _classify_type_g_target)
        # belong on the cloud tier, not the on-prem layer.  Reuse an
        # existing BTPSubaccountNode when one already covers the same
        # FQDN, else synthesise a fresh cloud-shaped node.  This runs
        # regardless of ping_ok / allow_placeholder — a BTP tenant that
        # 401s on ping is still a legitimate landing zone for the edge,
        # and the operator needs the visual link.  Fixes: BTP conns
        # (is_btp_dest=True) ending up with target_sid='' after every
        # Retrieve-RFCs pass because _classify_type_g_target flags the
        # conn but doesn't attach a target.
        host_lc = host.lower()
        _BTP_SUFFIXES = (
            ".hana.ondemand.com",
            ".hana.ondemand.cn",
            ".hana.ondemand.sap",
            ".cloud.sap",
        )
        is_btp_host = (getattr(conn, "is_btp_dest", False)
                       or any(host_lc.endswith(sfx)
                              for sfx in _BTP_SUFFIXES))
        if is_btp_host:
            # Prefer an already-registered BTP subaccount whose FQDN
            # matches this hostname (exact key, then subdomain suffix
            # match so multiple destinations for the same tenant fold
            # into one cloud node).
            btp_uuid = None
            if host_lc in self.btp_subaccounts:
                btp_uuid = host_lc
            else:
                parts = host_lc.split(".")
                subdomain = parts[0] if parts else ""
                if subdomain:
                    for u, sub in self.btp_subaccounts.items():
                        if (getattr(sub, "subdomain", "") or "").lower() == subdomain:
                            btp_uuid = u
                            break
            if btp_uuid is None:
                parts = host_lc.split(".")
                subdomain = parts[0] if parts else ""
                region = parts[2] if len(parts) >= 3 else ""
                btp_uuid = host_lc
                self.btp_subaccounts[btp_uuid] = BTPSubaccountNode(
                    uuid=btp_uuid,
                    display_name=subdomain or host_lc,
                    region=region,
                    subdomain=subdomain,
                )
            conn.target_sid = btp_uuid
            conn.target_host = host
            conn.is_btp_dest = True
            return

        existing = self.find_node_by_host(hostname=host, ip=host)
        if existing is not None:
            conn.target_sid = existing.sid
            conn.target_host = existing.hostname or host
            conn.target_ip = existing.ip or (
                host if _looks_like_ipv4(host) else "")
            return

        # No existing node found.  When the caller hasn't confirmed
        # reachability yet, bail out without materialising — we don't
        # want to plot dead-URL boxes for every dangling Type-G
        # destination in RFCDES.  Ping loops that observe ping_ok=True
        # re-call with allow_placeholder=True to promote.
        if not allow_placeholder:
            return

        # No existing node — synthesise a placeholder.  Pick the
        # BTP path when the destination classifier flagged the
        # hostname as a BTP tenant; else use the RFC-G equivalent.
        if getattr(conn, "is_btp_dest", False):
            slug_prefix = "BTPDISC_"
        else:
            slug_prefix = "RFCDISC_"
        slug = (host.replace(".", "_").replace("-", "_")
                    .replace(":", "_").upper())
        sid_base = f"{slug_prefix}{slug}"
        sid = sid_base
        n = 2
        while sid in self.nodes:
            sid = f"{sid_base}_{n}"
            n += 1

        # System-type inference from URL port (best effort).
        port = 0
        try:
            from urllib.parse import urlparse as _urlparse
            port = _urlparse(url).port or 0
        except Exception:
            pass
        inferred_type = "UNKNOWN"
        inst_nr = ""
        if getattr(conn, "is_btp_dest", False):
            inferred_type = "BTP"
        elif getattr(conn, "os_access_type", "").startswith("sapcontrol"):
            inferred_type = "ABAP+JAVA"  # SAPControl runs on both
            # 5NN13/5NN14 → instance NN
            if 50000 <= port <= 59999 and port % 100 in (13, 14):
                inst_nr = f"{(port - 50000) // 100:02d}"
        elif getattr(conn, "os_access_type", "") == "hostagent_sapadm":
            inferred_type = "SAP"
        elif 50000 <= port <= 59999 and port % 100 == 0:
            # 5NN00 → Java HTTP for instance NN
            inferred_type = "JAVA"
            inst_nr = f"{(port - 50000) // 100:02d}"
        elif 8000 <= port <= 8099:
            # 80NN → ABAP ICM HTTP for instance NN
            inferred_type = "ABAP"
            inst_nr = f"{port - 8000:02d}"

        is_ip = _looks_like_ipv4(host)
        placeholder = SAPNode(
            sid=sid,
            system_type=inferred_type,
            hostname="" if is_ip else host,
            ip=host if is_ip else "",
            instances=([InstanceInfo(
                instance_nr=inst_nr,
                ip=host if is_ip else "",
                ports={port: "http"} if port else {})]
                if inst_nr else []),
        )
        placeholder.linked_target_sid = conn.source_sid
        if getattr(conn, "is_btp_dest", False):
            placeholder.discovered_via_btp = True
        else:
            placeholder.discovered_via_rfc_g = True
        self.nodes[sid] = placeholder
        # Issue #85 — Type-G / BTP destination targets are exactly where the
        # whitelist's cloud examples (s3/ec2.amazonaws.com) materialise as
        # placeholder nodes; this direct write bypasses add_node, so auto-lock
        # here or they would never be gated.
        self._auto_lock(placeholder)
        conn.target_sid = sid
        conn.target_host = "" if is_ip else host
        conn.target_ip = host if is_ip else ""
        if inst_nr:
            conn.target_instance_nr = inst_nr

    def add_connection(self, conn: RFCConnection) -> None:
        # Type-G / HTTP destinations: try to LINK to an existing node
        # matching the URL host, but do NOT auto-materialise a
        # placeholder here — we don't know yet whether the target is
        # reachable, and littering the map with dead-URL RFCDISC_
        # boxes for every dangling destination is worse than showing
        # nothing.  The ping loop (Retrieve RFCs / Test HTTP) re-calls
        # materialise_type_g_target with allow_placeholder=True once
        # it has confirmed ping_ok=True.
        self.materialise_type_g_target(conn, allow_placeholder=False)
        was_new_or_elevated = True
        # Avoid duplicates
        for existing in self.connections:
            if (existing.source_sid == conn.source_sid and
                    existing.destination_name == conn.destination_name):
                # Only emit a finding if the SAP_ALL / logon state just
                # improved — otherwise updates on every poll would spam.
                if (existing.has_sap_all and existing.logon_successful
                        and conn.has_sap_all and conn.logon_successful):
                    was_new_or_elevated = False
                # Preserve enrichment fields from the existing
                # connection when the incoming one doesn't carry them.
                # Retrieve RFCs rebuilds connections from RFCDES with
                # empty secstore_password / profiles / etc.; without
                # this merge we'd lose the SecStore-decrypted password.
                preserve_if_empty = (
                    "secstore_password", "profiles", "roles",
                    "has_sap_all", "user_detail_error",
                    "logon_successful", "logon_tested",
                    "ping_ok", "tested", "latency_ms",
                    "sapxpg_remote_works", "remote_user_created",
                    "remote_user_name", "soap_rfc_verified",
                    # target_sid / target_host / target_ip preserved so a
                    # bare RFCDES re-fetch (which parses only source-side
                    # options) doesn't erase a target link established by
                    # an earlier probe — most importantly the
                    # is_btp_dest → BTPSubaccountNode link set by
                    # materialise_type_g_target.
                    "target_sid", "target_host", "target_ip",
                )
                for attr in preserve_if_empty:
                    old_val = getattr(existing, attr, None)
                    new_val = getattr(conn, attr, None)
                    if old_val and not new_val:
                        setattr(conn, attr, old_val)
                idx = self.connections.index(existing)
                self.connections[idx] = conn
                break
        else:
            self.connections.append(conn)
        # If the source node already has decrypted SecStore entries,
        # look up the password for this destination now.  Covers the
        # SecStore-first-then-Retrieve-RFCs order, where the conn is
        # brand new and the preserve-on-replace logic above doesn't fire.
        if not conn.secstore_password and conn.source_sid:
            src = self.get_node(conn.source_sid)
            if src and getattr(src, "secstore_entries", None):
                for entry in src.secstore_entries:
                    if (entry.get("dest_name", "") == conn.destination_name
                            and entry.get("password")):
                        conn.secstore_password = entry["password"]
                        break
        if (was_new_or_elevated and getattr(conn, 'logon_successful', False)
                and getattr(conn, 'has_sap_all', False)
                and conn.source_sid and conn.target_sid):
            try:
                from sapmap_findings import emit_finding
                # source_sid/target_sid travel in meta so the UI pulse
                # overlay can light up the specific edge between them.
                emit_finding(
                    "CRITICAL", conn.source_sid,
                    f"RFC destination {conn.destination_name!r} "
                    f"logs on to {conn.target_sid} as SAP_ALL "
                    f"— lateral-movement hop confirmed",
                    meta={"source_sid": conn.source_sid,
                          "target_sid": conn.target_sid},
                    attack_capability="lateral.rfc_propagate",
                )
            except Exception:
                pass

    def fold_btp_placeholders(self, canonical) -> int:
        """Merge FQDN-keyed placeholder BTP subaccounts into ``canonical``.

        materialise_type_g_target creates a BTPSubaccountNode keyed by the
        destination host FQDN (``<sub>.authentication.<region>.hana.
        ondemand.com``) the first time any RFC destination points at a
        BTP tenant — before the operator has run mint/harvest.  Later,
        when the mint/harvest path lands a token for the same tenant,
        it registers a *second* BTPSubaccountNode keyed by the real
        subaccount UUID, leaving two identical clouds side-by-side.

        This helper folds every other entry that shares ``canonical.
        subdomain`` (case-insensitive) into ``canonical``: connection
        target_sid pointers are rewritten to canonical.uuid, any
        destinations/position the placeholder accumulated are absorbed
        only when canonical is still empty, and the placeholder entry
        is deleted.  Returns the number of placeholders folded.

        Called by the mint/harvest sites once ``canonical.subdomain``
        is populated (so subdomain-matching is safe).
        """
        if not canonical:
            return 0
        subdomain = (canonical.subdomain or "").lower()
        if not subdomain:
            return 0
        canonical_uuid = canonical.uuid
        folded = 0
        for placeholder_uuid in list(self.btp_subaccounts.keys()):
            if placeholder_uuid == canonical_uuid:
                continue
            placeholder = self.btp_subaccounts[placeholder_uuid]
            if (getattr(placeholder, "subdomain", "") or "").lower() != subdomain:
                continue
            # Rewrite every connection's target_sid so edges keep
            # terminating on the canonical cloud after the placeholder
            # is deleted.
            for c in self.connections:
                if c.target_sid == placeholder_uuid:
                    c.target_sid = canonical_uuid
            # Absorb visual position only if canonical hasn't been
            # positioned yet (operator drag on the placeholder shouldn't
            # be lost).
            if not canonical.position and placeholder.position:
                canonical.position = placeholder.position
            # Absorb destinations only when canonical still has none —
            # the real UUID node from mint/harvest carries authoritative
            # destination data with cleartext creds; never overwrite it.
            if not canonical.destinations and placeholder.destinations:
                canonical.destinations = placeholder.destinations
            del self.btp_subaccounts[placeholder_uuid]
            folded += 1
        return folded

    def notify_sap_all_if_elevated(self, conn) -> None:
        """Emit a CRITICAL finding (with source/target meta for the pulse
        overlay) when a connection's has_sap_all + logon_successful flags
        are both True.

        The findings bus already dedupes identical (severity, node, msg)
        tuples within a 60s window, so this can safely be called multiple
        times from each RFC-check site without spamming the banner.  The
        payload mirrors the one produced by ``add_connection`` — the goal
        here is to cover the GUI flow where flags are mutated directly on
        an existing connection object rather than re-added.
        """
        if not (getattr(conn, 'logon_successful', False)
                and getattr(conn, 'has_sap_all', False)
                and conn.source_sid and conn.target_sid):
            return
        try:
            from sapmap_findings import emit_finding
            emit_finding(
                "CRITICAL", conn.source_sid,
                f"RFC destination {conn.destination_name!r} "
                f"logs on to {conn.target_sid} as SAP_ALL "
                f"— lateral-movement hop confirmed",
                meta={"source_sid": conn.source_sid,
                      "target_sid": conn.target_sid},
                attack_capability="lateral.rfc_propagate",
            )
        except Exception:
            pass

    def get_connections_from(self, sid: str) -> list:
        return [c for c in self.connections if c.source_sid == sid]

    def get_connections_to(self, sid: str) -> list:
        return [c for c in self.connections if c.target_sid == sid]

    # -- User tracking --

    def track_created_user(self, user: CreatedUser) -> None:
        self.created_users.append(user)
        node = self.get_node(user.sid)
        if node:
            node.created_users.append(user)
            node.pwned = True
            # Successful user creation proves the client exists and is
            # reachable.  Add it to the enumerated clients list so the
            # System Details modal reflects what we verified, rather
            # than only what an explicit T000 read returned.  Category
            # 'V' = verified-via-user-creation (distinct from 'P'
            # productive / 'C' customizing read from T000).
            if user.client:
                cli = user.client.zfill(3)
                if not any(c.get("nr") == cli for c in node.clients):
                    node.clients.append({"nr": cli, "category": "V"})
            # Pin the credential as verified — track_created_user is
            # only reached AFTER the creation path ran test_connection
            # (and typically _user_has_sap_all) against the fresh
            # user, so we know these creds work end-to-end.  Without
            # this the GW-exploit / dpmon paths leave the credential
            # dangling in node.created_users, but nothing lands in
            # node.credentials with verified=True — downstream
            # consumers that filter on verified (e.g. TMS SM59-test
            # source-side cred collector) then act as if we have no
            # working credential at all.
            #
            # Dedupe by (username, client) — if a matching entry
            # already exists, upgrade its ``verified`` flag rather
            # than appending a duplicate.  Password is refreshed too
            # in case the creation just rotated it.
            if user.password and user.username:
                cli = (user.client or "").zfill(3) if user.client else ""
                match_key = (user.username.upper(), cli)
                existing = None
                for c in node.credentials:
                    ex_cli = (c.client or "").zfill(3) if c.client else ""
                    if (c.username or "").upper() == match_key[0] \
                            and ex_cli == match_key[1]:
                        existing = c
                        break
                if existing is not None:
                    existing.password = user.password
                    existing.verified = True
                    if user.instance_nr and not existing.instance_nr:
                        existing.instance_nr = user.instance_nr
                else:
                    node.credentials.append(Credentials(
                        username=user.username,
                        password=user.password,
                        client=user.client or "000",
                        instance_nr=user.instance_nr or "00",
                        verified=True,
                    ))
        # Map the creation METHOD to the right ATT&CK capability key so
        # the heatmap reflects what the operator actually exercised.
        # Methods that use an established RFC destination from another
        # SAPNode (BAPI + secstore + TCPIP SXPG) count as Lateral
        # Movement (T1021 Remote Services + T1078 Valid Accounts).
        # Methods that use an initial-access exploit on the target
        # itself (gw_exploit, java_recon) carry the corresponding
        # exploit capability so we don't double-count.
        _METHOD_ATTACK_CAP = {
            # ---- Initial Access (the exploit chain that lands the user) ----
            "gw_exploit":               "exploit.10kblaze",
            "java_recon":               "exploit.cve_2020_6287",
            # ---- Privilege Escalation ----
            "dpmon_sap_star":           "privesc.dpmon_sap_star",
            # ---- Lateral Movement via RFC ----
            #      Anything using a Type-3 RFC destination + BAPI_USER_CREATE1
            #      or TCP/IP RFC + SXPG_STEP_XPG_START is by definition
            #      remote-services lateral movement (T1021).
            "bapi_create":              "lateral.rfc_propagate",
            "rfc_destination":          "lateral.rfc_propagate",
            "direct_bapi_via_secstore": "lateral.rfc_propagate",
            "direct_bapi_pwd_reset":    "lateral.rfc_propagate",
            "direct_bapi_recreate":     "lateral.rfc_propagate",
            "secstore_direct":          "lateral.rfc_propagate",
            "tcpip_sxpg":               "lateral.rfc_propagate",
            # Phase 3a SOAP-RFC over HTTP — same semantic as direct
            # BAPI but transport is the ICM HTTP port (not gateway),
            # so it works against firewalled targets.  Still T1021 +
            # T1078 — lateral movement via remote services with
            # SecStore-recovered creds.
            "soap_rfc_via_secstore":    "lateral.rfc_propagate",
            # ``existing`` and ``reused_existing`` are reached only AFTER
            # a successful RFC connection to the target verified that
            # our user already lives there.  No fresh BAPI create, but
            # the lateral-movement primitive (Type-3 RFC + valid
            # account) WAS exercised — so they still count as T1021 +
            # T1078 on the heatmap.  Without this the operator runs a
            # propagate, sees JORIS@SAP_ALL on the remote, then notices
            # Lateral Movement stays dark on the matrix because the
            # account was pre-provisioned from a prior run.
            "existing":                 "lateral.rfc_propagate",
            "reused_existing":          "lateral.rfc_propagate",
            # ---- Not a true creation / lateral event ----
            #      Empty string = no ATT&CK tag.
            "provided":                 "",
            "java_preexisting_cached":  "",
        }
        try:
            from sapmap_findings import emit_finding
            emit_finding(
                "CRITICAL", user.sid,
                f"User {user.username!r} created on client {user.client} "
                f"via {user.method} — system pwned",
                attack_capability=_METHOD_ATTACK_CAP.get(user.method, ""),
            )
        except Exception:
            pass

        # Implicit SecStore download — RSECTAB is the highest-value
        # immediate-loot on an ABAP system, the just-created user
        # typically has SAP_ALL, and operators routinely run this
        # action right after every create-user.  Fire-and-forget on
        # a daemon thread so the create-user flow itself isn't
        # blocked by the RSECTAB read.
        if node and "ABAP" in (node.system_type or "").upper():
            self._auto_download_secstore_async(node)

    # -- Forged ticket tracking --

    def track_forged_ticket(self, ticket: ForgedTicket) -> None:
        """Register a newly forged MYSAPSSO2 ticket.

        Stores the ticket BOTH on the issuing SID's node (so the UI
        can show "this system has ticket forgeries against it") AND on
        the global state.forged_tickets list (so we can enumerate the
        full set without iterating every node).  Mirrors the
        :meth:`track_created_user` two-tier pattern.

        Emits a CRITICAL finding — ticket forgery gives the operator
        impersonation across the entire STRUSTSSO2 trust subgraph and
        is arguably the highest-impact post-exploitation primitive
        SAPMAP can produce.
        """
        self.forged_tickets.append(ticket)
        node = self.get_node(ticket.sid)
        if node:
            node.forged_tickets.append(ticket)
            node.pwned = True
        try:
            from sapmap_findings import emit_finding
            pin_note = ""
            if ticket.recipient_sid:
                pin_note = (f" pinned to {ticket.recipient_sid}/"
                            f"{ticket.recipient_client}")
            emit_finding(
                "CRITICAL", ticket.sid,
                f"MYSAPSSO2 ticket forged: {ticket.user!r}@"
                f"{ticket.client}{pin_note}, "
                f"valid {ticket.validity_min} min — replayable across "
                f"the {ticket.sid} STRUSTSSO2 trust subgraph",
                attack_capability="lateral.mysapsso2_forge",
            )
        except Exception:
            pass

    def track_captured_ticket(self, ticket: ForgedTicket) -> None:
        """Register a MYSAPSSO2 ticket CAPTURED from a live logon.

        Unlike :meth:`track_forged_ticket`, this ticket was issued by the
        system itself in response to a valid authenticated logon (see the
        ASCS_GW capture listener) — it was NOT minted from a stolen signing
        key.  So this does NOT mark the node ``pwned`` (no key was
        compromised), but the captured ticket is a reusable, system-signed
        bearer credential and is tracked on the same two-tier list
        (``node.forged_tickets`` + global ``state.forged_tickets``) so the UI
        and the propagate / replay machinery enumerate and reuse it exactly
        like a forged one.
        """
        self.forged_tickets.append(ticket)
        node = self.get_node(ticket.sid)
        if node:
            node.forged_tickets.append(ticket)
        try:
            from sapmap_findings import emit_finding
            pin_note = ""
            if ticket.recipient_sid:
                pin_note = (f" pinned to {ticket.recipient_sid}/"
                            f"{ticket.recipient_client}")
            emit_finding(
                "HIGH", ticket.sid,
                f"MYSAPSSO2 ticket captured: {ticket.user!r}@"
                f"{ticket.client}{pin_note}, valid "
                f"{ticket.validity_min} min — a system-signed bearer "
                f"credential replayable password-free across the "
                f"{ticket.sid} STRUSTSSO2 trust subgraph",
                attack_capability="lateral.mysapsso2_capture",
            )
        except Exception:
            pass

    def track_captured_credential(self, cred, sid: str = "",
                                  source: str = "") -> None:
        """Register a logon CREDENTIAL captured off the wire — the
        non-ticket sibling of :meth:`track_captured_ticket`.

        A password-based logon (or a forwarded user read) redirected to a
        rogue ASCS gateway yields a reusable credential directly, no signing
        key needed.  The credential is stored on the target node's
        ``credentials`` list with ``verified=False`` (it has not been
        test-logged-on yet) so the UI shows it and the operator can promote
        it with a Test Connection.  De-duped on (username, kind).  Does NOT
        mark the node ``pwned``.
        """
        node = self.get_node(sid) if sid else None
        if node is not None:
            if node.credentials is None:
                node.credentials = []
            for c in node.credentials:
                if (getattr(c, "username", "") == getattr(cred, "username", "")
                        and getattr(c, "kind", "") == getattr(cred, "kind", "")):
                    return
            node.credentials.append(cred)
        try:
            from sapmap_findings import emit_finding
            src = f" (via {source})" if source else ""
            emit_finding(
                "HIGH", sid or "?",
                f"Logon credential captured off the wire: user "
                f"{getattr(cred, 'username', '?')!r} client "
                f"{getattr(cred, 'client', '')}{src} — a password-based "
                f"logon redirected to the rogue ASCS gateway yields a "
                f"reusable credential with no signing key",
                attack_capability="lateral.ascs_gw_credential_capture",
            )
        except Exception:
            pass

    def get_forged_tickets_for(self, sid: str) -> list:
        """Return tickets issued BY the given SID (i.e., signed by
        that system's SAPSYS.pse).  Includes expired ones — callers
        that want only live tickets must filter via
        ``ForgedTicket.is_expired()``.
        """
        return [t for t in self.forged_tickets if t.sid == sid]

    def get_forged_tickets_targeting(self, sid: str,
                                       client: str = "") -> list:
        """Return tickets that could be replayed against the given
        receiver.  Includes:
          * tickets explicitly pinned to ``sid`` (and optionally ``client``)
          * tickets with NO pinning (open scope — every trusted receiver)
        Excludes expired tickets.
        """
        out = []
        for t in self.forged_tickets:
            if t.is_expired():
                continue
            # Open-scope tickets work against any trusted receiver
            if not t.recipient_sid:
                out.append(t)
                continue
            if t.recipient_sid != sid:
                continue
            if client and t.recipient_client and t.recipient_client != client:
                continue
            out.append(t)
        return out

    def _auto_download_secstore_async(self, node) -> None:
        """Trigger an implicit RSECTAB download on a background thread.

        Skipped when this node already has secstore entries (avoid
        duplicate work after multiple user-creation events on the
        same node).  Failures never escape — the caller's create-user
        flow continues regardless.
        """
        if getattr(node, "secstore_entries", None):
            return  # already populated by a previous run
        import threading as _t
        def _run():
            try:
                from sapmap_findings import emit_finding
                from sapmap_secstore import (
                    download_and_decrypt, integrate_results, save_loot,
                    DEFAULT_KEY_HEX,
                )
                from sapmap_state import ensure_loot_dir
                creds = node.best_credentials()
                if not creds:
                    return

                # Phase 3b: if the target's gateway is unreachable
                # but we have a SOAP-RFC route, pass a soap_session
                # so the RSECTAB-via-ABAP step routes over HTTP.
                # Without this, every chunked RFC_ABAP_INSTALL_AND_RUN
                # attempt would silently burn 60s on pyrfc retries —
                # the auto-download would always fail on HTTP-only
                # targets.
                from sapmap_gui import (
                    resolve_soap_session_for_node)
                soap_session, soap_route = (
                    resolve_soap_session_for_node(
                        self, node, timeout=180.0))
                if soap_session is not None:
                    print(f"[*] SecStore {node.sid} (auto): "
                          f"gateway down — using SOAP-RFC "
                          f"via {soap_route['via_destination']}")

                emit_finding(
                    "INFO", node.sid,
                    "Auto-downloading SecStore (RSECTAB) — triggered "
                    "by user creation; this is the high-value loot "
                    "operators always want first.",
                    ref="secstore.auto.download.start")
                print(f"[*] SecStore {node.sid} (auto): starting after "
                      f"user creation — using best credentials")
                results = download_and_decrypt(
                    node, creds, DEFAULT_KEY_HEX, state=self,
                    soap_session=soap_session,
                    soap_route=soap_route)
                integrate_results(node, self, results)
                ok = [r for r in results
                      if not r.get("error") and r.get("password")]
                outfile = save_loot(node.sid, results,
                                     ensure_loot_dir("secstore"))
                print(f"[+] SecStore {node.sid} (auto): "
                      f"{len(results)} entries, {len(ok)} decrypted "
                      f"→ {outfile}")
                if ok:
                    emit_finding(
                        "CRITICAL", node.sid,
                        f"ABAP SecStore decrypted (auto-triggered "
                        f"after user creation) — {len(ok)} RFC "
                        f"destination password(s) recovered.",
                        ref="secstore.auto.decrypted",
                        attack_capability="creds.abap_secstore")
            except Exception as e:
                print(f"[-] SecStore {node.sid} (auto): failed "
                      f"silently — {e}")
        _t.Thread(target=_run, daemon=True,
                   name=f"secstore-auto-{node.sid}").start()

    # -- RFC check cache --

    def is_rfc_checked(self, destination_name: str) -> bool:
        return destination_name in self.rfc_check_cache

    def cache_rfc_check(self, destination_name: str, result: dict) -> None:
        self.rfc_check_cache[destination_name] = result

    def reset_rfc_cache(self) -> None:
        self.rfc_check_cache.clear()

    # -- Statistics --

    def stats(self) -> dict:
        # Count SAP nodes + SCCs + BTP subaccounts + DBCON cylinders.
        # The map draws a lightning bolt over any of those when their
        # .pwned flag is set, so the status-bar count has to include
        # all four or the operator sees an off-by-one (e.g. "Pwned: 6"
        # while the map shows 7 ⚡ symbols — one of them on a DBCON
        # cylinder that we've planted SAPMAP00 on via direct SQL).
        scc_pwned = sum(1 for s in self.scc_nodes.values()
                        if getattr(s, "pwned", False))
        btp_pwned = sum(1 for b in (self.btp_subaccounts or {}).values()
                         if getattr(b, "pwned", False))
        # SAP(Host)Control entities (#91) are their own map boxes / ⚡
        # candidates, so they count as "systems" for the status-bar to
        # match what the operator sees — same treatment as SCC/BTP.
        hostctrl_pwned = sum(1 for h in (self.host_control_nodes or {}).values()
                             if getattr(h, "pwned", False))
        dbcon_edges_total = sum(
            len(getattr(n, "dbcon_edges", None) or [])
            for n in self.nodes.values())
        dbcon_pwned = sum(
            1 for n in self.nodes.values()
              for e in (getattr(n, "dbcon_edges", None) or [])
              if getattr(e, "pwned", False))
        # Exclude bare AWS placeholder SAPNodes (CSI_AWS_EC2 /
        # CSI_AWS_S3) — the frontend hides them from the map, so
        # counting them here would make the status-bar disagree
        # with what the operator sees ("14 systems" vs "I count 12").
        visible_sap_nodes = [n for n in self.nodes.values()
                              if not _is_bare_aws_default_node(n, self)]
        # SAProuter nodes already live in self.nodes (SAPNode with
        # .saprouter set), so they are counted via len(self.nodes).
        # SCCs, BTP subaccounts, and DBCON edges are tracked
        # separately, so summed in explicitly to match the box count
        # the operator sees on the map — each DBCON cylinder is its
        # own map box and its own ⚡ candidate, so it counts as a
        # "system" for the % readout to be honest.
        return {
            "systems": (len(visible_sap_nodes)
                        + len(self.scc_nodes)
                        + len(self.btp_subaccounts or {})
                        + len(self.host_control_nodes or {})
                        + dbcon_edges_total),
            "connections": len(self.connections),
            "pwned": (sum(1 for n in visible_sap_nodes if n.pwned)
                      + scc_pwned + btp_pwned + hostctrl_pwned + dbcon_pwned),
            "users_created": len(self.created_users),
            "production_systems": sum(1 for n in self.nodes.values() if n.is_production),
            "critical_connections": sum(1 for c in self.connections
                                        if c.has_sap_all and c.logon_successful),
        }

    # -- Serialization --

    def to_dict(self) -> dict:
        # #248 — refresh each node's derived instance roles before serializing.
        # to_dict() is the single chokepoint for both the map payload
        # (get_state_dict) and the on-disk .sapmap, so recomputing here keeps
        # roles current no matter which producer last touched the instances.
        # Purely derived + idempotent; never fails serialization.
        for _node in self.nodes.values():
            try:
                _node.recompute_instance_roles()
            except Exception:
                pass
        return {
            "version": self.version,
            "timestamp": self.timestamp,
            "scan_config": self.scan_config,
            "evasion": dict(self.evasion or {}),
            "nodes": {sid: node.to_dict() for sid, node in self.nodes.items()},
            "connections": [c.to_dict() for c in self.connections],
            "created_users": [u.to_dict() for u in self.created_users],
            "created_destinations": self.created_destinations,
            "rfc_check_cache": self.rfc_check_cache,
            "forged_tickets": [t.to_dict()
                               for t in self.forged_tickets],
            "trust_relations": [r.to_dict()
                                for r in self.trust_relations],
            "scc_nodes": {h: n.to_dict() for h, n in self.scc_nodes.items()},
            "btp_subaccounts": {
                u: n.to_dict() for u, n in self.btp_subaccounts.items()
            },
            "host_control_nodes": {
                h: n.to_dict() for h, n in self.host_control_nodes.items()
            },
            "spray_attempts_counter": dict(self.spray_attempts_counter or {}),
            "pwspray_locked_users": dict(self.pwspray_locked_users or {}),
            "spray_runs": list(self.spray_runs or []),
            "logon_banner_runs": list(self.logon_banner_runs or []),
            "snc_secudir": self.snc_secudir,
            "snc_sapcryptolib": self.snc_sapcryptolib,
            "snc_identity": self.snc_identity,
            "snc_credentials": {
                cid: c.to_dict() for cid, c in self.snc_credentials.items()
            },
            "active_snc_cred_id": self.active_snc_cred_id,
            # Issue #85 — host-scoped lock guardrail state.
            "locked_hosts": [dict(r) for r in (self.locked_hosts or [])],
            "unlock_log": [dict(r) for r in (self.unlock_log or [])],
            "lock_whitelist": [str(p) for p in (self.lock_whitelist or [])],
            "locked_btp_subaccounts": [
                dict(r) for r in (self.locked_btp_subaccounts or [])],
        }

    @classmethod
    def from_dict(cls, d: dict) -> SAPMAPState:
        state = cls(
            version=d.get("version", "1.0"),
            timestamp=d.get("timestamp", ""),
            scan_config=d.get("scan_config", {}),
            evasion=dict(d.get("evasion") or {}),
            rfc_check_cache=d.get("rfc_check_cache", {}),
        )
        for sid, node_d in d.get("nodes", {}).items():
            state.nodes[sid] = SAPNode.from_dict(node_d)
        state.connections = [RFCConnection.from_dict(c) for c in d.get("connections", [])]
        state.created_users = [CreatedUser.from_dict(u) for u in d.get("created_users", [])]
        state.created_destinations = d.get("created_destinations", [])
        state.forged_tickets = [ForgedTicket.from_dict(t)
                                for t in d.get("forged_tickets", [])]
        state.trust_relations = [TrustRelation.from_dict(r)
                                 for r in d.get("trust_relations", [])]
        for host, scc_d in d.get("scc_nodes", {}).items():
            state.scc_nodes[host] = SCCNode.from_dict(scc_d)
        # Fold SCC nodes that reference the same physical host under
        # different aliases (hostname vs IP).  Older state files can
        # carry a duplicate when HA-peer discovery ran BEFORE the
        # alias-aware lookup shipped — this pass collapses them on
        # load so the operator no longer sees two shadow boxes for
        # the same connector.
        state.dedupe_scc_nodes()
        for uuid, sub_d in d.get("btp_subaccounts", {}).items():
            state.btp_subaccounts[uuid] = BTPSubaccountNode.from_dict(sub_d)
        # SAP(Host)Control entities (#91).  Host-keyed, so the dict itself
        # dedupes; no alias-fold pass needed (the builder is idempotent per
        # host).  Old .sapmap files simply have no such key and load with an
        # empty dict — the mis-attributed 'XX' row stays on the SAP node
        # until the next scan splits it out (back-compat: no load migration).
        for host, hc_d in (d.get("host_control_nodes", {}) or {}).items():
            state.host_control_nodes[host] = HostControlNode.from_dict(hc_d)
        state.spray_attempts_counter = dict(
            d.get("spray_attempts_counter", {}))
        state.pwspray_locked_users = dict(
            d.get("pwspray_locked_users", {}))
        state.spray_runs = list(d.get("spray_runs", []))
        state.logon_banner_runs = list(d.get("logon_banner_runs", []))
        state.snc_secudir = str(d.get("snc_secudir", "") or "")
        state.snc_sapcryptolib = str(d.get("snc_sapcryptolib", "") or "")
        state.snc_identity = str(d.get("snc_identity", "") or "")
        for cid, cred_d in (d.get("snc_credentials", {}) or {}).items():
            state.snc_credentials[cid] = SNCCredential.from_dict(cred_d)
        state.active_snc_cred_id = str(d.get("active_snc_cred_id", "") or "")
        # Issue #85 — host-scoped lock guardrail.  Legacy files without the
        # key load unlocked (empty lists); each record is a plain dict.
        state.locked_hosts = [dict(r) for r in (d.get("locked_hosts") or [])
                              if isinstance(r, dict)]
        state.unlock_log = [dict(r) for r in (d.get("unlock_log") or [])
                            if isinstance(r, dict)]
        # Auto-lock whitelist (issue #85): a stored list is honoured verbatim
        # (an empty [] means the operator cleared it — keep it cleared); a
        # legacy file that predates the feature (key ABSENT) keeps the fresh
        # seed the dataclass default already put on `state`.
        if "lock_whitelist" in d:
            state.lock_whitelist = [str(p).strip()
                                    for p in (d.get("lock_whitelist") or [])
                                    if str(p).strip()]
            # Follow-up: __post_init__ already merged the persistent global
            # whitelist into state.lock_whitelist, but the per-state list we
            # just assigned has overwritten it.  Re-apply so the operator's
            # permanent rules survive loading an older engagement's state —
            # the whole point of this follow-up.  The meta set keeps the
            # earlier pattern list intact across the re-apply.
            try:
                import sapmap_state as _state
                _state.apply_global_lock_whitelist(state)
            except Exception:
                pass
        state.locked_btp_subaccounts = [
            dict(r) for r in (d.get("locked_btp_subaccounts") or [])
            if isinstance(r, dict)]
        # One-shot dedup pass: fold FQDN-keyed placeholder BTP nodes
        # (from earlier materialise_type_g_target runs) into any
        # real-UUID node that shares the same subdomain.  Handles
        # sessions that were saved before fold_btp_placeholders was
        # wired into the mint/harvest sites — otherwise the operator
        # would see the duplicate cloud until they re-ran harvest.
        state._dedupe_btp_subaccounts_by_subdomain()
        # Issue #268 — final pass: neutralise HTML/JS-breakout characters in
        # every identifier that reaches a GUI render sink.  Runs LAST so it
        # also covers objects produced by the dedupe/fold passes above.
        cls._harden_imported_identifiers(state)
        return state

    @staticmethod
    def _harden_imported_identifiers(state) -> None:
        """Strip HTML/JS-breakout characters (issue #268) from the identifier
        fields — and dict keys — of a freshly-loaded state, so a crafted
        ``.sapmap`` cannot inject script through any of the single-page app's
        render sinks (node map, detail panels, DBCON/TMS/SCC/BTP tables).

        This is the input-side containment that closes the whole XSS class at
        the trust boundary, independent of how many output sinks exist or how
        they quote their values.  It only ever strips the unsafe characters
        (see :data:`_XSS_UNSAFE_IDENT`); legitimate identifiers are untouched,
        so cross-references stay consistent (a reference field gets the same
        deterministic transform as the key it points at).
        """
        def clean(obj, *attrs):
            for a in attrs:
                v = getattr(obj, a, None)
                if isinstance(v, str):
                    setattr(obj, a, _safe_ident(v))

        # --- SAP nodes (re-key by sanitised sid) ---
        new_nodes = {}
        for node in state.nodes.values():
            clean(node, "sid", "hostname", "ip", "reported_ip")
            for inst in getattr(node, "instances", []) or []:
                clean(inst, "hostname", "ip")
            for e in getattr(node, "dbcon_edges", []) or []:
                clean(e, "source_sid", "con_name", "host", "target_sid")
            for t in getattr(node, "tms_destinations", []) or []:
                clean(t, "source_sid", "target_sid", "target_host", "domain")
            new_nodes[node.sid] = node
        state.nodes = new_nodes

        # --- state-level RFC connections ---
        for c in state.connections or []:
            clean(c, "source_sid", "source_host", "destination_name",
                  "target_sid", "target_host", "sid")

        # --- trust edges (rendered in the trust detail) ---
        for r in getattr(state, "trust_relations", []) or []:
            clean(r, "trusting_sid", "issuer_sid", "source_sid")

        # --- SCC cloud connectors (re-key by sanitised host) ---
        state.scc_nodes = {
            (clean(sn, "host", "ha_shadow_host") or sn.host): sn
            for sn in state.scc_nodes.values()}

        # --- BTP subaccounts (re-key by sanitised uuid) ---
        state.btp_subaccounts = {
            (clean(sub, "uuid", "display_name", "region", "subdomain") or sub.uuid): sub
            for sub in state.btp_subaccounts.values()}

        # --- SAP(Host)Control agents (re-key by sanitised host) ---
        state.host_control_nodes = {
            (clean(hc, "host") or hc.host): hc
            for hc in state.host_control_nodes.values()}

    def _dedupe_btp_subaccounts_by_subdomain(self) -> int:
        """Sweep btp_subaccounts and fold duplicates that share a
        subdomain.  Picks the winner per subdomain by preferring
        the one with more destinations, then pwned=True, then the
        shorter uuid (real UUIDs are shorter than FQDNs).  Returns
        the total number of nodes folded."""
        by_sub = {}
        for uuid, sub in self.btp_subaccounts.items():
            key = (sub.subdomain or "").lower()
            if not key:
                continue
            by_sub.setdefault(key, []).append(sub)
        folded = 0
        for group in by_sub.values():
            if len(group) < 2:
                continue
            group.sort(key=lambda s: (
                -len(s.destinations or []),
                0 if s.pwned else 1,
                len(s.uuid),
            ))
            canonical = group[0]
            folded += self.fold_btp_placeholders(canonical)
        return folded

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)

    @classmethod
    def from_json(cls, json_str: str) -> SAPMAPState:
        return cls.from_dict(json.loads(json_str))
