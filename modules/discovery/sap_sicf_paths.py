#!/usr/bin/env python3
"""SAP ICM / SICF path catalogues for issue #322 (Webservice enumeration).

Three exports:

* ``load_focused_paths()``   — 160-ish curated SAP paths; default for the
  "Enumerate Webservices" action.  Derived from SAPology's
  ``SAP_URL_PATHS`` (36 high-value entries, verbatim at freeze time) plus
  ~130 hand-picked SAP-prefix entries from the 1633-path Metasploit
  wordlist (``/sap/bc/*``, ``/sap/public/*``, ``/sap/opu/odata/*``,
  ``/sap/scimv2/*``, ``/sap/hana/*``, ``/sap/wdisp/*``).
  Budget: ~160 paths × 2 ports × 1 scheme ≈ 320 requests per node.
* ``load_full_paths()``       — full 1633-path SAPology wordlist
  (base64+gzip in ``_ICM_PATHS_B64`` below).  Opt-in only — the budget
  jumps to ~2 min on LAN and reliably trips SAP-internal WAF rate rules.
* ``SICF_INTERESTING_RULES``  — list of dicts mapping path-regex → CVE /
  severity / short name / description.  The enumerator walks every
  discovered endpoint through these and emits findings for matches.

Wordlist provenance: the 1633-path base64+gzip blob is the same
Metasploit ``sap_icm_paths.txt`` wordlist SAPology vendors in
(``SAPology.py:293-428``) — vendored here verbatim at freeze time, NOT
forked.  To refresh, re-copy that constant from SAPology and re-run
``tests/test_sicf_enum_322.py::test_full_paths_loaded``.
"""

from __future__ import annotations

import base64
import gzip
import re
from typing import Pattern


# ---------------------------------------------------------------------------
# 36 high-value curated SAP paths — verbatim from SAPology SAP_URL_PATHS
# (SAPology.py:256-291) at freeze time 2026-12-22.
# ---------------------------------------------------------------------------

_SAP_URL_PATHS = [
    ("/sap/public/info", "System information disclosure"),
    ("/sap/bc/soap/rfc", "SOAP RFC endpoint"),
    ("/sap/bc/gui/sap/its/webgui", "Web GUI"),
    ("/sap/bc/webdynpro/", "WebDynpro applications"),
    ("/irj/portal", "Enterprise Portal"),
    ("/irj/go/km/navigation", "Knowledge Management (info leak)"),
    ("/developmentserver/metadatauploader", "CVE-2025-31324 Visual Composer"),
    ("/sap/admin", "ICM administration"),
    ("/sap/admin/public/index.html", "SAP Admin Public Page (info disclosure)"),
    ("/sap/bc/bsp/", "Business Server Pages"),
    ("/sap/bc/rest/", "REST API"),
    ("/sap/opu/odata/", "OData services"),
    ("/sap/wdisp/admin", "Web Dispatcher admin"),
    ("/sap/hana/xs/formLogin", "HANA XS login"),
    ("/sap/hana/xs/admin", "HANA XS admin"),
    ("/sap/hana/ide", "HANA Web IDE"),
    ("/EemAdminService/EemAdmin", "CVE-2020-6207 Solution Manager EEM"),
    ("/servlet/com.sap.ctc.util.ConfigServlet", "CVE-2010-5326 Invoker Servlet"),
    ("/tc.CBS.Appl/tcspseudo", "CVE-2021-33690 NWDI CBS"),
    ("/AdminTools/querybuilder/logon", "CVE-2020-6308 BusinessObjects SSRF"),
    ("/BOE/CMC/", "BusinessObjects Central Management Console"),
    ("/BOE/BI", "BusinessObjects BI Launch Pad"),
    ("/ContentServer/ContentServer.dll?serverInfo", "SAP Content Server"),
    ("/nwa", "NetWeaver Administrator (NWA)"),
    ("/nwa/sysinfo", "NetWeaver Administrator System Info"),
    ("/uddi/api/", "UDDI Directory API"),
    ("/sap/bc/ui2/flp", "Fiori Launchpad"),
    ("/sap/wdisp/admin/public/index.html", "Web Dispatcher Admin (info disclosure)"),
    ("/b1s/v2/", "SAP Business One Service Layer"),
    ("/dir", "Process Integration Directory"),
    ("/rep", "Enterprise Service Repository"),
    ("/sap/opu/odata/iwfnd/catalogservice", "OData Service Catalog"),
    ("/biprws/logon/long", "BusinessObjects REST API (CVE-2024-41730)"),
    ("/biprws/v1/", "BusinessObjects REST API v1"),
    ("/sap/public/SwitchBack", "RECON (CVE-2020-6287) marker path"),
    ("/sap/scimv2/Users", "SCIM 2.0 UME user endpoint"),
]


# ---------------------------------------------------------------------------
# ~120 hand-picked SAP-prefix paths — all are subsets of the 1633-path
# full wordlist, chosen for signal-vs-noise on a real SAP system.  These
# cover the SICF default tree + commonly-enabled extras (test apps,
# WebDynpro helpers, OData catalogues, Fiori, HANA XS endpoints,
# WDisp admin).  Verbatim paths (no regex); each is paired with a one-
# line descriptive label the enumerator renders in the operator UI.
# ---------------------------------------------------------------------------

_FOCUSED_EXTRA = [
    # --- /sap/public — anonymous info endpoints -------------------------
    ("/sap/public/icf_info/urlprefix", "SICF URL prefix enumeration"),
    ("/sap/public/icman/ping", "ICM liveness"),
    ("/sap/public/bsp/sap/system/login.htm", "BSP system login"),
    ("/sap/public/bc/ur", "BC Unified Rendering"),
    ("/sap/public/bc/icons", "SAPGUI icon service"),
    ("/sap/public/bc/icf/logoff", "SICF logoff endpoint"),
    ("/sap/public/myssocntl", "SSO2 cookie controller"),

    # --- /sap/bc — core SICF leaves -------------------------------------
    ("/sap/bc/gui/sap/its/", "ITS entry point"),
    ("/sap/bc/gui/sap/its/webgui/!", "Web GUI handler"),
    ("/sap/bc/gui/sap/its/wdhelp", "WebDynpro help"),
    ("/sap/bc/srt/wsdl", "SOAP WSDL endpoint"),
    ("/sap/bc/srt/scs", "SOAP runtime SCS"),
    ("/sap/bc/srt/rfc", "SOAP RFC service"),
    ("/sap/bc/srt/idoc", "SOAP IDoc service"),
    ("/sap/bc/bsp/sap/bsp_veri", "BSP verifier"),
    ("/sap/bc/bsp/sap/system", "BSP system apps"),
    ("/sap/bc/bsp/sap/htmlb_samples", "BSP HTMLB samples"),
    ("/sap/bc/webrfc", "WebRFC gateway"),
    ("/sap/bc/webdynpro/sap/wdr_test_adobe", "WD test app (Adobe)"),
    ("/sap/bc/webdynpro/sap/wdr_test_portal_nav", "WD test app (portal nav)"),
    ("/sap/bc/webdynpro/sap/configure_component", "WDA configuration"),
    ("/sap/bc/webdynpro/sap/configure_application", "WDA configuration (app)"),
    ("/sap/bc/webdynpro/sap/rsecadmin_pr", "WDA security admin"),
    ("/sap/bc/webdynpro/sap/se80", "WDA SE80"),
    ("/sap/bc/webdynpro/sap/cm_apps", "WDA case mgmt"),
    ("/sap/bc/webdynpro/sap/pp_imp", "WDA PP (impersonation chain target)"),
    ("/sap/bc/adt/discovery", "ABAP Development Tools discovery"),
    ("/sap/bc/adt/system", "ABAP Dev Tools system info"),
    ("/sap/bc/ping", "ICM ping"),
    ("/sap/bc/mdx/mdxproxy", "MDX proxy"),
    ("/sap/bc/ssl/sapgui", "SSL SAPGUI"),
    ("/sap/bc/error", "SICF error handler"),
    ("/sap/bc/login", "SICF generic login"),
    ("/sap/bc/logon", "Fiori login handler"),

    # --- /sap/opu/odata — SAP OData gateway -----------------------------
    ("/sap/opu/odata/sap/CATALOGSERVICE", "OData catalog service"),
    ("/sap/opu/odata/sap/CATALOGSERVICE/", "OData catalog service (trailing)"),
    ("/sap/opu/odata/IWFND/CATALOGSERVICE", "OData v1 catalog"),
    ("/sap/opu/odata/iwfnd/catalogservice/v2", "OData v2 catalog"),
    ("/sap/opu/odata/IWFND/CATALOGSERVICE;v=2", "OData v2 catalog (SICF form)"),
    ("/sap/opu/odata4/", "OData v4 root"),
    ("/sap/opu/odata/sap/ZGW_", "Custom ZGW_ OData (prefix)"),
    ("/sap/opu/odata/sap/UI_DATA/", "UI Data OData"),
    ("/sap/opu/odata/sap/API_", "Public API_ OData (prefix)"),
    ("/sap/opu/odata/IWBEP", "OData backend namespace"),
    ("/sap/opu/odata/IWFND/sap_gateway_core_svc_mgr", "Gateway core service mgr"),
    ("/sap/opu/odata/IWFND/sap_gateway_auth_srv", "Gateway auth service"),

    # --- /sap/hana/xs — HANA XS classic --------------------------------
    ("/sap/hana/xs/", "HANA XS root"),
    ("/sap/hana/xs/admin/", "HANA XS admin (trailing)"),
    ("/sap/hana/xs/dt/", "HANA XS Design-Time"),
    ("/sap/hana/xs/lm/", "HANA XS Lifecycle Mgr"),
    ("/sap/hana/xs/debugger/", "HANA XS debugger"),
    ("/sap/hana/xs/formLogin/login.html", "HANA XS form login"),
    ("/sap/hana/xs/jobs/", "HANA XS job scheduler"),
    ("/sap/hana/xs/trace/", "HANA XS trace"),
    ("/sap/hana/xs/rest/", "HANA XS REST"),
    ("/sap/hana/xs/ui/", "HANA XS admin UI"),

    # --- /sap/wdisp — Web Dispatcher endpoints --------------------------
    ("/sap/wdisp/admin/public/standard.html", "WDisp Admin standard page"),
    ("/sap/wdisp/public/info", "WDisp public info"),
    ("/sap/wdisp/public/status", "WDisp public status"),
    ("/sap/wdisp/admin/public/frontend.html", "WDisp Admin frontend"),

    # --- /sap/scimv2 — User Management SCIM 2.0 -------------------------
    ("/sap/scimv2/", "SCIM 2.0 root"),
    ("/sap/scimv2/Me", "SCIM 2.0 self-info"),
    ("/sap/scimv2/Groups", "SCIM 2.0 groups"),
    ("/sap/scimv2/ServiceProviderConfig", "SCIM 2.0 config"),
    ("/sap/scimv2/Schemas", "SCIM 2.0 schemas"),

    # --- /sap/bc/ui2 — Fiori / UI2 --------------------------------------
    ("/sap/bc/ui2/start_up", "Fiori launchpad startup"),
    ("/sap/bc/ui2/nav/config", "Fiori nav configuration"),
    ("/sap/bc/ui2/page_builder_pers", "Fiori page builder"),

    # --- /sap/bc/adt — ABAP in Eclipse ----------------------------------
    ("/sap/bc/adt/vit", "ADT Visual IT"),
    ("/sap/bc/adt/repository", "ADT repository"),
    ("/sap/bc/adt/debugger", "ADT debugger"),
    ("/sap/bc/adt/programs", "ADT programs"),
    ("/sap/bc/adt/core/ping", "ADT core ping"),

    # --- /sap/bc/sec — security admin -----------------------------------
    ("/sap/bc/sec/pse", "PSE management"),
    ("/sap/bc/sec/certreq", "Cert request"),
    ("/sap/bc/sec/cdt", "CommonCryptoLib debug tool"),

    # --- /sap/bc/soap — various SOAP services ---------------------------
    ("/sap/bc/soap/wsdl", "SOAP WSDL"),
    ("/sap/bc/soap/wsdl11", "SOAP WSDL 1.1"),
    ("/sap/bc/soap/sdt", "SOAP service directory"),

    # --- /sap/bc/apc — ABAP Push Channel --------------------------------
    ("/sap/bc/apc/", "APC root"),
    ("/sap/bc/apc_test/", "APC test service"),
    ("/sap/bc/apc_test/sohbat", "APC test chat"),
    ("/sap/bc/amc", "ABAP Messaging Channel"),

    # --- /sap/bc/gui — classic GUI entries ------------------------------
    ("/sap/bc/gui/sap/its/webgui/sapgui", "WebGUI SAPGUI launcher"),
    ("/sap/bc/gui/webdynpro/alv_demo", "ALV demo"),
    ("/sap/bc/gui/webdynpro/salv_wd_demo_table", "SALV WD demo"),

    # --- Java AS endpoints ---------------------------------------------
    ("/webdynpro", "Java WebDynpro root"),
    ("/webdynpro/dispatcher/sap.com/caf~tc~ui~ustatus", "CAF user status WD"),
    ("/webdynpro/resources/", "WebDynpro resources"),
    ("/webdynpro/portal", "WebDynpro portal"),
    ("/irj/servlet/prt/portal/prtroot/com.sap.portal.navigation.portallauncher.default",
         "Portal launcher default"),
    ("/useradmin/", "UME admin"),
    ("/useradmin/userMaintenance", "UME user maint"),
    ("/useradmin/console", "UME console"),
    ("/userconsole", "UME user console (legacy)"),
    ("/sapsso2", "Java SAPSSO2"),
    ("/sapmanage", "Java SAPManage"),
    ("/monitoring", "Java monitoring"),
    ("/monitoring/SystemOverview", "Java SystemOverview"),
    ("/scs", "SCS services"),
    ("/webservices", "Java webservices root"),
    ("/MDM", "Master Data Management"),
    ("/caf", "Composite App Framework"),
    ("/nwa/logon", "NWA logon"),
    ("/webdynpro/dispatcher/sap.com/tc~lm~itsam~ui~mainframe/BasicNavigator",
         "NWA Basic Navigator"),

    # --- NWBC / FCC / MMC -----------------------------------------------
    ("/sap/bc/nwbc", "NWBC entry"),
    ("/sap/bc/nwbc/launch.ini", "NWBC launch config"),

    # --- Workflow / Case Mgmt / SRM / CRM / SCM -------------------------
    ("/sap/bc/bsp/sap/wf_wi_common", "Workflow common BSP"),
    ("/sap/bc/bsp/sap/crm_ui_start", "CRM UI start"),
    ("/sap/bc/bsp/sap/srm_shop", "SRM shop"),

    # --- Internet Transaction Server ------------------------------------
    ("/scripts/wgate/webrfc!", "WGate WebRFC"),
    ("/scripts/wgate/webgui!", "WGate WebGUI"),

    # --- SolMan 7.2 / Diagnostics Agent ---------------------------------
    ("/smd/smdinit", "SMD agent init"),
    ("/smd/", "SMD root"),

    # --- Enterprise Portal classic --------------------------------------
    ("/irj/servlet/prt/portal/prttest", "Portal PRT test"),
    ("/irj/portal/light", "Portal light"),
    ("/irj/wsdl", "Portal WSDL"),

    # --- Content Server -------------------------------------------------
    ("/ContentServer/ContentServer.dll", "Content Server CGI"),
    ("/ContentServer/", "Content Server root"),

    # --- Misc likely-enabled extras -------------------------------------
    ("/sap/public/bc/icf/logon_info", "SICF logon info"),
    ("/sap/public/bc/icf/validate", "SICF validate"),
    ("/sap/public/bc/its/mimes/system/en/logon_text.htm", "Logon HTML text"),
    ("/sap/public/bc/its/mimes/system/", "SAP MIMEs system path"),
    ("/sap/public/mysapcom", "SAP.com public"),
    ("/sap/bc/http/sap/zrfcendpoint", "Custom Z RFC endpoint (prefix)"),
    ("/sap/bc/webdynpro/sap/zp_imp", "Custom Z WDA endpoint"),

    # --- /sap/bc/bsp samples / legacy -----------------------------------
    ("/sap/bc/bsp/sap/it00", "IT00 training BSP"),
    ("/sap/bc/bsp/sap/it01", "IT01 training BSP"),
    ("/sap/bc/bsp/sap/htmlb", "HTMLB tools"),
    ("/sap/bc/bsp/sap/sbspext_htmlb", "SBSP HTMLB extension"),

    # --- /sap/opu/sdata --------------------------------------------------
    ("/sap/opu/sdata/sap/", "SData service entry"),

    # --- Fiori Launchpad specific --------------------------------------
    ("/sap/bc/ui2/flp#", "FLP hash-route"),
    ("/sap/bc/ui5_ui5/ui2/ushell/shells/abap/FioriLaunchpad.html",
         "Fiori Launchpad HTML"),

    # --- BC-Set / CTS admin --------------------------------------------
    ("/sap/bc/tms/ping", "TMS ping"),
]


def load_focused_paths() -> list:
    """Return the 160-ish curated path list.  Each entry is
    ``(path, description)`` — ``path`` starts with ``/``.

    Deduplicates in case the curator list overlaps the SAP_URL_PATHS
    verbatim entries (defensive — the curator shouldn't repeat, but a
    future edit could).
    """
    seen = set()
    merged = []
    for path, desc in _SAP_URL_PATHS + _FOCUSED_EXTRA:
        if path in seen:
            continue
        seen.add(path)
        merged.append((path, desc))
    return merged


# ---------------------------------------------------------------------------
# Full 1633-path wordlist — gzip+base64, vendored verbatim from
# SAPology.py:293-428 at freeze time 2026-12-22.  DO NOT EDIT this
# payload; re-copy from SAPology if the upstream wordlist changes.
# ---------------------------------------------------------------------------

_ICM_PATHS_B64 = (
    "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"
)


def load_full_paths() -> list:
    """Decompress and return the 1633-path wordlist.  Each entry is
    ``(path, "")`` — the Metasploit wordlist has no descriptions.
    Opt-in only; the budget is ~2 min on LAN and reliably trips WAF
    rate rules on hardened PROD targets.
    """
    raw = gzip.decompress(base64.b64decode(_ICM_PATHS_B64))
    out = []
    for line in raw.decode("utf-8").strip().split("\n"):
        line = line.strip()
        if not line:
            continue
        # The wordlist stores entries without a leading slash; normalise
        # so every path in the returned list begins with "/".
        if not line.startswith("/"):
            line = "/" + line
        out.append((line, ""))
    return out


# ---------------------------------------------------------------------------
# Interesting-URL rules — for each entry, if a response matches the
# path-regex (and the status filter), emit a finding at the stated
# severity with the stated name/description.  The enumerator walks every
# non-404 response through this list.
#
# Severity policy:
#   - HIGH   = reachable path corresponds to a KNOWN CVE with a working
#              detection or a historical pre-auth RCE/SSRF/traversal.
#   - MEDIUM = reachable path exposes an admin/management/test surface
#              that is sometimes unauth, or the CVE has a credible but
#              less-severe impact (info disclosure, auth bypass).
#   - INFO   = reachable path is a known marker for recon (used for
#              chaining into other checks) but is not itself exploitable.
#
# ``pattern`` is a compiled regex matched against the response's ``path``
# (the SICF path, not the full URL).  ``status_filter`` is a container of
# acceptable HTTP status codes that enable the finding — most "exposed
# admin" findings need 200 OR 401 (if the handler is reachable but
# requires auth the operator still cares; 404 means absent).
# ---------------------------------------------------------------------------

def _rx(pattern: str) -> Pattern:
    return re.compile(pattern, re.IGNORECASE)


SICF_INTERESTING_RULES: list = [
    # ---- CVE-bound HIGH --------------------------------------------------
    {
        "pattern": _rx(r"^/developmentserver/metadatauploader$"),
        "status_filter": (200, 401, 403),
        "severity": "HIGH",
        "cve": "CVE-2025-31324",
        "name": "SICF — VisualComposer metadatauploader reachable",
        "description": (
            "Visual Composer metadata-uploader endpoint reachable.  "
            "Pre-auth upload-to-RCE without SAP Note 3594142.  Run "
            "'Check CVE-2025-31324' for the dedicated verification."
        ),
    },
    {
        "pattern": _rx(r"^/EemAdminService/EemAdmin"),
        "status_filter": (200, 401),
        "severity": "HIGH",
        "cve": "CVE-2020-6207",
        "name": "SICF — SolMan EEM admin SOAP service reachable",
        "description": (
            "Solution Manager End-user Experience Monitoring admin "
            "SOAP service reachable pre-auth.  CVE-2020-6207 — missing "
            "auth-check allows arbitrary agent registration/RCE "
            "(SAP Note 2890213)."
        ),
    },
    {
        "pattern": _rx(r"^/servlet/com\.sap\.ctc\.util\.ConfigServlet"),
        "status_filter": (200, 401, 403),
        "severity": "HIGH",
        "cve": "CVE-2010-5326",
        "name": "SICF — Invoker Servlet ConfigServlet reachable",
        "description": (
            "AS Java Invoker Servlet exposes ConfigServlet.  Historic "
            "pre-auth RCE (CVE-2010-5326); modern deployments should "
            "have EnableInvokerServletGlobally=false (SAP Note 1445998)."
        ),
    },
    {
        "pattern": _rx(r"^/CTCWebService/CTCWebServiceBean"),
        "status_filter": (200, 401),
        "severity": "HIGH",
        "cve": "CVE-2020-6286",
        "name": "SICF — CTC Web Service reachable",
        "description": (
            "AS Java CTC Web Service reachable.  CVE-2020-6286 — "
            "missing auth-check allows arbitrary file download "
            "(SAP Note 2890213 + 2927024)."
        ),
    },
    {
        "pattern": _rx(r"^/tc\.CBS\.Appl/tcspseudo"),
        "status_filter": (200, 401),
        "severity": "HIGH",
        "cve": "CVE-2021-33690",
        "name": "SICF — NWDI CBS tcspseudo reachable",
        "description": (
            "NetWeaver Development Infrastructure CBS tcspseudo "
            "endpoint reachable.  CVE-2021-33690 — SSRF via path "
            "traversal (SAP Note 3032624)."
        ),
    },
    {
        "pattern": _rx(r"^/AdminTools/querybuilder/logon"),
        "status_filter": (200, 401),
        "severity": "HIGH",
        "cve": "CVE-2020-6308",
        "name": "SICF — BusinessObjects QueryBuilder reachable",
        "description": (
            "BusinessObjects AdminTools QueryBuilder reachable.  "
            "CVE-2020-6308 — SSRF via the logon redirect handler "
            "(SAP Note 2943844)."
        ),
    },
    {
        "pattern": _rx(r"^/biprws/logon/long$"),
        "status_filter": (200, 401),
        "severity": "HIGH",
        "cve": "CVE-2024-41730",
        "name": "SICF — BusinessObjects REST logon reachable",
        "description": (
            "BusinessObjects REST API logon endpoint reachable.  "
            "CVE-2024-41730 — missing auth-check / token bypass "
            "(SAP Note 3479478)."
        ),
    },
    {
        "pattern": _rx(r"^/sap/bc/soap/rfc"),
        "status_filter": (200,),
        "severity": "MEDIUM",
        "cve": None,
        "name": "SICF — SOAP RFC endpoint published",
        "description": (
            "/sap/bc/soap/rfc responds HTTP 200 — the SOAP-over-HTTP "
            "RFC bridge is published.  A 200 here typically returns "
            "a WSDL rather than an active RFC listener, so this is "
            "treated as recon not a bypass: valid creds are still "
            "required to invoke an RFC over this channel (same auth "
            "as classic CPIC-RFC, modulo the SICF logon-mode).  Keep "
            "the SICF node locked unless the operator expects "
            "SOAP-RFC consumers (SAP Note 1442139).  See v2 for a "
            "credentialed richer-than-status probe."
        ),
    },
    {
        "pattern": _rx(r"^/sap/bc/soap/rfc"),
        "status_filter": (401, 403),
        "severity": "MEDIUM",
        "cve": None,
        "name": "SICF — SOAP RFC endpoint reachable (auth-gated)",
        "description": (
            "SOAP-RFC endpoint reachable but requires auth.  Any "
            "valid user with the baseline S_RFC / S_ICF auth objects "
            "can call RFC-FMs over this surface; keep SICF node locked "
            "or restricted to explicit app servers (SAP Note 1442139)."
        ),
    },
    {
        "pattern": _rx(r"^/sap/admin(/|$)"),
        "status_filter": (200, 302, 401, 403),
        "severity": "HIGH",
        "cve": None,
        "name": "SICF — ICM admin panel reachable",
        "description": (
            "SAP ICM admin page reachable from the network.  Should "
            "be bound to localhost only (SAP Note 1451753).  Any "
            "network path to /sap/admin exposes profile parameters "
            "and runtime tweaks."
        ),
    },
    {
        "pattern": _rx(r"^/sap/wdisp/admin(/|$)"),
        "status_filter": (200, 302, 401, 403),
        "severity": "HIGH",
        "cve": None,
        "name": "SICF — Web Dispatcher admin reachable",
        "description": (
            "Web Dispatcher admin page reachable from the network.  "
            "Bind to localhost or restrict via wdisp/admin_endpoint "
            "(SAP Note 2165583)."
        ),
    },
    {
        "pattern": _rx(r"^/sap/hana/xs/admin"),
        "status_filter": (200, 302, 401),
        "severity": "HIGH",
        "cve": None,
        "name": "SICF — HANA XS admin reachable",
        "description": (
            "HANA XS classic admin panel reachable.  Direct network "
            "access to the HANA admin plane is a high-value target; "
            "restrict via xs admin ACL or disable XS classic where "
            "possible (SAP Note 2191864)."
        ),
    },
    # ---- MEDIUM exposure --------------------------------------------------
    {
        "pattern": _rx(r"^/irj/portal"),
        "status_filter": (200, 302),
        "severity": "MEDIUM",
        "cve": None,
        "name": "SICF — Enterprise Portal reachable",
        "description": (
            "SAP Enterprise Portal (/irj/portal) reachable.  Review "
            "whether direct network access is intended; portal CVEs "
            "(CVE-2020-6287 RECON, CVE-2024-45286 SNC bypass) target "
            "this surface."
        ),
    },
    {
        "pattern": _rx(r"^/sap/bc/webdynpro/sap/(wdr_test|pp_imp|configure_"
                        r"application|configure_component)"),
        "status_filter": (200, 302, 401),
        "severity": "MEDIUM",
        "cve": None,
        "name": "SICF — WebDynpro test/admin app reachable",
        "description": (
            "WebDynpro test or configuration app reachable.  Legacy "
            "test apps (wdr_test_*) are frequently forgotten in prod "
            "and carry historic SSRF / impersonation variants; disable "
            "in SICF (transaction SICF) unless needed."
        ),
    },
    {
        "pattern": _rx(r"^/sap/scimv2(/|$)"),
        "status_filter": (200, 401),
        "severity": "MEDIUM",
        "cve": None,
        "name": "SICF — SCIM 2.0 UME provisioning reachable",
        "description": (
            "SCIM 2.0 UME user-provisioning endpoint reachable.  "
            "Verify the AS Java identity federation posture; SCIM "
            "has seen multiple auth-bypass variants (CVE-2023-49583, "
            "CVE-2024-45286 chain)."
        ),
    },
    {
        "pattern": _rx(r"^/nwa($|/sysinfo|/logon)"),
        "status_filter": (200, 302, 401),
        "severity": "MEDIUM",
        "cve": None,
        "name": "SICF — NetWeaver Administrator reachable",
        "description": (
            "NetWeaver Administrator (/nwa) reachable.  Admin plane "
            "exposure; restrict via Java ACL or Web Dispatcher filter."
        ),
    },
    {
        "pattern": _rx(r"^/ContentServer/ContentServer\.dll(\?|$)"),
        "status_filter": (200, 302),
        "severity": "MEDIUM",
        "cve": None,
        "name": "SICF — SAP Content Server info disclosure",
        "description": (
            "SAP Content Server CGI reachable; the ?serverInfo query "
            "returns version + path info useful for attacker recon."
        ),
    },
    {
        "pattern": _rx(r"^/sap/public/info$"),
        "status_filter": (200,),
        "severity": "MEDIUM",
        "cve": None,
        "name": "SICF — RFC_SYSTEM_INFO disclosure via /sap/public/info",
        "description": (
            "/sap/public/info reachable — leaks SID, kernel, release, "
            "DB, hostname and timezone pre-auth.  SAPMAP already "
            "harvests this value elsewhere; the finding records that "
            "the endpoint is network-reachable."
        ),
    },
    # ---- INFO markers -----------------------------------------------------
    {
        "pattern": _rx(r"^/sap/public/SwitchBack$"),
        "status_filter": (200, 302, 401),
        "severity": "INFO",
        "cve": "CVE-2020-6287",
        "name": "SICF — RECON SwitchBack marker reachable",
        "description": (
            "/sap/public/SwitchBack reachable — recon marker for "
            "CVE-2020-6287 (RECON).  The dedicated 'Check CVE-2020-6287' "
            "action is the authoritative probe."
        ),
    },
    # ---- Verb-tamper wildcard: always MEDIUM regardless of path --------
    # Note: this is NOT a path rule — the enumerator always emits a
    # MEDIUM finding whenever the HEAD-fallback bypasses a 401 from a
    # path otherwise untagged, with a synthetic rule entry added by the
    # enumerator at emit time.  Kept here as a doc comment so future
    # readers don't go looking for a missing pattern.
]
