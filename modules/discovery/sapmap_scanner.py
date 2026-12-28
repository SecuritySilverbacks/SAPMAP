#!/usr/bin/env python3
"""
SAPMAP Scanner — Network discovery of SAP systems.

Wraps SAPology scanning functions and the standalone helper modules
(sap_rfc_system_info, sap_client_enum) to discover SAP systems on a
network and populate SAPNode objects for the map.

Supports two modes:
  - Fast scan: dispatcher 32XX, then gateway 33XX + HANA for found instances
  - Deep scan: full SAPology scan with all ports, fingerprinting, and vuln checks
"""

import ipaddress
import logging
import os
import re
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from sapmap_models import (SAPNode, InstanceInfo, Finding, Severity, SCCNode,
                           HostControlNode)
from sapmap_config import (
    DEFAULT_INSTANCE_RANGE, DEFAULT_THREADS, DEFAULT_TIMEOUT,
    FAST_SCAN_PORT_PATTERNS, WELL_KNOWN_WD_PORTS,
)


def _attack_for(capability_key: str) -> list:
    """Resolve a sapmap_attack capability key → list of T-IDs (or [])."""
    try:
        from sapmap_attack import techniques_for
        return techniques_for(capability_key)
    except Exception:
        return []

logger = logging.getLogger(__name__)

# --- SAPology sister-project location --------------------------------
#
# SAPology (sister project) is loaded on demand for Deep Scan.  Its
# location is configurable so operators can point at any checkout,
# not just the default sibling directory next to the SAPMAP root.
#
# Resolution order (main() in sapmap.py applies these in this order):
#   1. --sapology PATH             (CLI flag)
#   2. $SAPMAP_SAPOLOGY_PATH       (env var — useful in Docker)
#   3. sapology_path in            (persisted via GUI settings modal)
#      settings.local.json
#   4. Default sibling             (../../../SAPology from this file
#      directory                    → next to the SAPMAP checkout)
_sapology_dir = None    # active path (set by set_sapology_path)


def _default_sapology_dir() -> str:
    """Absolute path to the default sibling SAPology directory."""
    return os.path.abspath(
        os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     "..", "..", "..", "SAPology"))


def set_sapology_path(path: str) -> None:
    """Override which SAPology directory Deep Scan will import from.

    Removes any previously registered SAPology path from ``sys.path``
    and inserts the new one.  Passing ``None`` or ``""`` clears the
    override without registering a replacement (Deep Scan will then
    fail the ``discover_systems`` guard and fall back to Fast Scan).
    """
    global _sapology_dir
    if _sapology_dir and _sapology_dir in sys.path:
        try:
            sys.path.remove(_sapology_dir)
        except ValueError:
            pass
    _sapology_dir = (os.path.abspath(os.path.expanduser(path))
                     if path else None)
    if _sapology_dir and os.path.isdir(_sapology_dir):
        if _sapology_dir not in sys.path:
            sys.path.insert(0, _sapology_dir)
    # Drop any cached SAPology from a previous (possibly wrong) location
    # so the next `import SAPology` re-resolves from the new sys.path.
    sys.modules.pop("SAPology", None)


def get_sapology_path() -> str:
    """Return the currently active SAPology directory (or ``""``)."""
    return _sapology_dir or ""


# Register the default sibling location at import time so unmodified
# setups keep working with zero config.
set_sapology_path(_default_sapology_dir())

# Import from existing modules in SAPMAP directory
from sap_rfc_system_info import probe_sap_system
from sap_client_enum import enumerate_clients
from sapmap_findings import emit_finding


# ---------------------------------------------------------------------------
# SAP port → instance number derivation
# ---------------------------------------------------------------------------

def _derive_instance_from_wd_port(port: int) -> str:
    """Map a SAP HTTP/HTTPS port to its instance number, when it follows
    SAP's 80NN / 443NN convention.

    Returns the two-digit instance number (e.g. "11" for port 8011 or
    44311) or "" when the port doesn't follow the formula.  Used to
    fold a WD's HTTP/HTTPS port into the same SAPNode as the
    matching SAPControl port (5XX13) on the same instance — a real
    operator regression was two separate nodes for one host: SW1 on
    port 51113 (inst 11) and W6B on port 8011 (also inst 11).

    Out-of-pattern ports (80, 443, 8080, 8443, 50000, 50001) return
    "" so the existing "WD" placeholder logic still creates a
    standalone WD node for those — those genuinely don't map to an
    instance number, they're just the production-facing canonical
    HTTP/HTTPS choices.
    """
    # 80NN HTTP — instances 00..97 (kernel limit on instance number)
    if 8000 <= port <= 8097:
        return f"{port - 8000:02d}"
    # 443NN HTTPS — instances 00..97
    if 44300 <= port <= 44397:
        return f"{port - 44300:02d}"
    return ""


# ---------------------------------------------------------------------------
# Target parsing (IP ranges, subnets, files)
# ---------------------------------------------------------------------------

def parse_targets(target_str: str) -> list:
    """Parse target specification into a list of IP addresses.

    Supports:
      - Single IP: "192.168.1.1"
      - CIDR subnet: "192.168.1.0/24"
      - Range: "192.168.1.1-192.168.1.254"
      - Comma-separated: "192.168.1.1,192.168.1.2"
      - File path (one target per line): "@targets.txt" or "/path/to/file"
    """
    targets = []

    # File input
    if target_str.startswith("@") or (os.path.isfile(target_str)):
        filepath = target_str.lstrip("@")
        try:
            with open(filepath, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        targets.extend(parse_targets(line))
            print(f"[*] Loaded {len(targets)} targets from {filepath}")
        except Exception as e:
            print(f"[-] Could not read target file {filepath}: {e}")
            logger.error(f"Could not read target file {filepath}: {e}")
        return targets

    # Comma-separated
    if "," in target_str:
        for part in target_str.split(","):
            targets.extend(parse_targets(part.strip()))
        return targets

    target_str = target_str.strip()

    # CIDR notation
    if "/" in target_str:
        try:
            network = ipaddress.ip_network(target_str, strict=False)
            for host in network.hosts():
                targets.append(str(host))
            print(f"[*] Expanded {target_str} to {len(targets)} hosts")
        except ValueError as e:
            print(f"[-] Invalid CIDR: {target_str}: {e}")
            logger.error(f"Invalid CIDR: {target_str}: {e}")
        return targets

    # IP range (dash notation).  Hostnames also contain hyphens
    # (my-host.example.com, ec2-10-171-11-12.eu-central-1.compute.amazonaws.com),
    # so only treat the input as a range when the left side of the first
    # hyphen actually parses as an IP address.
    if "-" in target_str and not target_str.startswith("-"):
        parts = target_str.split("-")
        left_is_ip = False
        if len(parts) == 2:
            try:
                ipaddress.ip_address(parts[0].strip())
                left_is_ip = True
            except ValueError:
                pass
        if left_is_ip:
            try:
                start = ipaddress.ip_address(parts[0].strip())
                end_part = parts[1].strip()
                # Support both "192.168.1.1-254" and "192.168.1.1-192.168.1.254"
                if "." in end_part:
                    end = ipaddress.ip_address(end_part)
                else:
                    # Short form: last octet only
                    octets = str(start).split(".")
                    octets[-1] = end_part
                    end = ipaddress.ip_address(".".join(octets))

                current = int(start)
                while current <= int(end):
                    targets.append(str(ipaddress.ip_address(current)))
                    current += 1
                print(f"[*] Expanded range {target_str} to {len(targets)} hosts")
            except ValueError as e:
                print(f"[-] Invalid range: {target_str}: {e}")
                logger.error(f"Invalid range: {target_str}: {e}")
            return targets

    # Hostname or single IP
    try:
        ipaddress.ip_address(target_str)
        targets.append(target_str)
    except ValueError:
        # Try DNS resolution
        try:
            ip = socket.gethostbyname(target_str)
            print(f"[*] Resolved {target_str} -> {ip}")
            targets.append(ip)
        except socket.gaierror:
            print(f"[-] Could not resolve hostname: {target_str}")
            logger.error(f"Could not resolve hostname: {target_str}")

    return targets


# ---------------------------------------------------------------------------
# Issue #85 — pre-scan lock/whitelist filter
# ---------------------------------------------------------------------------
# A locked host (or a host matching the auto-lock whitelist) must be excluded
# from scanning BEFORE any packet leaves — this is the only layer that can
# stop first-contact / a CIDR re-scan of a host for which no node exists yet
# (the node-creation funnel's apply_auto_lock only fires once a node is made).
# Two stages are needed because parse_targets resolves a hostname to an IP and
# DISCARDS the hostname, so a hostname/domain whitelist entry would never get
# a chance to match post-resolution.

def _iter_target_atoms(target_str: str):
    """Yield raw target atoms (``@file`` and comma expanded) WITHOUT resolving
    hostnames or expanding CIDR/ranges, so a per-atom whitelist check sees the
    original hostname/domain the operator typed."""
    s = (target_str or "").strip()
    if not s:
        return
    if s.startswith("@") or os.path.isfile(s):
        fp = s.lstrip("@")
        try:
            with open(fp, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        yield from _iter_target_atoms(line)
        except Exception:
            pass
        return
    if "," in s:
        for part in s.split(","):
            yield from _iter_target_atoms(part.strip())
        return
    yield s


def _atom_is_literal_host(atom: str) -> bool:
    """True if ``atom`` is a single hostname/domain — not an IP, CIDR, or IP
    range — i.e. the shape a hostname/domain whitelist entry can match before
    DNS resolution throws the hostname away."""
    a = (atom or "").strip()
    if not a or "/" in a:
        return False
    if "-" in a and not a.startswith("-"):
        left = a.split("-")[0].strip()
        try:
            ipaddress.ip_address(left)
            return False          # IP range like 10.0.0.1-254
        except ValueError:
            pass                  # hostnames contain hyphens too — fall through
    try:
        ipaddress.ip_address(a)
        return False              # bare IP
    except ValueError:
        return True               # hostname / domain


def filter_scan_targets(target_str: str, state):
    """Expand ``target_str`` to scannable IPs, EXCLUDING any target covered by
    a lock record or the auto-lock whitelist (issue #85).

    Returns ``(allowed_ips, skipped)`` where ``skipped`` is a list of
    ``(target_or_ip, reason)`` with reason ``'locked'`` or ``'whitelist'``.
    With ``state`` None (or the policy module unavailable) it behaves exactly
    like iterating ``parse_targets`` — no filtering, full back-compat."""
    try:
        import sapmap_lock as _lock
    except Exception:
        _lock = None
    enabled = _lock is not None and state is not None
    # A bare IP can only be excluded by an IP/CIDR rule; when none exist (the
    # common case — the shipped whitelist seed is all hostnames), skip the
    # per-IP check so a large-CIDR sweep isn't paying to parse every host
    # against patterns that can't match it.
    ip_stage = enabled and _lock.has_ip_scoped_rules(state)
    allowed, skipped = [], []
    for atom in _iter_target_atoms(target_str):
        # Stage 1 — literal hostname/domain, before resolution.
        if enabled and _atom_is_literal_host(atom):
            if _lock.is_host_locked(state, atom):
                skipped.append((atom, "locked"))
                continue
            if _lock.whitelist_match(state, atom):
                skipped.append((atom, "whitelist"))
                continue
        # Stage 2 — resolved / expanded IPs.
        for ip in parse_targets(atom):
            if ip_stage:
                if _lock.is_host_locked(state, ip):
                    skipped.append((ip, "locked"))
                    continue
                if _lock.whitelist_match(state, ip):
                    skipped.append((ip, "whitelist"))
                    continue
            allowed.append(ip)
    return allowed, skipped


# ---------------------------------------------------------------------------
# Host alive detection
# ---------------------------------------------------------------------------

ALIVE_PROBE_PORTS = [3200, 3300, 3201, 3301, 8000, 50013, 443, 22]
ALIVE_TIMEOUT = 0.5  # seconds — short TCP timeout for alive probes


def _is_host_alive(host: str, timeout: float = None) -> bool:
    """Quick check if a host is reachable.

    Runs ICMP ping and TCP probes in parallel threads so a single dead
    host takes at most ~timeout seconds instead of sequentially
    accumulating timeouts.  Returns True on first success.
    """
    if timeout is None:
        timeout = ALIVE_TIMEOUT
    found = threading.Event()

    def _ping():
        try:
            import subprocess
            # Use ceil of timeout for -W (integer seconds, min 1)
            wait_sec = str(max(1, int(timeout + 0.5)))
            ret = subprocess.call(
                ["ping", "-c", "1", "-W", wait_sec, host],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=timeout + 0.3,
            )
            if ret == 0:
                found.set()
        except Exception:
            pass

    def _tcp(port):
        if found.is_set():
            return
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                found.set()
        except Exception:
            pass

    # Launch ping + all TCP probes concurrently
    workers = [threading.Thread(target=_ping, daemon=True)]
    for p in ALIVE_PROBE_PORTS:
        workers.append(threading.Thread(target=_tcp, args=(p,), daemon=True))
    for w in workers:
        w.start()

    # Wait for first success or all to finish.
    # Dead hosts are bounded by the TCP timeout; we add a small margin
    # so the join loop doesn't exit before TCP probes finish cleanly.
    deadline = time.time() + timeout + 0.15
    for w in workers:
        remaining = deadline - time.time()
        if remaining <= 0 or found.is_set():
            break
        w.join(timeout=remaining)

    return found.is_set()


def alive_sweep(targets: list, threads: int = 100,
                cancel_event: threading.Event = None) -> list:
    """Parallel alive detection across all targets.

    Probes up to 100 hosts concurrently.  Each host probe runs ping +
    TCP connects in parallel internally, so even a /24 with 250 dead
    hosts completes in ~3-5 seconds.

    Returns list of hosts that responded to ping or TCP probe.
    """
    alive = []
    total = len(targets)
    scanned = [0]
    lock = threading.Lock()

    print(f"[*] Alive sweep: probing {total} hosts "
          f"(parallel ping + TCP on {len(ALIVE_PROBE_PORTS)} ports, "
          f"timeout={ALIVE_TIMEOUT}s) ...")

    t0 = time.time()

    def _check(host):
        if cancel_event and cancel_event.is_set():
            return
        ok = _is_host_alive(host)
        with lock:
            scanned[0] += 1
            if ok:
                alive.append(host)
                print(f"[+]   {host} is alive  "
                      f"({scanned[0]}/{total}, {len(alive)} alive so far)")
            elif scanned[0] % 25 == 0 or scanned[0] == total:
                print(f"[*]   Probed {scanned[0]}/{total} hosts "
                      f"({len(alive)} alive so far)")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = [executor.submit(_check, h) for h in targets]
        for f in as_completed(futures):
            if cancel_event and cancel_event.is_set():
                break
            f.result()  # propagate exceptions
        # executor.__exit__ waits; workers check cancel so they exit fast

    elapsed = time.time() - t0
    if cancel_event and cancel_event.is_set():
        print(f"[!] Alive sweep cancelled after {elapsed:.1f}s "
              f"({len(alive)} alive found so far)")
    else:
        print(f"[+] Alive sweep done in {elapsed:.1f}s: "
              f"{len(alive)}/{total} hosts alive")
    return alive


# ---------------------------------------------------------------------------
# Port scanning & DIAG protocol verification
# ---------------------------------------------------------------------------

def _scan_port(host: str, port: int, timeout: float = 3.0,
               saprouter: str = "") -> bool:
    """Check if a TCP port is open (optionally via SAProuter tunnel)."""
    try:
        if saprouter:
            from sap_saprouter import connect_through_saprouter, build_route_for_port
            route = build_route_for_port(saprouter, host, port)
            sock = connect_through_saprouter(route, timeout)
            sock.close()
            return True
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
    except Exception:
        return False


def _tcp_reach(host: str, port: int, *, timeout: float = 3.0,
               saprouter: str = "") -> bool:
    """Lightweight TCP SYN-ACK reachability check for the SNC-aware
    RFC_SYSTEM_INFO classifier (issue #167).

    Semantics are identical to :func:`_scan_port` (``True`` iff a TCP
    handshake completes, ``False`` on any error — refused, reset,
    timeout, SAProuter deny, exception), but the timeout is clamped at
    4s regardless of the caller's budget: we fire one of these per
    gateway per scan pass, and a slow dark host would otherwise stall
    the enrich loop while contributing no information.  Named distinct
    from ``_scan_port`` so grep-callers can distinguish the two.

    ``saprouter`` is a plain router string (``"host:port"``, same shape
    the rest of the scanner uses), not a tuple — we route the probe
    through the operator's SAProuter when one is set, matching the
    design decision that a router'd SNC-only target should still
    classify truthfully.
    """
    capped = min(timeout, 4.0)
    try:
        if saprouter:
            from sap_saprouter import (
                connect_through_saprouter, build_route_for_port)
            route = build_route_for_port(saprouter, host, port)
            sock = connect_through_saprouter(route, capped)
            sock.close()
            return True
        sock = socket.create_connection((host, port), timeout=capped)
        sock.close()
        return True
    except Exception:
        return False


# SAP DIAG init probe (from nmap-sap / SAPology) — used to verify dispatcher
import re as _re
_SAP_DIAG_PROBE = bytes.fromhex(
    "00000106ffffffff0a000000000000ffffffffffffffffffffffffffffffffffff"
    "ff3e00000000ffffffffffff20202020202020202020202020202020202020202020"
    "2020202020202020202020202020202020200000000000000000000000000000000000"
    "000000000000000020202020202020202020202020202020202020200000000000000000"
    "ffffffff0000000001000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000010"
    "000000000000100402000c000000800000044c0000138910040b0020ff7ffe2d"
    "dab737d674087e1305971597eff23f8d0770ff0f0000000000000000"
)
# Response pattern: NI header (4 bytes) + DIAG marker 00 00 11 00 00 01 00 00
_SAP_DIAG_RESP_RE = _re.compile(
    b'^\\x00\\x00..\\x00\\x00\\x11\\x00\\x00\\x01\\x00\\x00', _re.DOTALL
)


def _verify_sap_diag(host: str, port: int, timeout: float = 2.0) -> bool:
    """Verify a port speaks SAP DIAG protocol (not just TCP-open).

    Sends the SAP DIAG init probe and checks the response:
      1. Strict match: nmap signature (00 00 XX XX 00 00 11 00 00 01 00 00)
      2. Broad match:  valid NI framing with a large payload (>100 bytes),
         which newer S/4HANA dispatchers return with a different DIAG
         message type (0x00 instead of 0x11).

    Returns False for non-SAP services that happen to listen on 32XX ports.
    """
    import struct as _struct
    connection_reset = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall(_SAP_DIAG_PROBE)
        resp = b""
        try:
            while len(resp) < 512:
                chunk = s.recv(512)
                if not chunk:
                    break
                resp += chunk
        except socket.timeout:
            pass
        except ConnectionResetError:
            connection_reset = True
        s.close()
    except ConnectionResetError:
        # Server actively rejected our DIAG probe — not SAP
        return False
    except Exception:
        return False

    # Connection reset after probe = definitely not SAP DIAG
    if connection_reset:
        return False

    # Timeout with no data = not SAP DIAG.
    # SAP dispatchers always respond to the DIAG init probe.
    # Services like SAProuter accept the connection but don't respond
    # (they expect NI_ROUTE, not DIAG), causing an empty response.
    if len(resp) == 0:
        return False

    if len(resp) < 4:
        return False

    # Strict nmap match (classic DIAG init response)
    if len(resp) >= 12 and _SAP_DIAG_RESP_RE.match(resp) is not None:
        return True

    # Broad match: valid NI frame with a substantial payload.
    # SAP DIAG dispatchers return 1000+ byte init responses.
    # Non-SAP services return tiny responses or non-NI data.
    ni_len = _struct.unpack("!I", resp[:4])[0]
    if ni_len >= 100 and (len(resp) - 4) >= min(ni_len, 500):
        return True

    # Response present but doesn't look like SAP DIAG — reject
    return False


def _verify_saprouter(host: str, port: int, timeout: float = 3.0) -> bool:
    """Verify *host:port* actually speaks the SAProuter protocol.

    Port 3299 (or any port) being TCP-open is NOT proof of a SAProuter — a
    Web Dispatcher, or any TCP service, may listen there.  Based on the
    nmap-sap SAProuter probe (gelim/nmap-sap): send 4 null bytes; a real
    SAProuter answers with a banner containing the string ``SAProuter``.
    Falls back to an NI_ROUTE admin-info request.  Mirrors SAPology's
    ``fingerprint_saprouter``.

    Used to gate the ``saprouter`` service label (and the SAPROUTER system
    classification) the same way DIAG/CPIC gate dispatcher/gateway ports —
    so an open 3299 can no longer cascade a Web Dispatcher into a fictitious
    SAPROUTER system (issue #90).  Returns True ONLY on a positive handshake.
    """
    import struct as _struct
    _ni_admin = b"NI_ROUTE\x00\x02\x00\x05"
    probes = (b"\x00\x00\x00\x00",                       # nmap-sap null probe
              _struct.pack(">I", len(_ni_admin)) + _ni_admin)  # NI_ROUTE admin
    for probe in probes:
        s = None
        resp = b""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((host, port))
            s.sendall(probe)
            try:
                while len(resp) < 4096:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            except socket.timeout:
                pass
        except Exception:
            # This probe failed (reset / refused / unreachable).  DON'T
            # abort — fall through to the next probe (the NI_ROUTE
            # fallback), because a real SAProuter may reset the raw
            # null-length probe yet still answer the well-formed NI_ROUTE
            # request.  Also check whatever bytes we did receive, in case
            # the banner arrived just before the reset.
            pass
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
        if resp and b"SAProuter" in resp:
            return True
    return False


# ---------------------------------------------------------------------------
# SAP Gateway fingerprint (verifies 33XX / 48XX is really an SAP GW)
#
# Based on the nmap-sap project (gelim/nmap-sap, nmap-service-probes
# lines 24-35) which ships two probes for SAP Gateway detection.  We
# use probe 2 (the startrfc CPIC handshake), because its match
# signature is more discriminating than probe 1's "any-NI-frame-with-
# zero-payload" pattern.
#
# Probe payload: 4-byte NI length (0x40 = 64) + 64-byte CPIC connect.
# Match: response starts with the 10-byte echo
# ``\x00\x00\x00\x40\x02\x03\xac\x10\x00\x77`` — non-SAP services
# (RDP on 3389, custom listeners, etc.) won't reply with this prefix.
#
# Used for both plain gateway (33XX) and the SNC-enabled gateway port
# (48XX).  When SNC is enforced, the plain probe will be dropped by
# the gateway's SNC pre-handshake check; we still record the open
# port but tag it as ``gateway_snc`` without ``_verified`` suffix —
# the SNC handshake itself is out of scope for the scanner.
# ---------------------------------------------------------------------------

_SAPGW_PROBE = (
    b"\x00\x00\x00\x40"                       # NI length = 64 bytes
    b"\x02\x03\xac\x10\x00\x77\x00\x00\x00\x00"
    b"startrfc\x00\x00"
    b"1100\x00\x00\x00\x00\x00\x00"
    b"default_startrfc        "
    b"\x06\xcb\xff\xff\x00\x00\x00\x00\x00\x00"
)
assert len(_SAPGW_PROBE) == 68, f"SAPGW probe is {len(_SAPGW_PROBE)} bytes, expected 68"

_SAPGW_MATCH = b"\x00\x00\x00\x40\x02\x03\xac\x10\x00\x77"


def _verify_sap_gateway(host: str, port: int, timeout: float = 2.0,
                        saprouter: str = "") -> bool:
    """Send the nmap-sap SAPGW probe; True iff the response echoes the
    expected gateway signature in the first 10 bytes.

    Returns False for:
      - Non-SAP services on 33XX (e.g. RDP on 3389, custom listeners)
      - SNC-enforced gateways that drop the plain probe silently
      - Network errors / timeouts

    A False on a 48XX port does NOT mean "not a gateway" — it usually
    means "SNC required, can't fingerprint at plain-TCP layer".
    """
    sock = None
    try:
        if saprouter:
            from sap_saprouter import connect_through_saprouter
            sock = connect_through_saprouter(
                saprouter + f"/H/{host}/S/{port}",
                timeout=timeout, talk_mode=1,
            )
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))
        sock.sendall(_SAPGW_PROBE)
        resp = b""
        try:
            while len(resp) < 64:
                chunk = sock.recv(64 - len(resp))
                if not chunk:
                    break
                resp += chunk
        except socket.timeout:
            pass
        return resp.startswith(_SAPGW_MATCH)
    except Exception:
        return False
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass


# Canonical DIAG routing string — dispatchers embed "<SID>/<host>_<SID>_<NN>"
# in the DIAG init response.  Used as a SID fallback when only 32XX is open
# (no SAPControl on 5XX13, no gateway on 33XX for RFC_SYSTEM_INFO).
_DIAG_ROUTE_RE = _re.compile(
    rb'([A-Z][A-Z0-9]{2})/([A-Za-z0-9][A-Za-z0-9._-]{0,63})_\1_(\d{2})'
)


def _query_diag_dispatcher_info(host: str, port: int,
                                 timeout: float = 3.0,
                                 saprouter: str = "") -> tuple:
    """Send the full DIAG init probe and parse (sid, hostname, inst) out.

    Modelled on the nmap SAPDISP probe (which only identifies the service
    via the '**DPTMMSG**' marker on an empty NI packet), but uses the
    richer DIAG init probe from SAPology — that response embeds the SID +
    hostname + instance number as an uppercase routing string
    '<SID>/<hostname>_<SID>_<NN>'.

    When *saprouter* is set, delegates to sap_rfc_system_info.probe_diag_login
    (pysap-style TERM_INI + ST_R3INFO[DBNAME] login-screen scrape) because
    that path already supports SAProuter tunnelling and extracts the SID
    from the DBNAME item even on systems where the short routing regex
    doesn't match.

    Returns (sid, hostname, inst_nr) on success, or ("", "", "") if the
    probe failed or no SID could be extracted.
    """
    # SAProuter path — use the pysap-style login-screen scraper, which
    # knows how to tunnel and has the richer DBNAME-based SID extraction.
    if saprouter:
        try:
            from sap_saprouter import parse_route_string
            from sap_rfc_system_info import probe_diag_login
            hops = parse_route_string(saprouter + f"/H/{host}/S/{port}")
            router_tuple = (hops[0]["host"], int(hops[0]["port"]))
            info = probe_diag_login(host, port, timeout=timeout,
                                    verbose=False, router=router_tuple) or {}
        except Exception:
            return ("", "", "")
        sid = (info.get("RFCSYSID") or "").strip().upper()
        if not sid:
            return ("", "", "")
        hn  = (info.get("hostname") or info.get("CPUNAME") or "").strip()
        if hn:
            hn = hn.split(".")[0]
        inst = str(info.get("instance_number") or f"{port % 100:02d}")
        return (sid, hn, inst)

    # Direct path — lightweight DIAG init probe with routing-string regex.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall(_SAP_DIAG_PROBE)
        resp = b""
        try:
            # DIAG init response is typically 5-8 KB; cap at 16 KB so a
            # chatty / malformed response doesn't stall us indefinitely.
            while len(resp) < 16384:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp += chunk
        except socket.timeout:
            pass
        s.close()
    except Exception:
        return ("", "", "")

    m = _DIAG_ROUTE_RE.search(resp)
    if m:
        return (m.group(1).decode("ascii", "ignore"),
                m.group(2).decode("ascii", "ignore"),
                m.group(3).decode("ascii", "ignore"))

    # Direct-path fallback: the routing-string regex didn't hit — try the
    # pysap DBNAME scrape locally too so locked-down systems still leak
    # their SID via the login screen.
    try:
        from sap_rfc_system_info import probe_diag_login
        info = probe_diag_login(host, port, timeout=timeout,
                                verbose=False, router=None) or {}
    except Exception:
        return ("", "", "")
    sid = (info.get("RFCSYSID") or "").strip().upper()
    if not sid:
        return ("", "", "")
    hn  = (info.get("hostname") or info.get("CPUNAME") or "").strip()
    if hn:
        hn = hn.split(".")[0]
    inst = str(info.get("instance_number") or f"{port % 100:02d}")
    return (sid, hn, inst)


# MS HTTP "release" banner — "SAP Message Server, release 793 (S4H)" —
# embeds the SID in parentheses.  Used as a second extraction path when
# the text/logon body doesn't contain the routing string.
_MS_RELEASE_SID_RE = _re.compile(
    rb'SAP Message Server, release \d+\s*\(([A-Z][A-Z0-9]{2})\)', _re.IGNORECASE
)

# MS HTTP logon body — server identifier "<host>_<SID>_<NN>" without
# the leading "SID/" prefix that the DIAG response carries.  Matches
# "s4hanadev_S4H_00" in the plain-text /msgserver/text/logon body.
_MS_ROUTE_RE = _re.compile(
    rb'(?:^|[\s\n])([A-Za-z0-9][A-Za-z0-9._-]{0,63})_([A-Z][A-Z0-9]{2})_(\d{2})\b'
)


def _ms_http_get(host: str, port: int, path: str,
                 timeout: float = 3.0, saprouter: str = "") -> bytes:
    """Raw unauthenticated HTTP/1.0 GET against a Message Server HTTP port.

    Shared by the SID-fallback probe (``_query_ms_http_info``) and the
    SNC-name harvest (``harvest_ms_snc_name``).  Returns the full response
    bytes (headers + body) or ``b""`` on any error.  When *saprouter* is
    set the GET is tunnelled through the router via a raw NI_ROUTE channel.
    """
    s = None
    try:
        if saprouter:
            from sap_saprouter import connect_through_saprouter
            s = connect_through_saprouter(
                saprouter + f"/H/{host}/S/{port}",
                timeout=timeout, talk_mode=1,
            )
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((host, port))
        s.sendall(
            f"GET {path} HTTP/1.0\r\n".encode("ascii", "ignore")
            + b"Host: x\r\n\r\n"
        )
        resp = b""
        while len(resp) < 16384:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            resp += chunk
        return resp
    except Exception:
        return b""
    finally:
        try:
            if s is not None:
                s.close()
        except Exception:
            pass


def _query_ms_http_info(host: str, inst_nr: int,
                        timeout: float = 3.0,
                        saprouter: str = "") -> tuple:
    """Query the MS HTTP port (81XX) for unauthenticated server info.

    The MS-internal (36XX) and MS-external (39XX) binary ports reject
    anonymous admin queries on locked-down kernels, but the MS HTTP
    port at 8100+NN exposes /msgserver/text/logon to everyone.  The
    plain-text body contains the routing string '<host>_<SID>_<NN>'
    and the HTTP 'server:' header contains 'release X (SID)'.

    When *saprouter* is set, the HTTP GET is tunnelled through the
    SAProuter using a raw (NI_RAW_IO) NI_ROUTE channel so the probe
    works against internal hosts.

    Returns (sid, hostname, inst_nr_str) on success, or ("", "", "").
    Called as a fallback when MS ports are open but the gateway and
    SAPControl metadata channels are firewalled.
    """
    port = 8100 + inst_nr
    resp = _ms_http_get(host, port, "/msgserver/text/logon",
                        timeout=timeout, saprouter=saprouter)
    if not resp:
        return ("", "", "")

    # Preferred: MS body contains "<host>_<SID>_<NN>" on its own line
    m = _MS_ROUTE_RE.search(resp)
    if m:
        return (m.group(2).decode("ascii", "ignore"),   # SID
                m.group(1).decode("ascii", "ignore"),   # hostname
                m.group(3).decode("ascii", "ignore"))   # inst

    # Fallback: SID from "server: SAP Message Server, release N (SID)" header
    m = _MS_RELEASE_SID_RE.search(resp)
    if m:
        return (m.group(1).decode("ascii", "ignore"),
                "",
                f"{inst_nr:02d}")

    return ("", "", "")


# ---------------------------------------------------------------------------
# MS text/logon SNC-name harvest (issue #167 — unauthenticated SNC identity
# enumeration).  The Message Server's /msgserver/text/logon access-point list
# names the SNC partner identity for every SNC-protected service (RFCS on
# 48NN, DIAGS on 32NN).  We harvest it pre-auth and thread it onto
# node.snc_partnername so authenticated SNC RFC can target the right
# principal — and flag the disclosure.
# ---------------------------------------------------------------------------

# An SNC name: a name-type prefix (a letter such as "p" or "u") + an optional
# "/mech" (e.g. "/cstb" = CyberSafe TrustBroker / Kerberos, "/secude") + ":"
# + the principal / DN.  Examples:
#   p/cstb:prd.corp.example       (Kerberos / CyberSafe TrustBroker)
#   p:CN=PRD, O=Example, C=NL     (CommonCryptoLib X.509 DN)
_MS_SNC_NAME_RE = _re.compile(r'^[A-Za-z](?:/[A-Za-z0-9_.-]+)?:\S')

# text/logon service names (column 0) that carry an SNC identity, most
# preferred first — RFCS is the RFC-over-SNC access point we actually want.
_MS_SNC_SERVICE_PREF = ("RFCS", "DIAGS")


def _parse_ms_logon_access_points(body: bytes) -> list:
    """Parse a /msgserver/text/logon body into access-point dicts.

    Each tab-separated row is ``SERVICE<TAB>host<TAB>port<TAB>extra``; for
    SNC-protected services the ``extra`` field is the server's SNC name
    (for plain services it is empty or a load-balancing hint like
    ``LB=10``).  Returns ``[{service, host, port, snc_name}, ...]`` with
    ``snc_name`` set only where the extra field looks like an SNC name.
    """
    out: list = []
    if not body:
        return out
    try:
        text = body.decode("latin-1", "ignore")
    except Exception:
        return out
    for line in text.splitlines():
        if "\t" not in line:
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        svc = parts[0].strip()
        host = parts[1].strip()
        port_s = parts[2].strip()
        extra = parts[3].strip() if len(parts) > 3 else ""
        if not svc or not port_s.isdigit():
            continue
        snc = extra if (extra and _MS_SNC_NAME_RE.match(extra)) else ""
        out.append({"service": svc, "host": host,
                    "port": int(port_s), "snc_name": snc})
    return out


def _pick_snc_name(access_points: list) -> tuple:
    """Pick the best SNC name from parsed access points.

    Prefers RFCS (RFC-over-SNC), then DIAGS, then any other service that
    carries a name.  Returns ``(snc_name, port, service)`` or ``("", 0, "")``.
    """
    best = None  # (rank, ap)
    for ap in access_points:
        name = ap.get("snc_name") or ""
        if not name:
            continue
        svc = (ap.get("service") or "").upper()
        rank = (_MS_SNC_SERVICE_PREF.index(svc)
                if svc in _MS_SNC_SERVICE_PREF else 9)
        if best is None or rank < best[0]:
            best = (rank, ap)
    if best is None:
        return ("", 0, "")
    ap = best[1]
    return (ap.get("snc_name", ""), ap.get("port", 0), ap.get("service", ""))


def _has_ms_port(node) -> bool:
    """True when *node* has a discovered Message Server port — internal
    (36NN), external (39NN), or HTTP (81NN).  Real evidence that an MS is
    present, so the text/logon SNC-name harvest is worth attempting.  Used
    to gate the AUTOMATIC harvest (network scan / manual-add enrich) so it
    doesn't fire a speculative HTTP GET at every discovered node; the
    operator-initiated probes keep their derived-port fallback.
    """
    for inst in node.instances:
        for port in (inst.ports or {}):
            try:
                p = int(port)
            except (ValueError, TypeError):
                continue
            if (3600 <= p <= 3699) or (3900 <= p <= 3999) or (8100 <= p <= 8199):
                return True
    return False


def _ms_http_candidates(node) -> list:
    """Build the MS HTTP port candidate list for *node*.

    Returns ``[(http_port, inst_nr), ...]`` — any port tagged ms_http /
    msghttp or in the 8100-8199 range on the node's instances, plus the
    derived 8100+inst_nr for each known instance (which may be firewalled
    from the scanner yet reachable from the operator's console).  Deduped
    in discovery order so operator-recorded instances take priority.
    Shared by ``check_ms_info_disclosure`` and the SNC re-probe.
    """
    candidates: list = []   # (http_port, inst_nr)
    seen: set = set()

    def _add(p: int, nr: int) -> None:
        if p not in seen:
            candidates.append((p, nr))
            seen.add(p)

    for inst in node.instances:
        inst_nr = None
        try:
            inst_nr = int(inst.instance_nr)
        except (AttributeError, TypeError, ValueError):
            inst_nr = None
        for port, svc in (inst.ports or {}).items():
            try:
                p = int(port)
            except (ValueError, TypeError):
                continue
            svc_l = (svc or "").lower()
            if ("ms_http" in svc_l or "msghttp" in svc_l
                    or (8100 <= p <= 8199)):
                _add(p, inst_nr if inst_nr is not None else (p - 8100))
            # The message server often lives on a separate ASCS instance
            # (e.g. ABAP app server on 00, ASCS on 01), so the MS HTTP port
            # is 81NN for the ASCS number, NOT the app instance.  Derive it
            # from any discovered MS internal (36NN) / external (39NN) port.
            elif 3600 <= p <= 3699:
                _add(8100 + (p - 3600), p - 3600)
            elif 3900 <= p <= 3999:
                _add(8100 + (p - 3900), p - 3900)
        if inst_nr is not None:
            _add(8100 + inst_nr, inst_nr)
    return candidates


def harvest_ms_snc_name(node, candidates: list, timeout: float = 5.0,
                        saprouter: str = "") -> dict:
    """Harvest the SNC partner name from the MS text/logon access-point list.

    Fetches ``/msgserver/text/logon`` from each candidate MS HTTP port
    (*candidates* = ``[(http_port, inst_nr), ...]``) until one advertises an
    SNC name, then:
      * threads it onto ``node.snc_partnername`` when that field is empty
        (an operator-supplied value is never overwritten), and
      * emits a LOW info-disclosure finding — the MS ACL lets any
        unauthenticated client read the SNC identity and see that
        RFC-over-SNC is exposed.

    Returns ``{found, snc_name, service, snc_port, http_port,
    access_points}``; ``found`` is False when nothing was harvested.
    """
    out = {"found": False, "snc_name": "", "service": "", "snc_port": 0,
           "http_port": 0, "access_points": []}
    host = node.ip or node.hostname
    if not host or not candidates:
        return out

    for port, _inst_nr in candidates:
        body = _ms_http_get(host, port, "/msgserver/text/logon",
                            timeout=timeout, saprouter=saprouter)
        aps = _parse_ms_logon_access_points(body)
        if not aps:
            continue
        snc_name, snc_port, svc = _pick_snc_name(aps)
        if not snc_name:
            # Reachable MS HTTP, but no SNC-protected service advertised —
            # keep sweeping the remaining candidate ports.
            continue
        out.update({"found": True, "snc_name": snc_name, "service": svc,
                    "snc_port": snc_port, "http_port": port,
                    "access_points": aps})

        prev = (getattr(node, "snc_partnername", "") or "").strip()
        if not prev:
            node.snc_partnername = snc_name
            print(f"[+] {node.sid}: harvested SNC name {snc_name!r} "
                  f"({svc} on :{snc_port}) from {host}:{port}"
                  f"/msgserver/text/logon → snc_partnername")
        elif prev != snc_name:
            print(f"[*] {node.sid}: MS advertises SNC name {snc_name!r} but "
                  f"operator-set snc_partnername {prev!r} kept (not "
                  f"overwritten)")

        logon_url = f"http://{host}:{port}/msgserver/text/logon"
        try:
            already = any(
                getattr(f, "name", "") ==
                "SNC Partner Name Disclosure (MS text/logon)"
                for f in node.findings)
            if not already:
                emit_finding(
                    "LOW", node.sid,
                    f"SNC partner name '{snc_name}' disclosed pre-auth via "
                    f"the Message Server access-point list on {host}:{port} "
                    f"(service {svc}, SNC port {snc_port}).  Any "
                    f"unauthenticated client learns the system's SNC "
                    f"identity and that RFC-over-SNC is exposed — direct "
                    f"recon for a targeted SNC/Kerberos logon.  Fix: set "
                    f"ms/acl_info and ms/HTTP/acl_info (SAP Notes 1421005 / "
                    f"2696233).  Reproduce: `curl {logon_url}`.",
                    cve="Info Disclosure / MS ACL missing "
                        "(Notes 1421005 / 2696233)",
                    ref="ms.info_disclosure.snc_name",
                    attack_capability="recon.ms_info_disclosure",
                    persist_node=False,
                )
                node.findings.append(Finding(
                    name="SNC Partner Name Disclosure (MS text/logon)",
                    severity=Severity.LOW,
                    attack_techniques=_attack_for("recon.ms_info_disclosure"),
                    description=(
                        "The Message Server /msgserver/text/logon endpoint "
                        "lists every registered access point and, for the "
                        "SNC-protected services (RFCS on 48NN, DIAGS on "
                        "32NN), the server's SNC partner name.  With the MS "
                        "ACL unset this is readable by any unauthenticated "
                        "client, disclosing the system's SNC identity and "
                        "confirming RFC-over-SNC is reachable — the exact "
                        "targeting data needed to attempt an SNC/Kerberos "
                        "authentication."),
                    remediation=(
                        "Set ms/acl_info (SAP Note 1421005) and "
                        "ms/HTTP/acl_info (SAP Note 2696233) so text/logon "
                        "returns HTTP 403 to unauthorised sources, and "
                        "firewall the MS HTTP port (81NN) to the admin "
                        "subnet."),
                    detail=(f"Endpoint: {logon_url}; SNC name: {snc_name}; "
                            f"access point: {svc} on :{snc_port}"),
                ))
        except Exception:
            pass
        return out
    return out


# Ports that collide with SAP port formulas but are NOT standard SAP services.
# 3389 = RDP (instance 89 gateway would be 3300+89=3389) — currently not scanned
NON_SAP_PORTS = set()

# SAProuter port — scanned separately, not as a dispatcher
SAPROUTER_PORT = 3299

# SAP Cloud Connector admin UI default port — fingerprinted (not enumerated as SAP)
SCC_DEFAULT_PORT = 8443


def parse_port_range(spec: str, default=(1, 65535)) -> tuple:
    """Parse ``"FROM-TO"`` into ``(int, int)`` with lab-safety checks.

    Used by both the CLI (``--port-range``) and the GUI (Advanced-bar
    port-range field) to turn operator input into the tuple the scanner
    expects.  Rejects:
      * reversed ranges (``65535-1``)
      * non-numeric endpoints
      * values outside 1..65535 (port 0 is invalid)
    """
    if not spec or not str(spec).strip():
        return default
    raw = str(spec).strip()
    if "-" not in raw:
        raise ValueError(f"port range must be FROM-TO (got {raw!r})")
    try:
        lo_s, hi_s = raw.split("-", 1)
        lo, hi = int(lo_s.strip()), int(hi_s.strip())
    except ValueError:
        raise ValueError(f"port range endpoints must be integers "
                         f"(got {raw!r})")
    if lo < 1 or hi > 65535:
        raise ValueError(f"port range {lo}-{hi} outside 1..65535")
    if lo > hi:
        raise ValueError(f"port range reversed: {lo} > {hi}")
    return (lo, hi)


def _build_port_list(instance_range, include_hana=False, skip_non_sap=True):
    """Build list of (port, service, instance_nr) tuples for scanning.

    Includes dispatcher (32XX) for fast discovery.
    Gateway (33XX) and HANA SQL (3XX13/3XX15) are scanned in Pass 2
    only for instances where a dispatcher was found.
    """
    ports = []
    for inst_nr in range(instance_range[0], instance_range[1] + 1):
        inst_str = f"{inst_nr:02d}"
        # Dispatcher (32XX) and Gateway (33XX)
        for svc_name, base_port in FAST_SCAN_PORT_PATTERNS.items():
            port = base_port + inst_nr
            if skip_non_sap and port in NON_SAP_PORTS:
                continue
            # Port 3299 = SAProuter — label as "saprouter" not "dispatcher"
            if port == SAPROUTER_PORT and svc_name == "dispatcher":
                ports.append((port, "saprouter", "99"))
                continue
            ports.append((port, svc_name, inst_str))
        # HANA SQL ports (issue #249):
        #   3NN13 = SystemDB (MDC) — the system-database SQL endpoint.
        #           On a single-container install the port is not used.
        #   3NN15 = single-container indexserver — the per-host index-
        #           server's SQL endpoint on a single-container install
        #           (or the MDC compat endpoint).  This is NOT a tenant
        #           port: true MDC tenant SQL ports are DYNAMIC (3NN41+,
        #           assigned by HANA, readable via M_SERVICES) and
        #           cannot be computed from the instance number — see
        #           ``sap_port_scheme.hana_indexserver``.
        if include_hana:
            hana_sysdb = 30000 + inst_nr * 100 + 13
            hana_indexserver = 30000 + inst_nr * 100 + 15
            ports.append((hana_sysdb, "hana_sql", inst_str))
            ports.append((hana_indexserver, "hana_sql", inst_str))
    return ports


def _build_all_ports_list(port_range=(1, 65535), exclude=None):
    """Build a de-duplicated (port, "unknown", "XX") list for the
    exhaustive Pass-3 sweep (issue #321).

    ``exclude`` lets the caller skip ports Pass 1/2 already covered
    so the full-range sweep does not re-probe them.  Returns a list
    in the order it was built; callers that want IDS-friendliness
    shuffle it before pool submission.
    """
    lo, hi = port_range
    skip = set(exclude or ()) | NON_SAP_PORTS
    return [(p, "unknown", "XX")
            for p in range(lo, hi + 1) if p not in skip]


def _verify_hana_sql(host: str, port: int, timeout: float = 1.0) -> bool:
    """One-shot HANA SQL initial-handshake probe — UNRELIABLE IN
    PRACTICE, retained only for operators who want to call it
    directly from scripts.

    Live-verified against a real S/4HANA 758 kernel-916 box (port
    30213 / 30215): HANA sends TCP RST on BOTH the pyhdb-documented
    initial-request bytes (``\\xff\\xff\\xff\\xff\\x04\\x14\\x00\\x00
    \\x04\\x01\\x00\\x00\\x00\\x00``) and on all-zero payloads.
    Modern HANA requires either:
      * a full HDB client handshake with tenant discovery, OR
      * TLS from the first byte (anonymous or client-cert TLS),
    and silently resets any plain-socket probe that doesn't present
    one.  There is no portable way to distinguish a HANA SQL port
    from any other immediately-resetting TCP service from outside.

    Because of this, the Pass-3 dispatcher no longer calls this
    helper (see ``fingerprint_unknown_port`` — the 25000-32767 range
    is handled by the WD/ICM HTTPS fingerprinter which at least can
    distinguish an HTTP(S) response from a reset).  Real HANA SQL
    ports are still classified via the canonical ``3NN13 / 3NN15``
    formula in Pass 2, which works correctly.

    Kept for API compatibility — any caller who relies on it should
    expect False even against real HANA, and should prefer the Pass-2
    formula-based classification or an authenticated HDB client.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # Try the pyhdb-correct initial-request bytes.  In practice
            # modern HANA will reset on this too; the probe is here
            # only to keep the helper honest if a future HANA release
            # restores the plain-TCP banner path.
            sock.sendall(
                b"\xff\xff\xff\xff\x04\x14\x00\x00"
                b"\x04\x01\x00\x00\x00\x00")
            buf = sock.recv(8)
            if not buf:
                return False
            # HANA initial response contains server version bytes; it
            # does NOT start with any specific magic.  The only
            # defensive check we can make is "something came back and
            # it wasn't a known non-SAP banner prefix".  Reject common
            # non-HANA banners outright.
            if buf.startswith((b"SSH-", b"220 ", b"HTTP",
                                b"HTTPS", b"RFB ")):
                return False
            # Anything else is "inconclusive, probably HANA".  Caller
            # should treat this as a weak signal.
            return True
    except (socket.timeout, OSError):
        return False
    except Exception:
        return False


def _verify_sap_icm_smtp(host: str, port: int,
                           timeout: float = 1.0) -> bool:
    """Fingerprint a SAP NetWeaver ICM SMTP endpoint.

    The ICM can serve SMTP alongside HTTP/HTTPS via the
    ``icm/server_port_<N> PROT=SMTP`` profile parameter (used for
    SAPmail, SO01 outbound, BAPI_OUTB_* etc.).  SAP's SMTP plugin
    uses a DELIBERATELY generic banner — the operator-reported case
    on an S/4HANA 758 kernel-916 box has this exact signature
    (verified live):

      ``220 <hostname> ESMTP service ready\\r\\n``

    with no software name after ``ESMTP``.  Compare to common MTAs:

      * Postfix:  ``220 <host> ESMTP Postfix``
      * Sendmail: ``220 <host> ESMTP Sendmail 8.x.x; <date>``
      * Exim:     ``220 <host> ESMTP Exim 4.x ...``
      * qmail:    ``220 <host> ESMTP ...``

    And SAP's EHLO response is the minimal set the SAP mail
    subsystem needs — ``DSN`` + ``PIPELINING`` only.  Real MTAs
    advertise STARTTLS, SIZE, VRFY, AUTH LOGIN PLAIN etc., which
    SAP ICM's SMTP plugin does not implement.

    Two-stage verification (both must match to return True):
      1. Banner literally matches ``^220 \\S+ ESMTP service ready\\r?``
         with no software name after ``ESMTP``.
      2. EHLO response contains ``PIPELINING`` and does NOT advertise
         any of {``STARTTLS``, ``SIZE``, ``AUTH``, ``VRFY``, ``Postfix``,
         ``Sendmail``, ``Exim``, ``qmail``} — all of which a real MTA
         would include.

    Returns False on timeout / RST / unexpected bytes / any MTA hit.
    """
    import re
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # Server speaks first in SMTP.  Read banner up to CRLF.
            banner = b""
            while b"\r\n" not in banner and len(banner) < 256:
                try:
                    chunk = sock.recv(128)
                except socket.timeout:
                    break
                if not chunk:
                    break
                banner += chunk
            if not banner.startswith(b"220 "):
                return False
            # Reject banners that identify a non-SAP MTA
            banner_text = banner.decode("ascii", errors="replace")
            if not re.match(
                r"^220 \S+ ESMTP service ready\s*\r?\n?$",
                banner_text):
                return False
            # Second-stage: EHLO response shape.  A real MTA will
            # advertise STARTTLS / SIZE / AUTH / etc.; SAP's ICM
            # SMTP plugin advertises only DSN + PIPELINING.
            sock.sendall(b"EHLO sapmap.fp\r\n")
            ehlo = b""
            t_end = time.time() + timeout
            while time.time() < t_end and len(ehlo) < 2048:
                try:
                    chunk = sock.recv(512)
                except socket.timeout:
                    break
                if not chunk:
                    break
                ehlo += chunk
                # EHLO response terminates with a line beginning with
                # "250 " (space, not hyphen) — detect completion
                if re.search(rb"(^|\r\n)250 ", ehlo):
                    break
            try:
                sock.sendall(b"QUIT\r\n")
            except OSError:
                pass
            ehlo_text = ehlo.decode("ascii", errors="replace").upper()
            # Must have PIPELINING (SAP ICM always advertises it)
            if "PIPELINING" not in ehlo_text:
                return False
            # Must NOT look like a real MTA
            for mta_marker in ("STARTTLS", "SIZE ", "AUTH ", "VRFY",
                                "POSTFIX", "SENDMAIL", "EXIM", "QMAIL",
                                "SMTPUTF8", "CHUNKING", "8BITMIME"):
                if mta_marker in ehlo_text:
                    return False
            return True
    except (socket.timeout, OSError):
        return False
    except Exception:
        return False


def fingerprint_unknown_port(host: str, port: int,
                               timeout: float = 1.0,
                               saprouter: str = ""):
    """Port-range-aware dispatcher for Pass-3 (all-ports) hits.

    Returns ``(service_label, extra_info_dict)`` on a positive SAP
    fingerprint, or ``(None, None)`` when the port speaks something
    non-SAP.  Non-SAP ports collect into the caller's
    ``extra_tcp_open`` list; only ports with a service label land on
    the SAPNode.

    Dispatch table per issue #321 plan §2:
      * <1024              → skip (SAP never listens below 1024 in prod)
      * 1128-1130          → Host Agent fingerprint
      * 3200-3299          → DIAG → SAProuter fallback
      * 3300-3399          → gateway (CPIC)
      * 4800-4899          → gateway SNC
      * 7210, 1433, 1521   → generic DB banner (declared, not fingerprinted)
      * 25000-32767        → HANA SQL → ICM HTTP
      * 50013,50113,50213,50313,50413 → sapcontrol SOAP
      * 8080,8443,44300-44399, other TLS-shaped → WD/ICM
      * Anything else      → one cheap WD/ICM HTTP fingerprint, else
                             None (classified as non-SAP)

    IMPORTANT: wsRFC Upgrade probing is NEVER fired from here.  A
    wsRFC probe to a random high port can crash non-SAP daemons and
    trigger WAF lockouts; wsRFC probing stays gated on prior WD/ICM
    HTTP fingerprint success elsewhere in the pipeline.
    """
    # Reserved + well-known range: never probe
    if port < 1024:
        return (None, None)

    # Host Agent (1128/1129/1130)
    if 1128 <= port <= 1130:
        # Light fingerprint: TCP connect alone is enough to record it
        # as a host-agent candidate; real HTTPS fingerprinting runs
        # in the post-scan phase.
        return ("saphost_candidate", {"source": "all_ports_pass3"})

    # Dispatcher range — DIAG → SAProuter fallback
    if 3200 <= port <= 3299:
        if _verify_sap_diag(host, port, timeout=min(timeout, 2.0)):
            return ("dispatcher", {"inst": f"{port - 3200:02d}",
                                     "source": "all_ports_pass3"})
        if _verify_saprouter(host, port, timeout=min(timeout, 2.0)):
            return ("saprouter", {"source": "all_ports_pass3"})
        return (None, None)

    # Gateway range — CPIC startrfc probe
    if 3300 <= port <= 3399:
        if _verify_sap_gateway(host, port, timeout=min(timeout, 2.0)):
            return ("gateway", {"inst": f"{port - 3300:02d}",
                                 "source": "all_ports_pass3"})
        return (None, None)

    # Gateway SNC range — same CPIC probe; SNC-enforced gateways
    # silently drop the plain probe so a False here means "SNC
    # likely enforced OR port is non-SAP".  For a non-canonical
    # 48XX port in Pass 3 we require a positive echo before claiming
    # it — speculative "SNC enforced" tags on random ports would be
    # too noisy.
    if 4800 <= port <= 4899:
        if _verify_sap_gateway(host, port, timeout=min(timeout, 2.0)):
            return ("gateway_snc_verified",
                    {"inst": f"{port - 4800:02d}",
                     "source": "all_ports_pass3"})
        return (None, None)

    # Fixed DB listeners — declared but not deeply fingerprinted
    # (the HANA/MSSQL/Oracle fingerprinters live in post-scan
    # phases and need creds; here we just record the open port).
    if port in (7210, 1433, 1521):
        return ("db_candidate", {"source": "all_ports_pass3"})

    # Dynamic / XSA / miscellaneous SAP-adjacent range — fall through
    # to the WD/ICM HTTPS fingerprint below.  Earlier versions tried
    # a plain-socket HANA SQL probe here, but live-verification
    # against real HANA 2.0 SPS 07 (kernel 916) showed every modern
    # HANA SQL port resets the connection on any non-client-certified
    # handshake, making plain-socket classification impossible.  Real
    # HANA SQL ports are classified in Pass 2 via the canonical
    # 3NN13 / 3NN15 formula — that path works correctly.  Non-
    # canonical HANA SQL ports (rare) land in extra_tcp_open; a
    # follow-up operator-authenticated HDB probe would be needed to
    # positively identify them.
    pass

    # sapcontrol SOAP (fixed per-instance ports 5NN13)
    if port in (50013, 50113, 50213, 50313, 50413):
        return ("sapcontrol", {"inst": f"{(port - 50013) // 100:02d}",
                                 "source": "all_ports_pass3"})

    # SAP ICM SMTP (issue #321 follow-up — operator-reported case
    # on their S/4HANA box: port 25000 served SAP ICM's SMTP plugin
    # for SAPmail / SO01 outbound, with a deliberately generic
    # "220 ... ESMTP service ready" banner that masqueraded as
    # Postfix.  SMICM screenshot confirmed PROT=SMTP on port 25000.
    # The probe does a banner + EHLO check with a MTA-blacklist so
    # real Postfix / Sendmail / Exim / qmail still correctly land
    # in extra_tcp_open.  Only fires when the port looks SMTP-ish
    # (common SMTP + SMTP-submission + any port > 1024 that might
    # be `icm/server_port_<N> PROT=SMTP`).
    if port == 25 or port == 587 or port >= 1024:
        if _verify_sap_icm_smtp(host, port, timeout=min(timeout, 2.0)):
            return ("icm_smtp", {"source": "all_ports_pass3",
                                   "note": "SAP ICM SMTP (SAPmail)"})

    # ICM / WD range — TLS-biased fingerprint with scheme fallback.
    # Also catches the "else" branch for 25000-32767 that didn't hit
    # HANA SQL above.  TLS-first for ports commonly associated with
    # HTTPS; HTTP-first otherwise.  Non-SAP banners (nginx / apache /
    # etc.) short-circuit inside the fallback helper.
    https_first = port in (443, 8443, 44300) or 44300 <= port <= 44399
    try:
        wd_info, _ = fingerprint_wd_with_scheme_fallback(
            host, port, is_https_first=https_first,
            timeout=min(timeout, 2.0), saprouter=saprouter)
    except Exception:
        wd_info = {}
    if wd_info and wd_info.get("is_wd") is True:
        return ("wd_candidate", {"source": "all_ports_pass3",
                                   "fingerprint": wd_info})
    if wd_info and wd_info.get("is_sap_icm") is True:
        return ("icm_candidate", {"source": "all_ports_pass3",
                                    "fingerprint": wd_info})

    # Nothing matched — non-SAP port.
    return (None, None)


def _progress_ticker(label: str, host: str, state: dict,
                       cancel_event: threading.Event):
    """Rate-based progress printer for Pass 3 (all-ports).

    Runs as a daemon thread.  Prints a progress line every 2s if the
    probe count advanced, a heartbeat every 30s if nothing changed
    (silently-filtered host).  Stops when ``state['done']`` reaches
    ``state['total']`` or ``cancel_event`` fires.

    ``state`` is a shared dict mutated by the main scan loop:
      ``{"done": int, "total": int, "hits": int, "t0": float}``
    """
    last_done = -1
    last_change_t = time.time()
    while True:
        if cancel_event and cancel_event.is_set():
            return
        done = state.get("done", 0)
        total = state.get("total", 0)
        if total and done >= total:
            return
        now = time.time()
        if done != last_done:
            rate = done / max(now - state.get("t0", now), 0.1)
            remaining = max(total - done, 0)
            eta_s = int(remaining / max(rate, 1.0))
            print(f"[*]   {host}: {label}: {done}/{total} probed, "
                  f"{state.get('hits', 0)} open, "
                  f"{int(rate)}/s, ETA {eta_s // 60}m{eta_s % 60:02d}s")
            last_done = done
            last_change_t = now
        elif now - last_change_t > 30.0:
            print(f"[*]   {host}: {label}: heartbeat — "
                  f"{done}/{total} probed, no new hits in 30s "
                  f"(silently-filtered host?)")
            last_change_t = now
        time.sleep(2.0)


def fast_scan_host(host: str, instance_range: tuple = DEFAULT_INSTANCE_RANGE,
                   timeout: float = DEFAULT_TIMEOUT, threads: int = DEFAULT_THREADS,
                   cancel_event: threading.Event = None,
                   skip_quick_check: bool = False,
                   all_ports: bool = False,
                   port_range: tuple = (1, 65535),
                   all_ports_timeout: float = 1.0,
                   all_ports_threads: int = 64) -> dict:
    """Fast scan a single host for SAP ports.

    Two-pass approach:
      Pass 1: Scan dispatcher (32XX), SAPHostControl (1128/1129)
      Pass 2: If SAP found, scan gateway (33XX) + HANA SQL (3XX13/3XX15) for detected instances

    Verifies dispatcher ports with SAP DIAG protocol probe to eliminate
    false positives from non-SAP services on 32XX ports.

    Returns dict: {
        "host": str,
        "open_ports": {port: {"service": str, "instance_nr": str}},
        "has_sap": bool
    }
    """
    result = {"host": host, "open_ports": {}, "has_sap": False}

    # Quick pre-check: probe SAP dispatcher ports (3200-3299), gateway,
    # HTTP, SAPControl and SAPHostControl with a short timeout.
    # If none respond, skip the full scan.  All ports are probed in
    # parallel so wall-clock time equals the timeout (~1.5s max).
    # Skipped for single-target scans where the time saving is negligible.
    if cancel_event and cancel_event.is_set():
        return result
    quick_hit = True   # assume alive when quick check is skipped
    quick_rtt = 999.0  # no measurement → keep original timeout
    if not skip_quick_check:
        # Quick probe set: dispatcher range (3200-3299), gateway range
        # (3300-3399), SAPControl 5XX13, SAPHostControl (1128), and the
        # WD well-known ports.  The WD ports go in here so a hardened
        # DMZ WD (no dispatcher port, no SAPControl) still trips the
        # quick check and gets a full scan.  The gateway range covers
        # GW-only / SCS-only / minimal installs where the 32XX
        # dispatcher isn't reachable (e.g. W74's 3340 gateway with no
        # 3240 dispatcher listening) — without this the quick check
        # marks the host dead and the full scan never fires.
        QUICK_PORTS = (
            list(range(3200, 3300))
            + list(range(3300, 3400))
            + [50013, 50113, 50213, 50313, 54213, 1128]
            + list(WELL_KNOWN_WD_PORTS)
        )
        quick_timeout = min(timeout, 1.5)
        quick_hit = False
        t_quick_start = time.time()
        qe = ThreadPoolExecutor(max_workers=min(len(QUICK_PORTS), 20))
        qf = [qe.submit(_scan_port, host, p, quick_timeout) for p in QUICK_PORTS]
        for f in as_completed(qf):
            if cancel_event and cancel_event.is_set():
                break
            if f.result():
                quick_hit = True
                break
        quick_rtt = time.time() - t_quick_start
        qe.shutdown(wait=False)
        if cancel_event and cancel_event.is_set():
            return result
        if not quick_hit:
            print(f"[*] {host}: Quick probe ({len(QUICK_PORTS)} ports) — "
                  f"no response, skipping full scan")
            return result

    _cancelled = lambda: cancel_event and cancel_event.is_set()

    # Adaptive timeout: on fast LANs the default 3s timeout wastes time
    # waiting for closed ports that silently drop packets (Windows hosts).
    # If the quick probe got a hit within 200ms, cap the port scan timeout
    # at 0.5s — any port that doesn't respond in 0.5s on a LAN is closed.
    scan_timeout = timeout
    if quick_hit and quick_rtt < 0.2:
        scan_timeout = max(0.5, min(timeout, quick_rtt * 10))
        print(f"[*] {host}: fast network (first response {quick_rtt*1000:.0f}ms)"
              f" — port scan timeout {scan_timeout:.1f}s")

    def _do_scan(port_list, label="scan", port_timeout=None):
        _timeout = port_timeout if port_timeout is not None else scan_timeout
        hits = {}
        total = len(port_list)
        # Aim for ~4 progress ticks per pass, clamped between 25 and 200 ports.
        tick_every = max(25, min(200, total // 4 or 1))
        done = 0
        t_pass = time.time()

        def _check(args):
            port, svc, inst = args
            if _cancelled():
                return None
            if _scan_port(host, port, _timeout):
                return (port, svc, inst)
            return None
        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = [executor.submit(_check, a) for a in port_list]
            for f in as_completed(futures):
                if _cancelled():
                    break
                r = f.result()
                done += 1
                if r:
                    hits[r[0]] = {"service": r[1], "instance_nr": r[2]}
                    # Live discovery — print immediately so the user sees
                    # something happen during a long pass.
                    print(f"[+]   {host}:{r[0]:<6} OPEN  "
                          f"({r[1]}, inst {r[2]})")
                if done % tick_every == 0 and done < total:
                    elapsed = time.time() - t_pass
                    print(f"[*]   {host}: {label} {done}/{total} probed, "
                          f"{len(hits)} open  [{elapsed:.1f}s]")
        return hits

    # Pass 1: Dispatcher + SAPControl + fixed ports (fast — ~300 ports)
    ports_pass1 = _build_port_list(instance_range, include_hana=False)
    # SAPControl HTTP ports (5XX13) — detects ABAP, JAVA, and double-stack
    for inst_nr in range(instance_range[0], instance_range[1] + 1):
        ports_pass1.append((50013 + inst_nr * 100, "sapcontrol", f"{inst_nr:02d}"))
    ports_pass1.append((1128, "saphost_http", "XX"))
    ports_pass1.append((1129, "saphost_https", "XX"))
    # SAP Cloud Connector admin UI (8443/tcp) — fingerprinted in a follow-up
    # phase, not promoted to a SAPNode here.  Including it in Pass 1 ensures
    # a host that ONLY runs SCC (no dispatcher 32XX) is still recognised by
    # the scanner; the quick-probe above already lists 8443 to keep alive.
    ports_pass1.append((SCC_DEFAULT_PORT, "scc_admin", "XX"))
    # SAP Web Dispatcher well-known ports — see WELL_KNOWN_WD_PORTS in
    # sapmap_config.py.  Added to Pass 1 so a hardened DMZ WD (no 32XX,
    # no SAPControl) still gets discovered.  Each port goes in as
    # "wd_candidate" with instance "WD" (no real instance number — the
    # WD doesn't expose one over plain HTTP).  Post-scan we run
    # fingerprint_web_dispatcher() to confirm each candidate is really
    # a SAP WD (vs. an arbitrary HTTP service that happens to listen
    # on the same port) and promote confirmed ones to is_web_dispatcher.
    for wd_port in WELL_KNOWN_WD_PORTS:
        ports_pass1.append((wd_port, "wd_candidate", "WD"))

    if _cancelled():
        return result
    print(f"[*] {host}: Pass 1: scanning {len(ports_pass1)} ports "
          f"(dispatcher 32XX, SAPHostControl) ...")
    t0 = time.time()
    hits1 = _do_scan(ports_pass1, label="Pass 1")
    if _cancelled():
        return result
    result["open_ports"].update(hits1)
    print(f"[*] {host}: Pass 1 done in {time.time() - t0:.1f}s — "
          f"{len(hits1)} open port(s)")

    # Verification pass — retry the SAP-native ports sequentially with
    # a longer timeout when Pass 1 either came up empty OR found only
    # non-SAP services (e.g. an Apache-Coyote on 8080 that later gets
    # dropped by the WD fingerprint).  Rate-limit / firewall dropped
    # packets on the initial parallel pass are common:
    #   - client-side kernel SYN rate limits on macOS
    #   - Windows Firewall on the target flagging 32XX/33XX sequential
    #     probes as a port scan and blocking our source IP mid-sweep
    # Reported on a Mac scanning W74 (192.168.2.29:3340): parallel scan
    # missed 3340 outright, `nc -w 3 -zv` from same host reached it,
    # and a second parallel scan tripped Windows Firewall further
    # (only 8080 came back).  This pass runs a sequential SAP-only
    # sweep with a small delay + randomised order so it looks less
    # scan-like on the wire and each probe stays well under any
    # rate-limit window.
    _sap_hits_in_pass1 = any(
        v["service"] in ("dispatcher", "gateway", "saprouter", "sapms")
        for v in hits1.values())
    if not _sap_hits_in_pass1 and not _cancelled():
        # Only the SAP-native ports (32XX + 33XX), no need to re-do the
        # WD or Host Agent probes since those aren't rate-limit prone.
        _sap_ports = [(p, s, i) for (p, s, i) in ports_pass1
                       if s in ("dispatcher", "gateway", "saprouter", "sapms")]
        # Randomise so we don't hit 3200, 3201, 3202 ... which looks
        # like a textbook port scan to any IDS/host firewall.
        import random as _rnd_seq
        _rnd_seq.shuffle(_sap_ports)
        print(f"[*] {host}: no SAP ports in Pass 1 — sequential retry "
              f"of {len(_sap_ports)} SAP ports (shuffled, slower "
              f"cadence — parallel probes were likely rate-limited "
              f"or firewall-dropped)")
        t_retry = time.time()
        _seq_hits = {}
        _retry_timeout = max(scan_timeout, 2.0)
        # Silently-filtered hosts (every SAP port hits its full timeout
        # with no RST) can turn this loop into a ~400s stall (200 ports
        # × 2s).  Two safeguards:
        #   1. RETRY_WALL_CAP — hard wall-clock cap.  Aborts the pass
        #      and marks the host as filtered.
        #   2. Heartbeat log every 10s so the operator can see the loop
        #      is alive and cancel if desired (was previously silent
        #      for the whole duration).
        RETRY_WALL_CAP = 60.0
        _last_beat = t_retry
        _aborted = False
        for _pi, (p, svc, inst) in enumerate(_sap_ports):
            if _cancelled():
                break
            _elapsed = time.time() - t_retry
            if _elapsed >= RETRY_WALL_CAP:
                _aborted = True
                break
            if _scan_port(host, p, _retry_timeout):
                _seq_hits[p] = {"service": svc, "instance_nr": inst}
                print(f"[+]   {host}:{p:<6} OPEN  ({svc}, inst {inst}) "
                      f"[retry pass]")
            # 50 ms pause between probes — under 20 probes/sec is well
            # below the default Windows Firewall SYN-flood threshold
            # (per-second connection limit is typically hundreds).
            time.sleep(0.05)
            # Heartbeat: keep the operator informed every 10s.
            _now = time.time()
            if _now - _last_beat >= 10.0:
                print(f"[*] {host}: retry pass in progress — "
                      f"{_pi + 1}/{len(_sap_ports)} probed, "
                      f"{len(_seq_hits)} open, "
                      f"{_now - t_retry:.0f}s elapsed "
                      f"(wall cap {RETRY_WALL_CAP:.0f}s)")
                _last_beat = _now
        _took = time.time() - t_retry
        if _seq_hits:
            result["open_ports"].update(_seq_hits)
            print(f"[*] {host}: retry pass done in "
                  f"{_took:.1f}s — {len(_seq_hits)} "
                  f"port(s) that Pass 1 missed")
        elif _aborted:
            _probed = _pi   # last completed index before the break
            print(f"[*] {host}: retry pass aborted after "
                  f"{_took:.1f}s ({_probed}/{len(_sap_ports)} probed) "
                  f"— wall-clock cap {RETRY_WALL_CAP:.0f}s hit with no "
                  f"hits (target silently filters SAP ports — every "
                  f"probe hit full timeout)")
        else:
            print(f"[*] {host}: retry pass done in "
                  f"{_took:.1f}s — still nothing "
                  f"(target may be truly closed or firewalled)")

    # Verify dispatcher ports with DIAG protocol probe
    disp_ports = [p for p, info in result["open_ports"].items()
                  if info["service"] == "dispatcher"]
    if disp_ports and not _cancelled():
        print(f"[*] {host}: Verifying {len(disp_ports)} dispatcher port(s) "
              f"with SAP DIAG protocol probe ...")
    for port in list(disp_ports):
        if _cancelled():
            break
        if not _verify_sap_diag(host, port, timeout=min(timeout, 2.0)):
            del result["open_ports"][port]

    # Verify saprouter ports (3299) with the SAProuter NI handshake — an
    # open 3299 alone is NOT a SAProuter (a Web Dispatcher or any TCP
    # service may listen there).  Drop the tag when the protocol isn't
    # confirmed, exactly as unverified DIAG/CPIC ports are dropped, so it
    # can't cascade a WD into a fictitious SAPROUTER system (issue #90).
    router_ports = [p for p, info in result["open_ports"].items()
                    if info["service"] == "saprouter"]
    if router_ports and not _cancelled():
        print(f"[*] {host}: Verifying {len(router_ports)} SAProuter port(s) "
              f"with NI handshake ...")
    for port in list(router_ports):
        if _cancelled():
            break
        if not _verify_saprouter(host, port, timeout=min(timeout, 3.0)):
            print(f"[-] {host}:{port}  not a SAProuter (no NI protocol "
                  f"handshake) — dropping saprouter label")
            del result["open_ports"][port]

    # Verify WD-candidate ports (80/443/8000/8080/8443/44300/50000/50001
    # and friends).  Any TCP service may listen on those ports, so we
    # MUST fingerprint each one as a real SAP WD/ICM before promoting
    # it into a SAPNode — otherwise a plain nginx on port 443 would
    # become a false positive "SAP WD" node.
    wd_candidate_ports = [p for p, info in result["open_ports"].items()
                            if info["service"] == "wd_candidate"]
    if wd_candidate_ports and not _cancelled():
        print(f"[*] {host}: Fingerprinting {len(wd_candidate_ports)} "
              f"WD-candidate port(s) with /sap/wdisp/admin probe ...")
        # WD-fingerprint takes ~3-5s per port; cap concurrency at 4 so a
        # host with all 9 WD candidates open doesn't burn 9 × 5s serially.
        result.setdefault("wd_info", {})
        with ThreadPoolExecutor(max_workers=4) as wexec:
            future_map = {}
            for p in wd_candidate_ports:
                # HTTPS heuristic: 443, 8443, 44300, 50001 are TLS by default.
                # PR 5e: this is a GUESS — if the fingerprint fails against the
                # guessed scheme, fingerprint_wd_with_scheme_fallback retries
                # the opposite scheme before giving up.  So the operator's
                # 192.168.2.209:8000 (HTTPS-on-canonical-HTTP-port) is
                # correctly classified as icm_https instead of being dropped.
                is_https_first = p in (443, 8443, 44300, 50001)
                future_map[wexec.submit(
                    fingerprint_wd_with_scheme_fallback, host, p,
                    is_https_first=is_https_first,
                    timeout=min(timeout, 4),
                    saprouter="",     # WD fingerprint goes direct
                )] = (p, is_https_first)
            for fut in as_completed(future_map):
                if _cancelled():
                    break
                p, is_https_first = future_map[fut]
                try:
                    fp, is_https = fut.result()
                except Exception as e:
                    print(f"[-]   {host}:{p}  WD fingerprint error: {e}")
                    if p == SCC_DEFAULT_PORT:
                        # 8443 was registered TWICE on the candidate
                        # list (once as 'scc_admin' at line ~722 then
                        # again as 'wd_candidate' inside the
                        # WELL_KNOWN_WD_PORTS loop, since 8443 is in
                        # both pools).  Last-write-wins made the WD
                        # tag take precedence, so the WD fingerprint
                        # ran.  If it errored on an SCC (very common -
                        # the SCC admin UI doesn't speak the WD
                        # /sap/wdisp/admin probe path), KEEP the port
                        # in open_ports tagged as 'scc_admin' so
                        # _maybe_build_scc_node downstream can do its
                        # SCC-specific fingerprint.  Operator-reported
                        # regression: without this, SCC at
                        # 192.168.2.209:8443 was never detected
                        # because WD fingerprint failed → port was
                        # dropped → SCC fingerprint never ran.
                        result["open_ports"][p]["service"] = "scc_admin"
                    else:
                        del result["open_ports"][p]
                    continue
                if fp["is_wd"]:
                    # Confirmed SAP WD — rename service to reflect
                    # confidence + protocol so downstream code knows.
                    svc = f"wd_{'https' if is_https else 'http'}"
                    result["open_ports"][p]["service"] = svc
                    result["wd_info"][p] = fp
                    # If the port follows SAP's 80NN / 443NN instance
                    # formula, derive the real instance number from it
                    # (8011 → 11, 44311 → 11) and re-tag the candidate's
                    # instance_nr.  Without this, the WD's port lives
                    # under the placeholder instance "WD" and the node-
                    # builder synthesises a separate "Wxx" node even
                    # when the same instance has SAPControl on 5XX13
                    # already feeding a real SID — operator-reported
                    # 172.31.14.107 regression: SW1 (inst 11, port
                    # 51113) and W6B (port 8011) shown as two separate
                    # systems despite being the same instance 11 WD.
                    derived_inst = _derive_instance_from_wd_port(p)
                    if derived_inst:
                        result["open_ports"][p]["instance_nr"] = derived_inst
                    ver = f" v{fp['wd_version']}" if fp["wd_version"] else ""
                    inst_tag = (f" inst={derived_inst}"
                                if derived_inst else "")
                    print(f"[+]   {host}:{p:<6} CONFIRMED SAP Web "
                          f"Dispatcher{ver}{inst_tag}  ({fp['evidence']}, "
                          f"confidence={fp['confidence']})")
                    # NOTE: cache detection + backend topology discovery
                    # are NOT run here.  Both send 3-17 GET probes
                    # through the WD which warms the backend connection
                    # pool, making the subsequent ICMAD smuggle probe
                    # miss (the bug fires on first request to a freshly
                    # established backend connection, see plan §G race
                    # caveat).  Operator can run them on-demand from
                    # the "Rediscover WD topology" right-click menu.
                    print(f"[*]   {host}:{p:<6} cache + backend "
                          f"discovery skipped (right-click → 'Rediscover "
                          f"WD topology' to run; keeps WD pool idle "
                          f"so the ICMAD smuggle fires cleanly)")
                elif fp["is_sap_icm"]:
                    # SAP ICM but not specifically WD — could be an app
                    # server's ICM exposed on a non-standard port.  Keep
                    # the port but label it appropriately; downstream
                    # node-builder will treat as a Java/ABAP ICM port.
                    svc = f"icm_{'https' if is_https else 'http'}"
                    result["open_ports"][p]["service"] = svc
                    result["wd_info"][p] = fp
                    # 80NN / 443NN — same instance-derivation as the WD
                    # branch above so an ICM on 8011 folds into the same
                    # SAPNode as that instance's SAPControl on 51113.
                    derived_inst = _derive_instance_from_wd_port(p)
                    if derived_inst:
                        result["open_ports"][p]["instance_nr"] = derived_inst
                    inst_tag = (f" inst={derived_inst}"
                                if derived_inst else "")
                    print(f"[+]   {host}:{p:<6} SAP ICM (not WD){inst_tag}  "
                          f"({fp['evidence']})")
                else:
                    # Non-SAP service squatting the port (nginx, IIS,
                    # apache, etc.) — drop it from open_ports so we
                    # don't synthesise a false-positive node.
                    srv = fp["server_header"] or "<no Server header>"
                    if p == SCC_DEFAULT_PORT:
                        # See the WD fingerprint-error branch above
                        # for the full explanation: 8443 also serves
                        # as the SAP Cloud Connector admin UI port.
                        # SCC doesn't return SAP WD or SAP ICM
                        # headers (it speaks its own admin-shell
                        # HTTP API), so the WD fingerprint flags it
                        # as "non-SAP service" — but that's exactly
                        # what we expect for an SCC.  Keep the port
                        # tagged as 'scc_admin' so the downstream
                        # _maybe_build_scc_node check can run its
                        # SCC-specific fingerprint.  Build-nodes
                        # filters scc_admin out of the gateway /
                        # dispatcher loops, so no false-positive
                        # SAPNode is synthesised here.
                        print(f"[*]   {host}:{p:<6} not a SAP WD/ICM "
                              f"(Server: {srv[:50]}); deferring to "
                              f"SCC fingerprint")
                        result["open_ports"][p]["service"] = "scc_admin"
                    else:
                        print(f"[-]   {host}:{p:<6} non-SAP service "
                              f"({srv[:50]})  — dropping")
                        del result["open_ports"][p]

    if _cancelled():
        return result
    result["has_sap"] = len(result["open_ports"]) > 0

    # Pass 2: Gateway + HANA SQL ports — only for discovered instances
    if result["has_sap"] and not _cancelled():
        # Pseudo-instances "XX" (SAPControl/host-agent) and "WD"
        # (Web Dispatcher candidate ports) have no instance number;
        # we can't derive 33XX/3XX13/50000+nn*100 from them and
        # int() would blow up.  Skip them — those instance buckets
        # were never going to need a Pass 2 anyway.
        found_instances = sorted(set(
            v["instance_nr"] for v in result["open_ports"].values()
            if v["instance_nr"] not in ("XX", "WD")
            and (v["instance_nr"] or "").isdigit()
        ))
        pass2_ports = []
        for inst_str in found_instances:
            inst_nr = int(inst_str)
            pass2_ports.append((3300 + inst_nr, "gateway", inst_str))
            # SAP Gateway SNC port (gw/snc_port) — 4800+NN.  Opens up when
            # the operator sets snc/enable=1 on the system.  Fingerprinted
            # post-scan via the nmap-sap SAPGW probe; SNC-enforced ports
            # may not echo the signature but stay tagged as gateway_snc.
            pass2_ports.append((4800 + inst_nr, "gateway_snc", inst_str))
            pass2_ports.append((3900 + inst_nr, "ms_internal", inst_str))  # betrusted
            # HANA SQL:
            #   3NN13 = SystemDB (MDC) / single-container indexserver mirror
            #   3NN15 = single-container indexserver (NOT a tenant port —
            #           see sap_port_scheme.hana_indexserver; MDC tenant
            #           SQL ports 3NN41+ are DYNAMIC, read via M_SERVICES)
            pass2_ports.append((30000 + inst_nr * 100 + 13, "hana_sql", inst_str))
            pass2_ports.append((30000 + inst_nr * 100 + 15, "hana_sql", inst_str))
            # Java HTTP / HTTPS dispatcher ports (icm) — by SAP convention
            # 50000+nn*100 (HTTP) and +1 (HTTPS).  Cheap fallback for when
            # SAPControl is firewalled or refuses GetInstanceProperties.
            pass2_ports.append((50000 + inst_nr * 100,     "java_http",  inst_str))
            pass2_ports.append((50000 + inst_nr * 100 + 1, "java_https", inst_str))
            # AS-Java P4 (5NN04, SAP Note 889188) — a strong Java
            # fingerprint: ABAP instances do not open P4, so a hit on
            # 5NN04 alone is enough to classify the instance as Java.
            # Service token matches the SAProuter-indirect scanner's
            # "java_p4" for back-compat; the canonical name in
            # ``sap_port_scheme`` is "p4".  Issue #249.
            pass2_ports.append((50000 + inst_nr * 100 + 4, "java_p4", inst_str))
            # sapstartsrv HTTPS (5NN14, SAP Note 1014480) — the HTTPS
            # side of SAPControl SOAP.  The HTTP side (5NN13) is already
            # swept in Pass 1's quick probe; adding the HTTPS variant
            # here catches SAPControl listeners that reject the HTTP
            # probe when ``service/https/enable=1``.  Issue #249.
            pass2_ports.append((50000 + inst_nr * 100 + 14, "sapstartsrv_s", inst_str))
            # Enqueue Replication (5NN16, SAP Note 1552925) — the ERS
            # replica's catch-up stream from the standalone enqueue
            # server.  Only meaningful on hosts that run an ERS
            # instance, but the per-instance cost is one extra probe
            # so we do it for every discovered instance rather than
            # gating on the (not-yet-known) role.  Issue #249.
            pass2_ports.append((50000 + inst_nr * 100 + 16, "ers_repl", inst_str))

        print(f"[*] {host}: Pass 2: scanning {len(pass2_ports)} ports "
              f"(gateway 33XX, gateway SNC 48XX, HANA 3XX13/3XX15, "
              f"Java 5NN00/01/04, sapstartsrv HTTPS 5NN14, ERS 5NN16) "
              f"for {len(found_instances)} instance(s) ...")
        t0 = time.time()
        hits2 = _do_scan(pass2_ports, label="Pass 2")
        if not _cancelled():
            # PR 5e review Integration #1: don't clobber Pass-1
            # fingerprint-confirmed service labels with Pass-2's
            # formula-derived ones.  AS-Java ports 50000 / 50001 are in
            # WELL_KNOWN_WD_PORTS and get a real HTTP/HTTPS fingerprint
            # in Pass 1; a naive .update(hits2) overwrites the correct
            # 'icm_https' / 'wd_https' label back to the formula-derived
            # 'java_http' / 'java_https', which then misleads the wsRFC
            # probe (_ICM_LABELS filter) and CVE-2022-22536 (uses the
            # label's https-substring check) on operator-customized
            # icm/server_port_<N> configs.  Pass-1 fingerprint
            # confirmed = label starts with 'wd_' or 'icm_'.
            for _p, _info in hits2.items():
                _prev = (result["open_ports"].get(_p) or {}).get("service", "")
                if _prev.startswith(("wd_", "icm_")):
                    # Keep Pass-1's fingerprint-confirmed label, but let
                    # Pass-2's instance_nr discovery promote the port's
                    # instance from the placeholder 'WD'/'XX' to a real
                    # 2-digit NN (the owning dispatcher said which
                    # instance owns this port).
                    _inst = _info.get("instance_nr")
                    if _inst:
                        result["open_ports"][_p]["instance_nr"] = _inst
                else:
                    result["open_ports"][_p] = _info
            print(f"[*] {host}: Pass 2 done in {time.time() - t0:.1f}s — "
                  f"{len(hits2)} port(s) open")

        # Verify each open gateway / gateway_snc port really speaks the
        # SAP gateway protocol — avoids false positives like RDP on 3389
        # (which our 3300+NN formula would have flagged for instance 89).
        # Behaviour split:
        #   33XX → fingerprint required, port DROPPED when verify fails
        #          (false-positive rejection — there is no legitimate
        #          reason for a SAP gateway listener to drop the probe)
        #   48XX → fingerprint preferred, port KEPT when verify fails
        #          (SNC enforcement may silently drop the plain probe;
        #          we still want to record the open port so the operator
        #          sees the SNC gateway exists)
        gw_ports = [(p, info["service"]) for p, info in result["open_ports"].items()
                    if info["service"] in ("gateway", "gateway_snc")]
        if gw_ports and not _cancelled():
            print(f"[*] {host}: Verifying {len(gw_ports)} gateway port(s) "
                  f"with SAP CPIC startrfc probe ...")
            for port, svc in gw_ports:
                if _cancelled():
                    break
                verified = _verify_sap_gateway(host, port,
                                               timeout=min(timeout, 2.0))
                if verified:
                    result["open_ports"][port]["service"] = (
                        "gateway" if svc == "gateway" else "gateway_snc_verified")
                    print(f"[+]   {host}:{port:<6} SAP gateway fingerprint "
                          f"confirmed ({svc})")
                elif svc == "gateway":
                    # False positive — drop the port
                    del result["open_ports"][port]
                    print(f"[-]   {host}:{port:<6} did not respond to SAP "
                          f"CPIC probe — dropped (likely non-SAP service)")
                else:
                    # gateway_snc → keep but note SNC likely enforced
                    print(f"[*]   {host}:{port:<6} no SAP echo on plain "
                          f"probe — SNC likely enforced, kept as gateway_snc")

    # ---------------------------------------------------------------
    # Pass 3 — opt-in exhaustive all-ports sweep (issue #321)
    # ---------------------------------------------------------------
    # Default OFF.  Runs AFTER Pass 1/2 so canonical SAP ports are
    # already classified; this pass covers the configurable port
    # range MINUS the ports Pass 1/2 just probed.
    #
    # Separate thread pool + timeout from the canonical pass so a
    # ~65k-port sweep on a hardened WAN target doesn't block the
    # operator for hours on the 3s canonical timeout.
    #
    # Hits are dispatched through ``fingerprint_unknown_port``; SAP-
    # classified hits land in ``result["open_ports"]`` under the
    # matched service label, non-SAP hits collect into the new
    # ``result["extra_tcp_open"]`` list (surfaced as a single INFO
    # finding by _build_nodes_from_fast_scan, not stored per-port).
    if all_ports and not _cancelled():
        already_probed = set(result["open_ports"].keys())
        # Build the port list; shuffle for IDS-friendliness so a
        # firewall's "sequential SYN = port scan" heuristic doesn't
        # trip on us (reported Mac→W74 scanning case on Windows
        # Firewall).
        pass3_ports = _build_all_ports_list(port_range, exclude=already_probed)
        import random
        random.shuffle(pass3_ports)
        total3 = len(pass3_ports)
        result.setdefault("extra_tcp_open", [])

        # Shared state for the progress ticker daemon
        ticker_state = {"done": 0, "total": total3, "hits": 0,
                        "t0": time.time()}
        ticker = threading.Thread(
            target=_progress_ticker,
            args=("Pass 3 (all-ports)", host, ticker_state, cancel_event),
            daemon=True,
        )
        ticker.start()

        lo, hi = port_range
        print(f"[*] {host}: Pass 3 (all-ports): scanning {total3} TCP "
              f"ports in {lo}-{hi} ({all_ports_threads} threads, "
              f"timeout {all_ports_timeout}s per probe) ...")
        t_pass3 = time.time()
        pass3_hits = 0

        def _probe3(args):
            port, _svc, _inst = args
            if _cancelled():
                return None
            if _scan_port(host, port, all_ports_timeout):
                return port
            return None

        with ThreadPoolExecutor(max_workers=all_ports_threads) as ex3:
            futures = [ex3.submit(_probe3, a) for a in pass3_ports]
            for f in as_completed(futures):
                # Inner-loop cancel check — a GUI Stop takes effect in
                # ≤1 all_ports_timeout (default 1s) instead of
                # waiting for the full pool to drain.
                if _cancelled():
                    break
                ticker_state["done"] = ticker_state.get("done", 0) + 1
                port = f.result()
                if port is None:
                    continue
                # Dispatch through the port-range-aware fingerprinter
                svc, extra = fingerprint_unknown_port(
                    host, port, timeout=all_ports_timeout)
                if svc is None:
                    # Non-SAP port — log + remember, but don't store
                    result["extra_tcp_open"].append(port)
                    # Count non-SAP opens in the ticker's "hits" line
                    # too — the operator should see SOMETHING is open,
                    # even if we can't label it SAP.  Follow-up for
                    # issue #321: ticker previously only tracked SAP
                    # hits, making "0 open" misleading when
                    # extra_tcp_open had non-SAP openings.
                    ticker_state["hits"] = (
                        pass3_hits + len(result["extra_tcp_open"]))
                    print(f"[-]   {host}:{port:<6} OPEN (non-SAP; "
                          f"added to extra_tcp_open)")
                    continue
                pass3_hits += 1
                ticker_state["hits"] = (
                    pass3_hits + len(result["extra_tcp_open"]))
                inst = (extra or {}).get("inst", "XX")
                result["open_ports"][port] = {
                    "service": svc,
                    "instance_nr": inst,
                }
                result["has_sap"] = True
                print(f"[+]   {host}:{port:<6} OPEN  ({svc}, inst {inst}) "
                      f"[Pass 3 — non-canonical SAP]")

        ticker_state["done"] = ticker_state["total"]  # stop ticker
        print(f"[*] {host}: Pass 3 done in {time.time() - t_pass3:.1f}s "
              f"— {pass3_hits} SAP port(s) + "
              f"{len(result['extra_tcp_open'])} non-SAP open port(s)")

        # Prominent summary line — the extra_tcp_open list was
        # previously only surfaced as one-off "[-] … OPEN (non-SAP)"
        # lines buried in the Pass-3 progress stream, so operators
        # had to scroll to find them.  Follow-up for issue #321.
        if result["extra_tcp_open"]:
            extras = sorted(set(result["extra_tcp_open"]))
            print(f"[*] {host}: {len(extras)} non-SAP TCP port(s) "
                  f"also open (not classified as SAP service, see "
                  f"extra_tcp_open on the SAP Node): "
                  f"{', '.join(str(p) for p in extras)}")

    return result


def fast_scan_network(targets: list, instance_range: tuple = DEFAULT_INSTANCE_RANGE,
                      timeout: float = DEFAULT_TIMEOUT, threads: int = DEFAULT_THREADS,
                      cancel_event: threading.Event = None,
                      progress_callback=None, skip_alive: bool = False,
                      concurrent_hosts: int = 5, port_timeout: float = 3.0,
                      all_ports: bool = False,
                      port_range: tuple = (1, 65535),
                      all_ports_timeout: float = 1.0,
                      all_ports_threads: int = 64) -> list:
    """Fast scan multiple hosts for SAP systems.

    Three-stage approach for speed:
      1. Alive sweep — parallel ping + TCP probes to eliminate dead hosts (~3s)
      2. Parallel SAP port scan — scan all alive hosts concurrently
      3. Collect results

    Args:
        targets: list of IP addresses
        instance_range: (start, end) instance numbers to scan
        timeout: socket timeout per port
        threads: threads per host for port scanning
        cancel_event: threading.Event to signal cancellation
        progress_callback: callable(scanned, total, host, found_count)

    Returns:
        list of dicts from fast_scan_host() where has_sap=True
    """
    total = len(targets)
    num_ports = (instance_range[1] - instance_range[0] + 1) * len(FAST_SCAN_PORT_PATTERNS)

    print(f"[*] === PHASE 1: Fast Port Scan ===")
    print(f"[*] Targets: {total} hosts")
    print(f"[*] Ports per host: {num_ports} "
          f"(instances {instance_range[0]:02d}-{instance_range[1]:02d}, "
          f"dispatcher 32XX)")
    print(f"[*] Timeout: {timeout}s, Threads: {threads}")
    if all_ports:
        lo, hi = port_range
        print(f"[*] === ALL-PORTS SCAN ENABLED (issue #321) ===")
        print(f"[*] Port range {lo}-{hi} ({hi - lo + 1} ports/host)")
        print(f"[*] Per-host threads {all_ports_threads}, "
              f"timeout {all_ports_timeout}s per probe")
        # Fast-LAN reality is ~60-90s/host; worst-case all-filter is
        # (hi-lo+1) / threads * timeout.  Give operator the math.
        eta_worst = ((hi - lo + 1) / max(all_ports_threads, 1)
                      * all_ports_timeout)
        print(f"[*] ETA ~{int(eta_worst // 60)}m/host worst case "
              f"(all-filter); ~1-2 min/host on a fast LAN")
        print(f"[*] Pass 3 runs AFTER canonical Pass 1 + 2")

    scan_start = time.time()

    # --- Stage 1: Alive sweep (skip for small target lists or if disabled) ---
    # Use threshold of 10+ targets: for small lists the full port scan is
    # fast enough, and alive sweep can miss hosts whose SAP instance ports
    # (e.g. 3210/3310 for instance 10) don't overlap the probe port list.
    if not skip_alive and total > 10:
        print(f"")
        alive_hosts = alive_sweep(targets, threads=min(total, 100),
                                  cancel_event=cancel_event)
        if cancel_event and cancel_event.is_set():
            return []
        if not alive_hosts:
            print(f"[*] No alive hosts found in {total} targets")
            return []
        skipped = total - len(alive_hosts)
        if skipped > 0:
            print(f"[*] Skipping {skipped} unreachable hosts")
        print(f"")
    else:
        alive_hosts = list(targets)

    # --- Stage 2: Parallel host scan ---
    # Scan multiple hosts concurrently (controlled by concurrent_hosts).
    # Each host still gets its own thread pool for port scanning so that
    # per-host parallelism stays high.  With concurrent_hosts=5 a /24
    # with 15 alive hosts completes in ~24s instead of ~120s.
    found = []
    found_lock = threading.Lock()
    host_count = len(alive_hosts)
    port_threads = min(threads, 20)
    port_timeout = min(timeout, port_timeout)
    completed = [0]
    completed_lock = threading.Lock()

    # Auto-scale concurrency: for small target lists, limit parallel hosts
    # to avoid overwhelming the network with too many simultaneous connections
    max_parallel = max(concurrent_hosts, 1)
    if host_count <= 10:
        max_parallel = min(max_parallel, 2)
    # All-ports mode auto-drops concurrent_hosts from the default 5 to
    # 1 — a /24 × 5-concurrent × 64-per-host would exhaust the client's
    # ephemeral-port pool AND flat-line any IDS between us and the
    # target.  Sequential hosts also keep the SOC footprint linear
    # instead of five-overlapping-SYN-floods.  Operators can re-raise
    # by explicitly overriding concurrent_hosts in the config.
    if all_ports and concurrent_hosts == 5:   # default sentinel
        max_parallel = 1
        print(f"[*] All-ports mode: concurrent_hosts auto-dropped "
              f"5 → 1 for IDS-friendliness (override with explicit "
              f"--concurrent-hosts N)")
    # Single-target port scan: firing 20 concurrent connect_ex against the
    # same host burns through the client's ephemeral-port pool and trips
    # kernel-level SYN rate-limiting on macOS (BSD net stack).  Operator
    # reported ALL 331 probes returning "no open" against a host whose
    # port 3340 was open (verified live with `nc -w 3 -zv`).  Dropping
    # to 8 threads keeps kernel-side back-pressure below the rate-limit
    # threshold without meaningfully slowing a single-host scan (300
    # ports @ 8 threads @ ~50 ms per open port ≈ 2 seconds real).
    if host_count == 1:
        port_threads = min(port_threads, 8)
    print(f"[*] SAP port scanning {host_count} alive hosts "
          f"({max_parallel} concurrent, {port_threads} threads/host, "
          f"port timeout={port_timeout}s) ...")

    def _scan_one(idx, host):
        if cancel_event and cancel_event.is_set():
            return
        print(f"[*]   [{idx+1}/{host_count}] Scanning {host} ...")
        r = fast_scan_host(host, instance_range, port_timeout, port_threads,
                           cancel_event, skip_quick_check=(host_count <= 10),
                           all_ports=all_ports, port_range=port_range,
                           all_ports_timeout=all_ports_timeout,
                           all_ports_threads=all_ports_threads)
        if cancel_event and cancel_event.is_set():
            return
        with completed_lock:
            completed[0] += 1
            nr = completed[0]
        elapsed = time.time() - scan_start

        if r["has_sap"]:
            services = {}
            for p, info in r["open_ports"].items():
                svc = info["service"]
                inst = info["instance_nr"]
                services.setdefault(svc, []).append(f"{p} (inst {inst})")
            svc_str = "; ".join(
                f"{s}: {', '.join(ps)}" for s, ps in sorted(services.items())
            )
            with found_lock:
                found.append(r)
            print(f"[+] [{nr}/{host_count}] {host} — SAP found: "
                  f"{svc_str}  ({elapsed:.1f}s)")
        else:
            print(f"[*] [{nr}/{host_count}] {host} — no SAP  "
                  f"({elapsed:.1f}s)")

        if progress_callback:
            with found_lock:
                fc = len(found)
            progress_callback(nr, host_count, host, fc)

    with ThreadPoolExecutor(max_workers=max_parallel) as executor:
        futures = [executor.submit(_scan_one, i, h)
                   for i, h in enumerate(alive_hosts)]
        for f in as_completed(futures):
            if cancel_event and cancel_event.is_set():
                break
            f.result()
        # executor.__exit__ waits for running threads; workers check cancel
        # so they finish within one socket timeout (~2s)

    if cancel_event and cancel_event.is_set():
        print(f"[!] Port scan cancelled")
        return found

    # Print found details
    if found:
        print(f"")
        for r in found:
            host = r["host"]
            services = {}
            for p, info in r["open_ports"].items():
                svc = info["service"]
                inst = info["instance_nr"]
                services.setdefault(svc, []).append(f"{p} (inst {inst})")
            print(f"[+] {host}:")
            for svc, port_list in sorted(services.items()):
                print(f"      {svc}: {', '.join(port_list)}")

    elapsed = time.time() - scan_start
    print(f"")
    print(f"[+] Port scan complete in {elapsed:.1f}s: "
          f"{len(found)} SAP hosts found out of {total} targets "
          f"({host_count} alive)")
    return found


def _record_instance_port(node, inst_nr, port, label, host="") -> None:
    """Find-or-create the ``InstanceInfo`` for ``inst_nr`` on ``node`` and
    record ``port -> label`` in its ports map so the sidebar's Open-Ports
    display surfaces it.  ``setdefault`` semantics — never clobber an
    existing service label.  Non-fatal on error (a finding still fires;
    only the port chip is missed).

    Single-sources the find-or-create block that
    ``check_ms_info_disclosure`` introduced (issue #48) so the MS /
    CVE-2026-58240 checks can surface confirmed-open MS/ASCS ports too
    (issue #141) instead of leaving them only in node-level scalars.
    """
    try:
        inst_str = (f"{int(inst_nr):02d}" if str(inst_nr).isdigit()
                    else str(inst_nr))
        matched = None
        for inst in node.instances:
            if getattr(inst, "instance_nr", "") == inst_str:
                matched = inst
                break
        if matched is None:
            # Issue #92 — don't re-create an operator-suppressed instance
            # just because a port probe re-confirmed its MS/ASCS port.
            if getattr(node, "is_instance_suppressed", None) and \
                    node.is_instance_suppressed(inst_str):
                return
            matched = InstanceInfo(instance_nr=inst_str,
                                   ip=(host or node.ip or ""), ports={})
            node.instances.append(matched)
        if matched.ports is None:
            matched.ports = {}
        matched.ports.setdefault(int(port), label)
    except Exception as _e:
        print(f"[!] {node.sid}: could not attach port {port} to instance "
              f"{inst_nr}: {type(_e).__name__}: {_e}")


def _ms_port_label(port):
    """Return (inst_nr_str, label) for a message-server port — ``sapms`` for
    the external 36NN, ``ms_internal`` for the internal 39NN — or ``None``
    when ``port`` isn't an MS port.  Mirrors the fast-scan labels."""
    p = int(port)
    if 3600 <= p <= 3699:
        return (f"{p - 3600:02d}", "sapms")
    if 3900 <= p <= 3999:
        return (f"{p - 3900:02d}", "ms_internal")
    return None


# ---------------------------------------------------------------------------
# MS betrusted ACL check (CVE-2020-6207)
# ---------------------------------------------------------------------------

def check_ms_betrusted(node: SAPNode, timeout: float = 8.0) -> bool:
    """Check all MS internal ports on a node for CVE-2020-6207 (betrusted).

    Probes each known instance's MS internal port (39NN).  Updates:
      node.ms_port          — first open MS port found
      node.ms_vulnerable    — True if MS accepts unauthenticated login
      node.ms_acl_protected — True if port reachable but ACL blocks our IP

    Returns True if any MS port was found (open OR ACL-protected).
    """
    try:
        from sap_ms_betrusted import sapmap_check_ms
    except ImportError:
        logger.warning("sap_ms_betrusted not available — skipping MS check")
        return False

    host = node.ip or node.hostname
    if not host:
        return False

    # Collect all candidate instance numbers from known ports
    candidate_instances = set()
    for inst in node.instances:
        try:
            candidate_instances.add(int(inst.instance_nr))
        except (ValueError, TypeError):
            pass
        for port in inst.ports:
            try:
                p = int(port)
                # Gateway 33XX → instance XX; dispatcher 32XX → instance XX
                if 3300 <= p <= 3399:
                    candidate_instances.add(p - 3300)
                elif 3200 <= p <= 3299:
                    candidate_instances.add(p - 3200)
                elif 3900 <= p <= 3999:
                    candidate_instances.add(p - 3900)
            except (ValueError, TypeError):
                pass

    # If nothing known yet, probe common instances
    if not candidate_instances:
        candidate_instances = {0, 1, 2}

    found_any = False
    for inst_nr in sorted(candidate_instances):
        try:
            import sapmap_stop
            if sapmap_stop.is_stop_requested():
                return found_any
        except ImportError:
            pass
        result = sapmap_check_ms(host, inst_nr, timeout)
        ms_p = result["port"]

        if result["accessible"]:
            found_any = True
            node.ms_port = ms_p
            node.ms_vulnerable    = result["vulnerable"]
            node.ms_acl_protected = result.get("acl_protected", False)
            node.ms_secure_comms_required = result.get(
                "secure_comms_required", False)

            # Issue #141: surface a GENUINELY-open internal MS port (39NN) in
            # Open Ports — a parsed MS reply (vulnerable / ACL-denied) or a
            # TLS/SystemPKI handshake, NOT a bare TCP accept (accessible-only).
            if (result.get("acl_protected")
                    or result.get("secure_comms_required")):
                _record_instance_port(node, inst_nr, ms_p, "ms_internal",
                                      host=host)

            if result["vulnerable"]:
                logger.info(f"{node.sid}: MS port {ms_p} VULNERABLE (CVE-2020-6207) "
                            f"— no ACL, betrusted attack possible")
                emit_finding(
                    "HIGH", node.sid,
                    f"MS port {ms_p} accepts unauthenticated login — "
                    f"10KBLAZE betrusted attack path open",
                    cve="CVE-2020-6207",
                    attack_capability="exploit.ms_betrusted",
                    # The richer CRITICAL node Finding is appended below —
                    # don't also auto-mirror this HIGH bus event (issue #151).
                    persist_node=False,
                )
                node.findings.append(Finding(
                    name="MS Internal Port Without ACL (CVE-2020-6207)",
                    severity=Severity.CRITICAL,
                    attack_techniques=_attack_for("exploit.ms_betrusted"),
                    description=(
                        "SAP Message Server internal port is accessible without "
                        "authentication (no access control list configured). "
                        "An attacker can register a fake dispatcher and inject their "
                        "IP into the SAP Gateway's trusted host list (10KBLAZE betrusted), "
                        "enabling unauthenticated OS command execution via SAPXPG."
                    ),
                    remediation=(
                        "1. Firewall port 39NN to allow only SAP hosts. "
                        "2. Configure ms/acl_info and ms/server_ip_check in DEFAULT.PFL. "
                        "3. Apply SAP Security Note 2821575."
                    ),
                    detail=f"Port {ms_p} open; MS name: {result.get('ms_name', '')}",
                ))
                node.has_critical_finding = True
                break  # found a vulnerable MS — no need to probe more
            elif result.get("secure_comms_required"):
                # kloris/SAPMAP#41 — MS port speaks TLS/SystemPKI.
                # Plaintext MS_LOGIN_2 is impossible from any source
                # without a SystemPKI client cert.  This is a strong
                # compensating control (better than the ms/acl_info
                # list, which is IP-based), but does NOT remove the
                # underlying kernel vuln — if secure_communication is
                # later disabled, the exploit surface reopens.
                print(f"[+] {node.sid}: MS port {ms_p} requires TLS / "
                      f"SystemPKI (system/secure_communication = "
                      f"ON) — betrusted attack CLOSED via this "
                      f"port.  SAPMAP does not currently hold a SystemPKI client certificate signed by the target's CA, so it cannot present one during the TLS handshake, so we "
                      f"cannot exercise the write path even if the "
                      f"kernel is unpatched.  This is a robust "
                      f"compensating control.")
                logger.info(f"{node.sid}: MS port {ms_p} TLS-only "
                             f"(system/secure_communication = ON)")
                if not any("TLS" in getattr(f, "name", "")
                            for f in node.findings):
                    node.findings.append(Finding(
                        name="MS Internal Port Requires TLS / SystemPKI (secure_communication)",
                        severity=Severity.INFO,
                        attack_techniques=_attack_for("recon.fast_scan"),
                        description=(
                            "SAP Message Server internal port speaks "
                            "TLS with the SAP SystemPKI client "
                            "certificate — plaintext MS_LOGIN_2 is "
                            "silently refused.  This is the "
                            "hardening enabled by "
                            "`system/secure_communication = ON` (or "
                            "the MS-specific `ms/enforce_secure_"
                            "communication`).  10KBLAZE betrusted (SAP "
                            "Note 2890213) and CVE-2026-58240 ASCS_GW rogue "
                            "registration are both BLOCKED at the "
                            "wire layer while this is on.  The "
                            "underlying kernel vulnerabilities may "
                            "still be present — treat the parameter "
                            "as defence in depth, not a "
                            "replacement for the patches."),
                        remediation=(
                            "Keep system/secure_communication = ON "
                            "and manage the SystemPKI cert lifecycle. "
                            "Continue to apply MS-related kernel "
                            "notes so the exploit surface stays "
                            "closed if the parameter is ever "
                            "toggled off."),
                        detail=f"Port {ms_p} reachable; TLS "
                                f"handshake succeeded / cert "
                                f"required — no plaintext MS.",
                    ))
                break
            elif result["acl_protected"]:
                logger.info(f"{node.sid}: MS port {ms_p} accessible but ACL-protected "
                            f"(errorno={result.get('errorno', '?')})")
                # Only add finding if not already present
                if not any(f.name == "MS Internal Port Exposed" for f in node.findings):
                    node.findings.append(Finding(
                        name="MS Internal Port Exposed (ACL Active)",
                        severity=Severity.MEDIUM,
                        attack_techniques=_attack_for("recon.fast_scan"),
                        description=(
                            "SAP Message Server internal port is reachable from the network "
                            "but has an ACL configured that blocks unauthenticated login. "
                            "The port itself should not be accessible from outside the SAP landscape."
                        ),
                        remediation="Firewall port 39NN to SAP hosts only.",
                        detail=f"Port {ms_p} reachable; ACL blocks login from this IP",
                    ))
                break

    return found_any


# ---------------------------------------------------------------------------
# MS text/dump info disclosure (issue #48; SAP Notes 1421005 / 2696233)
# ---------------------------------------------------------------------------

def check_ms_info_disclosure(node: SAPNode, timeout: float = 5.0,
                              loot_dir: str = "") -> bool:
    """Probe the Message Server HTTP endpoint for the text/dump info leak.

    The MS HTTP port (81NN — 8100 + instance number) exposes
    ``/msgserver/text/dump?<section>=1`` to any unauthenticated HTTP
    client when the ACL is at its default (unset).  Sections 3 and 8
    leak the full ms/* profile parameter table plus the kernel build
    identity (release, patch level, git commit hash).  The leak feeds
    downstream attacks — patch-status cross-references land here,
    log-file paths land here, HTTP handler ACLs land here.

    Updates:
      node.ms_info_leak['checked']           — probe attempted
      node.ms_info_leak['vulnerable']        — dump returned MS_DUMP_*
      node.ms_info_leak['http_port']         — MS HTTP port probed
      node.ms_info_leak['sid'/'instance'/…]  — identity fields
      node.ms_info_leak['params_count']      — number of ms/* params leaked
      node.ms_info_leak['params_loot_path']  — path of raw params dump
      node.ms_info_leak['kernel_loot_path']  — path of raw kernel dump
      node.ms_info_leak['evidence']          — short verdict string
      node.ms_info_leak['error']             — non-empty when probe failed

    Returns True when the dump was disclosed.
    """
    try:
        from sap_ms_info_disclosure import probe_ms_info
    except ImportError:
        logger.warning("sap_ms_info_disclosure not available — skipping")
        return False

    host = node.ip or node.hostname
    if not host:
        return False

    # Discover candidate MS HTTP ports.  Prefer any port already tagged
    # ``ms_http`` / ``msghttp`` in the scan results; fall back to
    # 8100+inst_nr for every known instance.  Sweep in the order they
    # appear so operator-recorded instances take priority.
    candidates = _ms_http_candidates(node)

    if not candidates:
        node.ms_info_leak = {
            "checked": True, "vulnerable": False, "http_port": 0,
            "evidence": "no_ms_http_candidate",
            "error": "no MS HTTP port on record and no instance "
                     "number to derive one from",
        }
        return False

    print(f"[*] {node.sid}: MS info-disclosure — probing "
          f"{len(candidates)} MS HTTP port(s): "
          f"{[p for p, _ in candidates]}")

    # Harvest the SNC partner name from the same MS (text/logon access-point
    # list).  This is independent of the text/dump ACL below — text/logon is
    # frequently readable even where text/dump is locked down — so run it
    # first and unconditionally (issue #167).
    try:
        harvest_ms_snc_name(node, candidates, timeout=timeout,
                            saprouter=(node.saprouter or ""))
    except Exception as _e:
        print(f"[!] {node.sid}: SNC-name harvest skipped: {_e}")

    # Try each candidate; first one that leaks wins.  Track the LAST
    # error so we can surface something useful when none work.
    hit = None
    last_error = ""
    for port, inst_nr in candidates:
        try:
            import sapmap_stop
            if sapmap_stop.is_stop_requested():
                return False
        except ImportError:
            pass
        result = probe_ms_info(host, inst_nr=inst_nr, http_port=port,
                                 timeout=timeout,
                                 saprouter=(node.saprouter or ""))
        if result.get("vulnerable"):
            hit = (port, inst_nr, result)
            break
        err = result.get("error") or "no data disclosed"
        print(f"[*] {node.sid}:   {host}:{port} — {err}")
        last_error = err

    if hit is None:
        node.ms_info_leak = {
            "checked": True, "vulnerable": False, "http_port": 0,
            "evidence": "no_dump_disclosed",
            "error": last_error,
        }
        return False

    port, inst_nr, result = hit
    ident = result.get("identity") or {}
    sections = result.get("sections") or {}
    params = sections.get("params") or {}
    kernel = sections.get("kernel_build") or {}
    params_count = len(params.get("ms_params") or [])

    # Write both dumps to loot verbatim.  The raw text is what an
    # engagement report / a triage engineer / a customer-side auditor
    # actually wants — the parsed identity dict is just the summary.
    params_loot = ""
    kernel_loot = ""
    try:
        if not loot_dir:
            from sapmap_state import ensure_loot_dir
            loot_dir = ensure_loot_dir("msinfo")
        stem = f"{node.sid}_{host.replace(':', '_')}_{inst_nr:02d}"
        if params.get("raw_text"):
            p = os.path.join(loot_dir, f"{stem}_msparams.txt")
            with open(p, "w", encoding="utf-8") as f:
                f.write(params["raw_text"])
            params_loot = p
        if kernel.get("raw_text"):
            p = os.path.join(loot_dir, f"{stem}_kernelbuild.txt")
            with open(p, "w", encoding="utf-8") as f:
                f.write(kernel["raw_text"])
            kernel_loot = p
    except Exception as _e:
        print(f"[!] {node.sid}: MS info-disclosure — loot write "
              f"failed: {_e}.  Findings still emitted; the raw dumps "
              f"just aren't persisted.")

    # Record the MS HTTP port on the node's own instance list so the
    # sidebar's Open-Ports display picks it up.  A successful dump
    # response proves the port is reachable, and the operator wants to
    # see it in the port breakdown alongside dispatcher / gateway.
    _record_instance_port(node, inst_nr, port, "msghttp", host=host)

    node.ms_info_leak = {
        "checked":          True,
        "vulnerable":       True,
        "http_port":        port,
        "sid":              ident.get("sid", ""),
        "instance":         ident.get("instance", ""),
        "host":             ident.get("host", ""),
        "ip":               ident.get("ip", ""),
        "kernel_rel":       ident.get("kernel_rel", ""),
        "patch_level":      ident.get("patch_level", ""),
        "git_hash":         ident.get("git_hash", ""),
        "git_vers":         ident.get("git_vers", ""),
        "build_time":       ident.get("build_time", ""),
        "ms_port_ext":      ident.get("ms_port_ext", ""),
        "ms_port_int":      ident.get("ms_port_int", ""),
        "system_type":      ident.get("system_type", ""),
        "params_count":     params_count,
        "params_loot_path": params_loot,
        "kernel_loot_path": kernel_loot,
        "evidence":         "ms_dump_disclosed",
        "error":            "",
    }

    # Emit the finding.  HIGH severity — the leak isn't RCE by itself
    # but it feeds every SAP-kernel CVE cross-reference an attacker
    # would ever want, hands out log-file paths for follow-up file-
    # write bugs, and exposes the ACL config that would otherwise
    # need SM19/SM20 to inspect.  SAP Notes 1421005 and 2696233 are
    # the canonical remediation refs.
    dump_url = f"http://{host}:{port}/msgserver/text/dump?3=1"
    summary_bits = []
    if ident.get("sid"):
        summary_bits.append(f"SID={ident['sid']}")
    if ident.get("instance"):
        summary_bits.append(f"inst={ident['instance']}")
    if ident.get("kernel_rel") and ident.get("patch_level"):
        summary_bits.append(f"kernel {ident['kernel_rel']} "
                              f"PL{ident['patch_level']}")
    if ident.get("git_hash"):
        summary_bits.append(f"git={ident['git_hash'][:12]}")
    summary = "; ".join(summary_bits) if summary_bits else "no identity"

    print(f"[!] {node.sid}: MS info-disclosure VULNERABLE — "
          f"{host}:{port} leaks MS_DUMP_PARAMS ({params_count} ms/* "
          f"params) + MS_DUMP_RELEASE ({summary})")
    if params_loot:
        print(f"    params dump  → {params_loot}")
    if kernel_loot:
        print(f"    kernel dump  → {kernel_loot}")

    try:
        emit_finding(
            "HIGH", node.sid,
            f"Message Server HTTP text/dump endpoint discloses "
            f"internal state pre-auth on {host}:{port}.  "
            f"{params_count} ms/* profile parameters and full kernel "
            f"build identity ({summary}) returned to any unauthenticated "
            f"HTTP client.  Fix: set ms/acl_info and ms/HTTP/acl_info "
            f"(SAP Notes 1421005 / 2696233).  Reproduce with "
            f"`curl {dump_url}`.",
            cve="Info Disclosure / MS ACL missing (Notes 1421005 / 2696233)",
            ref="ms.info_disclosure.text_dump",
            attack_capability="recon.ms_info_disclosure",
            # The node Finding is appended below — don't also auto-mirror this
            # bus event (issue #151).
            persist_node=False,
        )
        node.findings.append(Finding(
            name="Message Server HTTP text/dump Info Disclosure (CVE-2026-120179)",
            severity=Severity.HIGH,
            attack_techniques=_attack_for("recon.ms_info_disclosure"),
            description=(
                "The SAP Message Server HTTP port (81NN by default) "
                "exposes /msgserver/text/dump?<section>=1 to any "
                "unauthenticated HTTP client when the Message Server "
                "ACL configuration is not enforced.  Sections 3 "
                "(MS_DUMP_PARAMS) and 8 (MS_DUMP_RELEASE) return the "
                "entire ms/* profile parameter list, log-file paths, "
                "ACL settings, server identity, and the precise kernel "
                "release + patch level + Git commit hash.  The leak "
                "is a strong recon primitive: it hands an attacker "
                "the exact CVE cross-reference they need, spells out "
                "where log files live for follow-up file-write bugs, "
                "and reveals ACL enforcement gaps without needing "
                "SM19/SM20 access."),
            remediation=(
                "Enforce the MS ACLs.  Set ms/acl_info to a restrictive "
                "file (SAP Note 1421005) AND ms/HTTP/acl_info for the "
                "HTTP path (SAP Note 2696233).  After the change, both "
                "/msgserver/text/dump and /msgserver/text/logon return "
                "HTTP 403 with an empty body to unauthorised sources.  "
                "Network-layer defence-in-depth: firewall MS ports "
                "(36NN, 39NN, 81NN) to the trusted admin subnet."),
            detail=(f"Endpoint: {dump_url}; "
                     f"{params_count} ms/* params leaked; "
                     f"identity: {summary}"),
        ))
        node.has_critical_finding = True
    except Exception:
        pass

    return True


# ---------------------------------------------------------------------------
# CVE-2026-58240 — MS ASCS_GW rogue registration (SAP Note 3759472)
# ---------------------------------------------------------------------------

def check_cve_2026_58240(node: SAPNode, timeout: float = 6.0) -> bool:
    """Probe the MS internal port for the MS_ASCS_GW opcode family.

    Runs the read-only check from `sap_cve_2026_58240` — anonymous
    MS_LOGIN_2 followed by opcodes 82/83.  The opcodes only exist in
    the 9.x kernel line; pre-9.x kernels return a short echo reply
    with err=1 and `verdict="opcode_absent"`.

    Updates:
      node.cve_2026_58240_checked         — set True after any probe attempt
      node.cve_2026_58240_vulnerable      — True on `verdict=opcode_recognised`
      node.cve_2026_58240_ms_port         — port that answered
      node.cve_2026_58240_ascs_identity   — leaked `<host>_<SID>_<inst>` on 9.x
      node.cve_2026_58240_evidence        — verdict string

    Returns True when we produced a signal (either verdict).
    """
    try:
        from sap_cve_2026_58240 import check_ascs_gw_registration
    except ImportError:
        logger.warning("sap_cve_2026_58240 not available — skipping")
        return False

    host = node.ip or node.hostname
    if not host:
        return False

    # Only meaningful on ABAP / dual-stack nodes.  Pure Java has no MS
    # protocol at all; pure HANA / SAProuter obviously not either.
    stype = (node.system_type or "").upper()
    if stype and "ABAP" not in stype and "DUAL" not in stype:
        return False

    # Enumerate candidate MS ports.
    # The CVE-2026-58240 write path can go through EITHER the internal
    # MS port 39XX OR the external sapms<SID> port 36XX (verified in
    # the RedRays PoC which targeted 3602).  We probe both families
    # for every known instance + a small sweep of adjacent instance
    # numbers so we don't miss ASCS instances that Pass 1 hadn't
    # fingerprinted (typical shape: dispatcher on inst 00 + ASCS on
    # inst 01, both bind their own MS pair).
    candidate_ports: set[int] = set()
    for inst in node.instances:
        for port in inst.ports:
            try:
                p = int(port)
                if 3900 <= p <= 3999 or 3600 <= p <= 3699:
                    candidate_ports.add(p)
            except (ValueError, TypeError):
                pass
        try:
            inst_nr = int(inst.instance_nr)
            # Both external (36XX) and internal (39XX) MS for this
            # instance AND the next one — ASCS is typically instance
            # (dispatcher_nr + 1); on A4H docker it's exactly that.
            for offset in (0, 1):
                candidate_ports.add(3600 + inst_nr + offset)
                candidate_ports.add(3900 + inst_nr + offset)
        except (ValueError, TypeError):
            pass
    if not candidate_ports:
        # Bare hosts we know nothing about — sweep instances 00-02 for
        # both the external and internal MS ports.  Six probes total,
        # ~6s worst case at the default timeout.
        candidate_ports = {3600, 3601, 3602, 3900, 3901, 3902}

    node.cve_2026_58240_checked = True
    _verdicts_seen = {}      # port → verdict, for the summary log line
    _identity_seen = ""
    print(f"[*] {node.sid}: CVE-2026-58240 — probing "
          f"{len(candidate_ports)} MS port(s): "
          f"{sorted(candidate_ports)}")
    for ms_port in sorted(candidate_ports):
        try:
            import sapmap_stop
            if sapmap_stop.is_stop_requested():
                return False
        except ImportError:
            pass
        result = check_ascs_gw_registration(host, ms_port, timeout=timeout)
        verdict = result.get("verdict", "")
        _verdicts_seen[ms_port] = verdict
        r82_len = result.get("opcode_82_reply_len", 0)
        r83_len = result.get("opcode_83_reply_len", 0)
        ident   = result.get("ascs_identity", "")
        # One log line per port so the operator can see the probe pattern
        # instead of a single opaque "not exposed".  Format matches other
        # per-port debug lines the scanner emits.
        #
        # `identity_cached` marker: A4H MS server keeps per-source-IP
        # client state.  The identity leak only fires on the FIRST
        # probe from a given source IP.  Follow-up probes see the
        # cached-client short reply (151 B header+opcode+ACCESS_DENIED
        # marker, no ADMIN dump).  The probe now sends IFLAG_LOGOUT
        # before closing, which usually clears the cache — but if the
        # server hasn't processed the LOGOUT yet, the very next check
        # can still land in cached-state territory.  Note the fact
        # explicitly rather than confusing the operator with "(no
        # identity in reply)".
        _ident_note = ""
        if ident:
            _ident_note = f" leaked_identity={ident!r}"
        elif verdict == "opcode_recognised":
            _ident_note = (" leaked_identity=(cached — server has our "
                            "source IP in its client cache; try again "
                            "in ~60s if you need a fresh dump)")
        print(f"[*] {node.sid}:   {host}:{ms_port} → verdict={verdict}"
              f" reply_len(82/83)={r82_len}/{r83_len}"
              f"{_ident_note}"
              + (f" err={result['error']}" if result.get("error") else ""))
        # Kernel-version guard: the ASCS_GW opcode family was introduced
        # with the 9.x kernel line.  On pre-9.x kernels (7.x / 8.x) the
        # numeric opcode 0x53 sometimes overlaps with a completely
        # different, benign MS opcode (server list, etc.) that returns
        # a long reply and trips the payload-size heuristic in
        # sap_cve_2026_58240.check_ascs_gw_registration.  When we know
        # the kernel is pre-9.x, downgrade the verdict so no MEDIUM
        # finding is emitted and the register menu stays disabled.
        # Only opcode 82 is the actual CVE-2026-58240 write primitive;
        # a matching 82 stub echo on pre-9.x confirms the kernel doesn't
        # implement the opcode at all.
        kernel_str = str(getattr(node, "kernel", "") or "").strip()
        try:
            _k_major = int(kernel_str.split(".")[0]) if kernel_str else 0
        except (ValueError, TypeError):
            _k_major = 0
        if verdict == "opcode_recognised" and 0 < _k_major < 900:
            print(f"[*] {node.sid}:   kernel {kernel_str} is pre-9.x — "
                  f"CVE-2026-58240 opcode family didn't exist yet, "
                  f"downgrading verdict from opcode_recognised to "
                  f"opcode_out_of_scope (opcode 82 stub={r82_len}B, "
                  f"opcode 83 payload likely overlaps a different "
                  f"benign MS opcode on this kernel line)")
            verdict = "opcode_out_of_scope"
            _verdicts_seen[ms_port] = verdict
            # Also clear any identity leak we may have parsed — it
            # can't be a real ASCS identity on a pre-9.x server.
            ident = ""
            _ident_note = ""

        # Retain the strongest signal we've seen across ports so a
        # later no_ms_reply doesn't overwrite an earlier
        # opcode_recognised evidence.  Precedence:
        #   opcode_recognised > login_denied > opcode_absent >
        #   opcode_out_of_scope > no_ms_reply > unreachable
        _rank = {"opcode_recognised": 5, "login_denied": 4,
                  "opcode_absent": 3, "opcode_out_of_scope": 2,
                  "no_ms_reply": 2, "unreachable": 1}
        if (_rank.get(verdict, 0)
                > _rank.get(node.cve_2026_58240_evidence, 0)):
            node.cve_2026_58240_evidence = verdict
        if ident and not _identity_seen:
            _identity_seen = ident

        if verdict == "opcode_recognised":
            # Opcode family exists → kernel is in the 9.x line, i.e. IN
            # SCOPE for CVE-2026-58240.  Whether the *write path* is
            # blocked by the patch is unknowable from the read-only
            # probe alone — a patched server (A4H PL100) and an
            # unpatched server both accept opcode 82 and both leak the
            # ASCS identity on the first probe.  The definitive signal
            # is `broadcast_seen=True` on register, which only the
            # destructive write step can produce.  So the check phase
            # records "opcodes present" and leaves node.vulnerable to
            # the register handler.
            node.cve_2026_58240_ms_port = ms_port
            node.cve_2026_58240_ascs_identity = ident
            # Issue #141: this opcode branch returns early (below), so record
            # the confirmed-open MS port here before we leave the function.
            _ms = _ms_port_label(ms_port)
            if _ms:
                _record_instance_port(node, _ms[0], ms_port, _ms[1], host=host)
            leaked = ident or "(no identity in reply)"
            print(f"[!] {node.sid}: MS port {ms_port} — ASCS_GW opcode "
                  f"family PRESENT; leaked identity: {leaked}. "
                  f"Kernel is in the CVE-2026-58240 fix window — "
                  f"patched-vs-unpatched requires the register step "
                  f"to distinguish.")
            logger.info(f"{node.sid}: MS port {ms_port} — ASCS_GW opcode "
                        f"family present; leaked identity: {leaked}")
            emit_finding(
                "MEDIUM", node.sid,
                f"MS port {ms_port} recognises the ASCS_GW opcode "
                f"family (opcodes 82/83) pre-auth — kernel is in "
                f"the CVE-2026-58240 fix window (9.x series).  "
                f"Leaked ASCS identity: {leaked}.  Patched vs "
                f"unpatched cannot be determined from the read-only "
                f"probe — use the register menu action to confirm.  "
                f"On patched kernels (9.16 PL100 / 9.18 PL032 / "
                f"9.19 PL017 / 9.20 PL007) the server processes "
                f"the packet but does NOT broadcast the "
                f"registration; on unpatched kernels the broadcast "
                f"fires and every AS trusts the attacker.",
                cve="CVE-2026-58240",
                attack_capability="exploit.ms_ascs_gw_rogue",
            )
            node.findings.append(Finding(
                name="MS ASCS_GW Opcode Family Present (CVE-2026-58240)",
                severity=Severity.MEDIUM,
                attack_techniques=_attack_for("exploit.ms_ascs_gw_rogue"),
                description=(
                    "The SAP Message Server internal port recognises "
                    "the ASCS_GW opcode family (0x52 MS_ASCS_GW_LOGON, "
                    "0x53 MS_ASCS_GW_STATUS) pre-authentication, and "
                    "leaks the local ASCS identity to any client that "
                    "issues the first probe.  On kernels below the "
                    "fix level (9.16 PL100 / 9.18 PL032 / 9.19 PL017 "
                    "/ 9.20 PL007), an attacker can additionally "
                    "register a rogue ASCS gateway component and "
                    "pollute the trust list of every subscribed "
                    "application server (CVSS 9.8, SAP Note 3759472). "
                    "This read-only probe cannot distinguish patched "
                    "from unpatched without exercising the write "
                    "path.  Run the 'Register rogue ASCS gateway' "
                    "menu action on an authorised target to observe "
                    "the broadcast (unpatched) or its absence "
                    "(patched) and let SAPMAP upgrade or clear this "
                    "finding accordingly."
                ),
                remediation=(
                    "Apply SAP Security Note 3759472.  Fixed kernel "
                    "patch levels: 9.16 PL100, 9.18 PL032, 9.19 "
                    "PL017, 9.20 PL007.  No workaround."
                ),
                detail=f"Verdict: {verdict}; leaked identity: {leaked}",
            ))
            return True

        if verdict in ("opcode_absent",):
            logger.debug(f"{node.sid}: MS port {ms_port} — "
                          f"opcode 82/83 absent (kernel pre-9.x)")
            # keep scanning other ports — a multi-instance host might
            # answer differently on different ports.
            continue

    # No port yielded opcode_recognised.  Summarise so the operator can
    # tell an ACL-hardened MS ("no_ms_reply" everywhere → probably fine,
    # port filtered) apart from a pre-9.x kernel ("opcode_absent" → not
    # in scope) apart from an unreachable target.
    if not node.cve_2026_58240_vulnerable:
        _by_verdict: dict[str, list] = {}
        for _p, _v in _verdicts_seen.items():
            _by_verdict.setdefault(_v, []).append(_p)
        _summary = ", ".join(
            f"{v}: {sorted(ps)}" for v, ps in sorted(_by_verdict.items()))
        _hint = {
            "no_ms_reply":  ("MS silently drops our LOGIN_2 — port has "
                              "an ACL or is the external sapms<SID> "
                              "filter, not the internal MS.  Try the "
                              "true internal port 39NN (usually "
                              "3900+instance_nr) reachable from a "
                              "trusted host."),
            "opcode_absent": ("kernel is pre-9.x — the ASCS_GW opcode "
                              "family (0x52 / 0x53) was introduced in "
                              "the 9.x kernel line, so this system is "
                              "not affected by CVE-2026-58240."),
            "login_denied":  ("MS accepts TCP but the MS_LOGIN_2 "
                              "handshake errored — likely an ACL "
                              "rejecting our source IP."),
            "unreachable":   ("MS port TCP-refused or timed out — the "
                              "internal MS port may not be exposed on "
                              "the interface SAPMAP is scanning from."),
        }.get(node.cve_2026_58240_evidence, "")
        print(f"[*] {node.sid}: CVE-2026-58240 — no vulnerable port "
              f"found. Verdicts: {_summary or '(none)'}. "
              f"Strongest signal: {node.cve_2026_58240_evidence!r}."
              + (f"  Hint: {_hint}" if _hint else ""))

        # Special case: login_denied on any MS port + kernel is in the
        # 9.x fix window means the CVE-2026-58240 code path IS present
        # on the target — the ACL is a compensating control, not a
        # patch.  Emit a MEDIUM finding calling that out so the
        # operator sees "vulnerable kernel, ACL-hardened" rather than a
        # blanket "not exposed".  If the operator later gains a
        # foothold on a host that IS on the MS ACL, the exploit
        # becomes reachable via a pivot.
        kernel_str = (node.kernel or "").strip()
        try:
            kernel_major = int(kernel_str[:3]) if kernel_str else 0
        except ValueError:
            kernel_major = 0
        kernel_9x = 900 <= kernel_major <= 999
        # Kick off the TLS probe on ALL suspicious ports (login_denied
        # and no_ms_reply).  The classic secure-comms signature on a
        # 39NN internal MS is a silent no_ms_reply — the kernel drops
        # our plaintext frame without a formal error.  On a 36NN
        # external sapms<SID> the same block manifests as login_denied
        # with errno=236.  Both should be probed.  Per Julian
        # (kloris/SAPMAP#41): TLS ClientHello is the definitive
        # oracle here, no SAPControl needed.
        _suspicious_ports = sorted(
            set(_by_verdict.get("login_denied", []))
            | set(_by_verdict.get("no_ms_reply", [])))
        _tls_hit = False
        _tls_probed_port = 0
        if _suspicious_ports and kernel_9x:
            print(f"[*] {node.sid}: probing TLS on {len(_suspicious_ports)} "
                  f"suspicious MS port(s) to detect "
                  f"system/secure_communication (kloris/SAPMAP#41) …")
        for _p in _suspicious_ports:
            try:
                from sap_ms_betrusted import probe_ms_tls_required
                _tls_verdict = probe_ms_tls_required(host, _p, timeout=4.0)
            except Exception as _e:
                print(f"[*] {node.sid}:   {host}:{_p} TLS probe error: "
                      f"{type(_e).__name__}: {_e}")
                continue
            print(f"[*] {node.sid}:   {host}:{_p} TLS probe → "
                  f"{_tls_verdict}")
            if _tls_verdict == "tls_required":
                _tls_hit = True
                _tls_probed_port = _p
                break

        # Issue #141: surface every CONFIRMED-open MS/ASCS port in Open
        # Ports — a genuine MS protocol reply (opcode_recognised /
        # opcode_absent / login_denied, and opcode_out_of_scope, which is a
        # downgraded-but-successful MS_LOGIN_2 on a pre-9.x kernel) or a
        # completed TLS handshake.  Bare TCP accepts (no_ms_reply) and
        # unreachable ports are skipped.
        _open_ms_ports = {
            _p for _p, _v in _verdicts_seen.items()
            if _v in ("opcode_recognised", "opcode_absent",
                      "opcode_out_of_scope", "login_denied")}
        if _tls_hit and _tls_probed_port:
            _open_ms_ports.add(_tls_probed_port)
        for _p in sorted(_open_ms_ports):
            _ms = _ms_port_label(_p)
            if _ms:
                _record_instance_port(node, _ms[0], _p, _ms[1], host=host)

        if _tls_hit and kernel_9x:
            node.cve_2026_58240_evidence = "blocked_secure_comms"
            print(f"[!] {node.sid}: MS port {_tls_probed_port} speaks "
                  f"TLS / SystemPKI — "
                  f"system/secure_communication = ON.  "
                  f"CVE-2026-58240 write path CLOSED at the wire "
                  f"layer.  The kernel may still be unpatched, but "
                  f"SAPMAP has no SystemPKI client certificate "
                  f"signed by this landscape's CA to present during "
                  f"the TLS handshake — so we cannot reach the "
                  f"ASCS_GW opcode.  This is a robust compensating "
                  f"control.")
            emit_finding(
                "INFO", node.sid,
                f"MS port {_tls_probed_port} on {node.ip} requires "
                f"TLS/SystemPKI.  CVE-2026-58240 is not reachable "
                f"via plaintext.  The kernel may still be "
                f"vulnerable — treat secure_communication as "
                f"defence in depth, not a replacement for the "
                f"patch.",
                cve="CVE-2026-58240",
                attack_capability="")
            return node.cve_2026_58240_vulnerable

        # TLS said "plaintext" (or was inconclusive) on every
        # suspicious port AND we saw a login_denied.  Since the TLS
        # probe is authoritative — a port that speaks TLS ALWAYS
        # reports tls_required, so a plaintext verdict rules
        # secure_communication OUT — the errno=236 rejection must be
        # a genuine ms/acl_info denial.  Emit the ACL-blocked MEDIUM
        # finding: kernel is in the fix window, ACL is the barrier,
        # pivot via any host on the ACL list reaches the write path.
        if (node.cve_2026_58240_evidence == "login_denied"
                and kernel_9x):
            print(f"[!] {node.sid}: MS accepts TCP but rejects our "
                  f"MS_LOGIN_2 with errno=236, and the TLS probe "
                  f"ruled out system/secure_communication as the "
                  f"cause on every port checked.  This is a "
                  f"genuine ms/acl_info rejection.  Kernel "
                  f"{kernel_str} is in the CVE-2026-58240 fix "
                  f"window (9.x).  If kernel PL < fix-level "
                  f"(100/32/17/7 for 9.16/9.18/9.19/9.20), the "
                  f"underlying vuln IS present — the ms/acl_info "
                  f"list is the only thing blocking remote "
                  f"exploitation.  Pivot via a trusted host to "
                  f"reach the write path.")
            emit_finding(
                "MEDIUM", node.sid,
                f"MS on {node.ip} is reachable on port "
                f"{sorted(_by_verdict.get('login_denied', []))[0]} "
                f"but rejects anonymous LOGIN_2 via ACL (errorno "
                f"236 style).  TLS probe ruled out "
                f"system/secure_communication.  Kernel "
                f"{kernel_str} is in the CVE-2026-58240 fix "
                f"window — if patch level is below the fix "
                f"(9.16 PL100 / 9.18 PL032 / 9.19 PL017 / 9.20 "
                f"PL007), the ASCS_GW rogue registration exploit "
                f"is present; the MS ACL is the compensating "
                f"control.  Reachable via any host on the "
                f"ms/acl_info list (typically every application "
                f"server in the landscape).",
                cve="CVE-2026-58240",
                attack_capability="exploit.ms_ascs_gw_rogue",
            )
            node.findings.append(Finding(
                name="MS ACL-Blocked but Kernel in CVE-2026-58240 Window",
                severity=Severity.MEDIUM,
                attack_techniques=_attack_for(
                    "exploit.ms_ascs_gw_rogue"),
                description=(
                    "The Message Server is running on a kernel in "
                    "the CVE-2026-58240 fix window (9.x series) but "
                    "the ms/acl_info list blocks our source IP from "
                    "completing MS_LOGIN_2.  The TLS probe ruled "
                    "out system/secure_communication as the cause, "
                    "so the block is definitively at the ACL "
                    "layer.  The vulnerability is present in the "
                    "kernel — if the operator gains a foothold on "
                    "any host in the ms/acl_info list (typically "
                    "all application servers in the landscape), "
                    "the exploit becomes reachable via that "
                    "pivot.  Verify the patch level from the "
                    "target: kernel 9.16 PL100+ / 9.18 PL032+ / "
                    "9.19 PL017+ / 9.20 PL007+ closes the code "
                    "path regardless of ACL."),
                remediation=(
                    "Apply SAP Security Note 3759472.  Keep the "
                    "ms/acl_info list tight (application-server "
                    "hosts only) as defense in depth."),
                detail=(f"Kernel: {kernel_str}; verdicts: "
                        f"{_summary}"),
            ))

    return node.cve_2026_58240_vulnerable


# ---------------------------------------------------------------------------
# CVE-2025-31324 — Java VisualComposer metadatauploader unauth RCE
# ---------------------------------------------------------------------------

def check_cve_2025_31324(node: SAPNode, timeout: float = 10.0) -> bool:
    """Probe Java ports for CVE-2025-31324 (Visual Composer metadatauploader).

    Only runs against Java / double-stack nodes — returns False immediately for
    pure-ABAP systems where the endpoint is not hosted.

    Updates:
      node.cve_2025_31324_checked    — set True after any probe attempt
      node.cve_2025_31324_vulnerable — True on positive detection
      node.cve_2025_31324_port       — HTTP port that detected the vuln
      node.cve_2025_31324_https      — True if probed via HTTPS
      node.cve_2025_31324_evidence   — short reason string

    Returns True if a vulnerable port was found.
    """
    try:
        from sap_cve_2025_31324 import check_cve_2025_31324 as _probe
    except ImportError:
        logger.warning("sap_cve_2025_31324 not available — skipping")
        return False

    sys_type = (node.system_type or "").upper()
    if not sys_type:
        logger.debug(f"{node.sid}: system_type unknown, skipping CVE-2025-31324 probe")
        return False
    if "JAVA" not in sys_type:
        logger.debug(f"{node.sid}: not a Java stack ({sys_type}) — "
                     "skipping CVE-2025-31324")
        return False

    node_host_fallback = node.ip or node.hostname
    if not node_host_fallback and not (node.instances or []):
        return False

    node.cve_2025_31324_checked = True

    # Issue #255 — candidates carry the host of the INSTANCE that owns the
    # derived port (not a single node-level host), so on a multi-host node
    # 5NN00/5NN01 are probed at the real app-server box instead of the MS
    # host that doesn't run AS-Java.  Shape: (host, port, use_https).  The
    # no-instance fallback legitimately falls back to node-level host.
    from sapmap_exploit import _inst_host
    candidates = []  # (host, port, use_https)
    seen = set()     # dedup on (host, port, use_https)
    for inst in node.instances:
        try:
            nr = int(inst.instance_nr)
        except (ValueError, TypeError):
            continue
        inst_host = _inst_host(inst, node)
        if not inst_host:
            continue
        base = 50000 + nr * 100
        for p, use_https in [(base, False), (base + 1, True)]:
            key = (inst_host, p, use_https)
            if p in (inst.ports or {}) or key not in seen:
                seen.add(key)
                candidates.append(key)
    if not candidates:
        # No instances known — probe common Java ports as a last resort
        # at the node-level host.
        if node_host_fallback:
            for nr in (0, 1, 2, 3):
                base = 50000 + nr * 100
                candidates.append((node_host_fallback, base, False))
                candidates.append((node_host_fallback, base + 1, True))

    for host, port, use_https in candidates:
        try:
            import sapmap_stop
            if sapmap_stop.is_stop_requested():
                return False
        except ImportError:
            pass
        if not _scan_port(host, port, timeout=2.0):
            continue
        logger.info(f"{node.sid}: probing {host}:{port} "
                    f"{'(HTTPS)' if use_https else ''} for CVE-2025-31324")
        r = _probe(host, port, use_https=use_https, timeout=timeout)
        if not r.get("reachable"):
            continue
        if r.get("vulnerable"):
            node.cve_2025_31324_vulnerable = True
            node.cve_2025_31324_port = port
            node.cve_2025_31324_https = use_https
            node.cve_2025_31324_evidence = r.get("evidence", "")
            # Issue #255 — stamp the confirmed port onto the OWNING
            # instance (by matching host) so downstream helpers that
            # look up the host for a CVE-recorded port find it on the
            # right instance instead of falling back to node.ip.  No-op
            # on the no-instance fallback (host is node-level).
            from sapmap_exploit import _mark_java_http_port
            _mark_java_http_port(node, port, host=host)
            logger.info(f"{node.sid}: VULNERABLE to CVE-2025-31324 on port {port}")
            emit_finding(
                "CRITICAL", node.sid,
                f"CVE-2025-31324 metadatauploader unauth RCE on port {port}",
                cve="CVE-2025-31324",
                attack_capability="exploit.cve_2025_31324",
            )
            if not any(f.name.startswith("CVE-2025-31324") for f in node.findings):
                node.findings.append(Finding(
                    name="CVE-2025-31324 — VisualComposer Metadatauploader RCE",
                    severity=Severity.CRITICAL,
                    attack_techniques=_attack_for("exploit.cve_2025_31324"),
                    description=(
                        "SAP NetWeaver Visual Composer exposes "
                        "/developmentserver/metadatauploader without "
                        "authentication.  An attacker can upload a zipped "
                        ".properties payload containing a Java deserialisation "
                        "gadget (TemplatesImpl) and obtain arbitrary OS "
                        "command execution as the SAP Java process user."
                    ),
                    remediation=(
                        "Apply SAP Security Note 3594142 (April 2025). "
                        "Disable Visual Composer if not in use. "
                        "Restrict network access to the Java HTTP port."
                    ),
                    detail=f"Port {port} · {r.get('evidence', '')}",
                ))
                node.has_critical_finding = True
            return True
        else:
            # Record the first reachable-but-not-vulnerable result so the GUI
            # can show the reason (useful after patching).
            node.cve_2025_31324_port = port
            node.cve_2025_31324_https = use_https
            node.cve_2025_31324_evidence = r.get("evidence", "")

    return False


def check_cve_2025_31324_passive(node: SAPNode, timeout: float = 10.0) -> bool:
    """Non-invasive passive variant of :func:`check_cve_2025_31324`.

    Issue #310 PR B.  Same orchestration as the invasive scanner (Java
    stack gating + per-instance port enumeration + 50000/50001/50100
    base-offset candidates + per-port reachability pre-check) but calls
    the GET-only probe ``sap_cve_2025_31324.check_cve_2025_31324_passive``
    which never reaches the ZIP parser / deserialiser.

    Updates node fields identically to the invasive sibling but emits
    the finding as HIGH rather than CRITICAL — passive detection
    confirms the auth filter is absent (SAP Note 3594142 not applied)
    but does not prove end-to-end exploitability (the operator can run
    the invasive check to confirm).
    """
    try:
        from sap_cve_2025_31324 import check_cve_2025_31324_passive as _probe
    except ImportError:
        logger.warning("sap_cve_2025_31324 not available — skipping passive")
        return False

    sys_type = (node.system_type or "").upper()
    if not sys_type:
        logger.debug(f"{node.sid}: system_type unknown, skipping CVE-2025-31324 passive")
        return False
    if "JAVA" not in sys_type:
        logger.debug(f"{node.sid}: not a Java stack ({sys_type}) — "
                     "skipping CVE-2025-31324 passive")
        return False

    node_host_fallback = node.ip or node.hostname
    if not node_host_fallback and not (node.instances or []):
        return False

    node.cve_2025_31324_checked = True

    # Candidate enumeration identical to the invasive sibling — reuse the
    # same per-instance pattern (50000 + nr*100 base, +1 for HTTPS).
    from sapmap_exploit import _inst_host
    candidates = []
    seen = set()
    for inst in node.instances:
        try:
            nr = int(inst.instance_nr)
        except (ValueError, TypeError):
            continue
        inst_host = _inst_host(inst, node)
        if not inst_host:
            continue
        base = 50000 + nr * 100
        for p, use_https in [(base, False), (base + 1, True)]:
            key = (inst_host, p, use_https)
            if p in (inst.ports or {}) or key not in seen:
                seen.add(key)
                candidates.append(key)
    if not candidates and node_host_fallback:
        for nr in (0, 1, 2, 3):
            base = 50000 + nr * 100
            candidates.append((node_host_fallback, base, False))
            candidates.append((node_host_fallback, base + 1, True))

    for host, port, use_https in candidates:
        try:
            import sapmap_stop
            if sapmap_stop.is_stop_requested():
                return False
        except ImportError:
            pass
        if not _scan_port(host, port, timeout=2.0):
            continue
        logger.info(f"{node.sid}: passive GET probe {host}:{port} "
                    f"{'(HTTPS)' if use_https else ''} for CVE-2025-31324")
        r = _probe(host, port, use_https=use_https, timeout=timeout)
        if not r.get("reachable"):
            continue
        if r.get("vulnerable"):
            # Issue #310 PR B adversarial-review finding #6:  the
            # passive variant deliberately does NOT set
            # node.cve_2025_31324_vulnerable — that flag is read by
            # sapmap_autopwn's exploit launcher (phase2_exploit) and a
            # passive false-positive would arm invasive exploitation on
            # the next unrestricted run.  The invasive sibling sets the
            # flag on confirmed end-to-end deserialisation; the passive
            # path only has HTTP-layer evidence.  Record the port /
            # scheme / evidence (operators see the finding in the GUI)
            # but leave the "arm autopwn" gate to the invasive check.
            node.cve_2025_31324_port = port
            node.cve_2025_31324_https = use_https
            node.cve_2025_31324_evidence = r.get("evidence", "")
            logger.info(f"{node.sid}: CVE-2025-31324 passive finding on "
                        f"port {port} (invasive check required to arm "
                        f"autopwn)")
            emit_finding(
                "HIGH", node.sid,
                f"CVE-2025-31324 unauth metadatauploader reachable on "
                f"port {port} (passive GET — SAP Note 3594142 missing)",
                cve="CVE-2025-31324",
                attack_capability="exploit.cve_2025_31324",
            )
            if not any(f.name.startswith("CVE-2025-31324") for f in node.findings):
                node.findings.append(Finding(
                    name="CVE-2025-31324 — metadatauploader auth filter missing",
                    severity=Severity.HIGH,
                    attack_techniques=_attack_for("exploit.cve_2025_31324"),
                    description=(
                        "An unauthenticated GET to "
                        "/developmentserver/metadatauploader returned HTTP "
                        "200 with a Visual Composer response signature — "
                        "SAP Security Note 3594142's auth filter appears "
                        "absent.  The servlet is directly reachable by "
                        "any network peer.  SAPMAP did not send a payload "
                        "to confirm end-to-end exploitation (passive "
                        "variant, issue #310 PR B); run the invasive "
                        "check (authorized sandbox only) to confirm the "
                        "deserialisation sink is reachable and to arm "
                        "autopwn exploitation."
                    ),
                    remediation=(
                        "Apply SAP Security Note 3594142 (April 2025). "
                        "Disable Visual Composer if not in use. "
                        "Restrict network access to the Java HTTP port."
                    ),
                    detail=f"Port {port} · {r.get('evidence', '')}",
                ))
            return True
        else:
            # Reachable-but-patched: record evidence for the GUI.
            node.cve_2025_31324_port = port
            node.cve_2025_31324_https = use_https
            node.cve_2025_31324_evidence = r.get("evidence", "")

    return False


# ---------------------------------------------------------------------------
# CVE-2025-42884 — EP PCM admin WS unauth JNDI injection → deserialization RCE
# ---------------------------------------------------------------------------

def check_cve_2025_42884(node: SAPNode, timeout: float = 20.0) -> bool:
    """Probe Java HTTP ports for CVE-2025-42884 (EP PCM admin WS JNDI injection).

    Non-destructive: runs the module's WSDL + JNDI timing-oracle detector, which
    sends only benign SOAP calls and loopback latency probes (no serialized
    object).  Java / double-stack only — returns False immediately for pure-ABAP
    systems where the Enterprise Portal is not hosted.

    Updates:
      node.cve_2025_42884_checked     — set True after any probe attempt
      node.cve_2025_42884_vulnerable  — True on JNDI_INJECTION_LIVE (env consumed)
      node.cve_2025_42884_port        — HTTP port the PCM admin WS answered on
      node.cve_2025_42884_verdict     — Posture verdict
      node.cve_2025_42884_operations  — WS ops exposed (lookup/search/list)
      node.cve_2025_42884_evidence    — short reason string

    Returns True iff the injection is live (unpatched).
    """
    try:
        from sap_cve_2025_42884 import detect_42884 as _probe
    except ImportError:
        logger.warning("sap_cve_2025_42884 not available — skipping")
        return False

    sys_type = (node.system_type or "").upper()
    if not sys_type:
        logger.debug(f"{node.sid}: system_type unknown, skipping CVE-2025-42884 probe")
        return False
    if "JAVA" not in sys_type:
        logger.debug(f"{node.sid}: not a Java stack ({sys_type}) — "
                     "skipping CVE-2025-42884")
        return False

    host = node.ip or node.hostname
    if not host:
        return False

    node.cve_2025_42884_checked = True

    # Candidate AS Java HTTP ports: 50000 + nn*100 (the PCM admin WS rides the
    # instance HTTP port, e.g. 50200 for J02).  Prefer known-open ports.
    candidates = []
    for inst in node.instances:
        try:
            nr = int(inst.instance_nr)
        except (ValueError, TypeError):
            continue
        p = 50000 + nr * 100
        if p not in candidates:
            candidates.append(p)
    if not candidates:
        for nr in (0, 1, 2, 3):
            p = 50000 + nr * 100
            if p not in candidates:
                candidates.append(p)

    for port in candidates:
        try:
            import sapmap_stop
            if sapmap_stop.is_stop_requested():
                return False
        except ImportError:
            pass
        if not _scan_port(host, port, timeout=2.0):
            continue
        logger.info(f"{node.sid}: probing {host}:{port} for CVE-2025-42884")
        p = _probe(host, port, timeout=timeout)
        if not p.reachable:
            continue
        # Record whatever the detector found so the GUI can show the reason even
        # when not vulnerable (e.g. patched → PRESENT_BUT_ENV_IGNORED).
        node.cve_2025_42884_port = port
        node.cve_2025_42884_verdict = p.verdict
        node.cve_2025_42884_operations = list(p.operations or [])
        node.cve_2025_42884_evidence = p.detail
        if p.verdict == "JNDI_INJECTION_LIVE":
            node.cve_2025_42884_vulnerable = True
            logger.info(f"{node.sid}: VULNERABLE to CVE-2025-42884 on port {port}")
            emit_finding(
                "CRITICAL", node.sid,
                f"CVE-2025-42884 EP PCM JNDI injection (unauth) on port {port}",
                cve="CVE-2025-42884",
                attack_capability="exploit.cve_2025_42884",
            )
            if not any(f.name.startswith("CVE-2025-42884") for f in node.findings):
                node.findings.append(Finding(
                    name="CVE-2025-42884 — EP PCM admin WS JNDI injection RCE",
                    severity=Severity.CRITICAL,
                    attack_techniques=_attack_for("exploit.cve_2025_42884"),
                    description=(
                        "SAP NetWeaver AS Java Enterprise Portal exposes the PCM "
                        "admin SOAP web service (DefaultService_PcmSi) without "
                        "authentication.  Its lookup/search/list operations copy a "
                        "caller-controlled JNDI 'env' verbatim into "
                        "new InitialContext(env), so an attacker-set "
                        "java.naming.provider.url (rmi://attacker) turns the node "
                        "into an RMI client whose lookup return is deserialised "
                        "before any type check — arbitrary OS command execution as "
                        "the AS Java service user (same SAP-SDO gadget family as "
                        "CVE-2025-31324)."
                    ),
                    remediation=(
                        "Apply SAP Security Note 3660969 (stops callers setting the "
                        "JNDI environment) and companion 3660659 (serialFilter). "
                        "Block /DefaultService_PcmSi/ at the Web Dispatcher if not "
                        "needed; restrict outbound RMI/LDAP from AS Java hosts. "
                        "CISA KEV — actively exploited."
                    ),
                    detail=f"Port {port} · ops={','.join(p.operations or [])} · {p.detail}",
                ))
                node.has_critical_finding = True
            return True

    return False


# ---------------------------------------------------------------------------
# CVE-2020-6287 (RECON) — LM Configuration Wizard unauth user creation
# ---------------------------------------------------------------------------

def check_wsrfc_endpoint(node: SAPNode, *,
                         timeout: float = 5.0,
                         saprouter: str = "",
                         verbose: bool = False) -> bool:
    """Probe the SAPNode's ICM HTTP/HTTPS ports for a WebSocket-RFC endpoint.

    Non-destructive pre-auth scanner — one HTTP Upgrade GET per candidate
    port, TLS-autodetected.  Updates ``node.wsrfc_checked`` (always True
    after a probe runs), ``node.wsrfc_available`` (True iff any port
    returned ``confirmed_wsrfc``), and ``node.wsrfc_info`` with the full
    classifier verdict plus the per-port attempt trail.

    Candidate ports come from ``node.instances[*].ports`` labelled with any
    ICM-style HTTP service (``icm_http`` / ``icm_https`` / ``wd_http`` /
    ``wd_https`` / ``java_http`` / ``java_https``).  An operator who pinned
    ``node.wsrfc_override`` (plain path like ``/other/rfc`` OR a full URL
    like ``wss://proxy.example:443/alt``) short-circuits enumeration.

    Returns ``node.wsrfc_available``.
    """
    import datetime as _dt
    try:
        from sap_wsrfc_probe import (fingerprint_wsrfc, WSRFC_DEFAULT_PATH,
                                     CLASS_CONFIRMED)
    except ImportError:
        logger.warning("sap_wsrfc_probe not available — skipping wsrfc probe")
        return False

    node.wsrfc_checked = True
    node.wsrfc_available = False

    _ICM_LABELS = frozenset({
        "icm_http", "icm_https", "wd_http", "wd_https",
        "java_http", "java_https",
    })

    # Build ordered candidate list.  HTTPS labels first — on NW the TLS port
    # is the recommended wsRFC transport per SAP docs.
    def _sort_key(c):
        host, port, label = c
        https_priority = 0 if "https" in label else 1
        return (https_priority, port)

    candidates: list[tuple[str, int, str]] = []
    seen_hp: set[tuple[str, int]] = set()
    for inst in node.instances or []:
        inst_host = (getattr(inst, "hostname", "")
                     or getattr(inst, "ip", "")
                     or node.ip or node.hostname)
        if not inst_host:
            continue
        ports_dict = getattr(inst, "ports", None) or {}
        for raw_port, label in ports_dict.items():
            if isinstance(label, dict):
                label = label.get("service", "") or ""
            if not isinstance(label, str):
                continue
            if label not in _ICM_LABELS:
                continue
            try:
                port_i = int(raw_port)
            except (TypeError, ValueError):
                continue
            key = (inst_host, port_i)
            if key in seen_hp:
                continue
            seen_hp.add(key)
            candidates.append((inst_host, port_i, label))
    candidates.sort(key=_sort_key)

    # Operator override — supports either a bare path ("/other/rfc") or a
    # full URL that overrides both host:port and path.
    path = WSRFC_DEFAULT_PATH
    override_short_circuit = False
    override = (node.wsrfc_override or "").strip()
    if override:
        if "://" in override:
            try:
                from urllib.parse import urlparse
                u = urlparse(override)
                if u.hostname:
                    oport = u.port or (443 if u.scheme in ("https", "wss") else 80)
                    candidates = [(u.hostname, int(oport), "override")]
                    path = u.path or WSRFC_DEFAULT_PATH
                    override_short_circuit = True
            except Exception as e:
                logger.debug(f"{node.sid}: wsrfc_override parse failed ({e}); "
                             "falling back to default path")
        else:
            path = override if override.startswith("/") else "/" + override

    checked_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
    if not candidates:
        node.wsrfc_info = {
            "classification": "no_icm_ports",
            "endpoint_url": "",
            "path": path,
            "checked_at": checked_at,
            "candidates_tried": 0,
            "attempts": [],
            "error": ("no ICM HTTP/HTTPS port labelled on any instance — "
                      "wsRFC rides the ICM, so the node has no candidate port"),
            "override_used": override_short_circuit,
        }
        if verbose:
            print(f"[*] {node.sid}: no ICM ports to probe for wsRFC")
        return False

    best = None
    attempts_record: list[dict] = []
    for host, port, label in candidates:
        if verbose:
            print(f"[*] {node.sid}: probing wsRFC at {host}:{port}{path} "
                  f"(label={label})")
        try:
            r = fingerprint_wsrfc(host, port, path=path,
                                  timeout=timeout, saprouter=saprouter)
        except Exception as e:
            logger.debug(f"{node.sid}: fingerprint_wsrfc raised on "
                         f"{host}:{port}: {e}")
            attempts_record.append({
                "host": host, "port": port, "port_label": label,
                "classification": "error",
                "error": f"{type(e).__name__}: {e}",
            })
            continue
        attempts_record.append({
            "host": host, "port": port, "port_label": label,
            "classification": r.get("classification"),
            "scheme": r.get("scheme", ""),
            "elapsed_ms": r.get("elapsed_ms", 0),
            "error": r.get("error", ""),
        })
        if r.get("classification") == CLASS_CONFIRMED:
            best = r
            break   # first confirmed hit wins

    # PR 5a (#305): tag HOW the probe was dialled so the authed-call seam
    # can avoid the SAProuter-vs-wsRFC asymmetry (saprfclib can't tunnel
    # wsRFC through SAProuter, but the scanner can — NI_RAW_IO talk_mode=1).
    via_saprouter = bool(saprouter)

    if best is not None:
        tls = best.get("tls") or {}
        headers = best.get("headers") or {}
        node.wsrfc_available = True
        node.wsrfc_info = {
            "classification": best["classification"],
            "endpoint_url": best["endpoint_url"],
            "scheme": best.get("scheme", ""),
            "host": best.get("host", ""),
            "port": best.get("port", 0),
            "path": best.get("path", path),
            "status": best.get("status"),
            "tls_version": tls.get("version", ""),
            "cipher": tls.get("cipher", ""),
            "cert_sha256_fp": tls.get("cert_sha256_fp", ""),
            "cert_subject_cn": tls.get("cert_subject_cn", ""),
            "server_header": headers.get("server", ""),
            "checked_at": checked_at,
            "candidates_tried": len(attempts_record),
            "attempts": attempts_record,
            "override_used": override_short_circuit,
            "via_saprouter": via_saprouter,
            "saprouter_prefix": saprouter if via_saprouter else "",
            "error": "",
        }
        if verbose:
            print(f"[+] {node.sid}: wsRFC CONFIRMED at {best['endpoint_url']}"
                  f"{' (via SAProuter)' if via_saprouter else ''}")
    else:
        # Promote the most informative negative classification.
        _rank = {"upgrade_invalid_accept": 4, "upgrade_denied": 3,
                 "endpoint_disabled": 2, "non_sap": 1, "error": 0}
        pick = max(attempts_record, key=lambda t: _rank.get(
            t.get("classification", ""), 0)) if attempts_record else None
        node.wsrfc_info = {
            "classification": (pick or {}).get("classification", "no_probe"),
            "endpoint_url": "",
            "path": path,
            "checked_at": checked_at,
            "candidates_tried": len(attempts_record),
            "attempts": attempts_record,
            "override_used": override_short_circuit,
            "via_saprouter": via_saprouter,
            "saprouter_prefix": saprouter if via_saprouter else "",
            "error": (pick or {}).get("error", ""),
        }
        if verbose:
            print(f"[*] {node.sid}: wsRFC not available "
                  f"({len(attempts_record)} port(s) probed)")

    return node.wsrfc_available


def check_cve_2020_6287(node: SAPNode, timeout: float = 10.0) -> bool:
    """Probe Java ports for CVE-2020-6287 (RECON).

    HEAD /CTCWebService/CTCWebServiceBean → 200 = vulnerable.

    Only runs against Java / double-stack systems.  Port selection reuses
    the same instance-based HTTP-port candidates as check_cve_2025_31324.
    """
    try:
        from sap_cve_2020_6287 import check_cve_2020_6287 as _probe
    except ImportError:
        logger.warning("sap_cve_2020_6287 not available — skipping")
        return False

    sys_type = (node.system_type or "").upper()
    if "JAVA" not in sys_type:
        return False

    node_host_fallback = node.ip or node.hostname
    if not node_host_fallback and not (node.instances or []):
        return False

    node.cve_2020_6287_checked = True

    # Issue #255 — candidates carry the owning instance's host so a
    # multi-host node probes the real Java box; no-instance fallback
    # correctly stays node-level.
    from sapmap_exploit import _inst_host
    candidates = []  # (host, port, use_https)
    for inst in node.instances:
        try:
            nr = int(inst.instance_nr)
        except (ValueError, TypeError):
            continue
        inst_host = _inst_host(inst, node)
        if not inst_host:
            continue
        base = 50000 + nr * 100
        for p, use_https in [(base, False), (base + 1, True)]:
            candidates.append((inst_host, p, use_https))
    if not candidates and node_host_fallback:
        for nr in (0, 1, 2, 3):
            base = 50000 + nr * 100
            candidates.append((node_host_fallback, base, False))
            candidates.append((node_host_fallback, base + 1, True))

    for host, port, use_https in candidates:
        try:
            import sapmap_stop
            if sapmap_stop.is_stop_requested():
                return False
        except ImportError:
            pass
        if not _scan_port(host, port, timeout=2.0):
            continue
        r = _probe(host, port, use_https=use_https, timeout=timeout)
        if not r.get("reachable"):
            continue
        if r.get("vulnerable"):
            node.cve_2020_6287_vulnerable = True
            node.cve_2020_6287_port = port
            node.cve_2020_6287_https = use_https
            node.cve_2020_6287_evidence = r.get("evidence", "")
            # Issue #255 — stamp onto the owning instance (match by host)
            # so _host_for_port downstream finds the right box, not node.ip.
            from sapmap_exploit import _mark_java_http_port
            _mark_java_http_port(node, port, host=host)
            emit_finding(
                "CRITICAL", node.sid,
                f"CVE-2020-6287 RECON unauth admin-user creation on port {port}",
                cve="CVE-2020-6287",
                attack_capability="exploit.cve_2020_6287",
            )
            if not any(f.name.startswith("CVE-2020-6287")
                        for f in node.findings):
                node.findings.append(Finding(
                    name="CVE-2020-6287 — RECON (LM Config Wizard unauth)",
                    severity=Severity.CRITICAL,
                    attack_techniques=_attack_for("exploit.cve_2020_6287"),
                    description=(
                        "SAP NetWeaver AS Java LM Configuration Wizard "
                        "exposes /CTCWebService/CTCWebServiceBean without "
                        "authentication.  An attacker can create an "
                        "Administrator-role UME user and gain full admin "
                        "access to the Java engine — no credentials, no "
                        "exploit chain, just a single SOAP POST."
                    ),
                    remediation=(
                        "Apply SAP Security Note 2934135 (July 2020). "
                        "Remove or restrict access to the CTCWebService "
                        "and LMConfigurationWizard endpoints."
                    ),
                    detail=f"Port {port} · {r.get('evidence', '')}",
                ))
                node.has_critical_finding = True
            return True
        else:
            node.cve_2020_6287_port = port
            node.cve_2020_6287_https = use_https
            node.cve_2020_6287_evidence = r.get("evidence", "")

    return False


def check_cve_2022_22536(node: SAPNode, timeout: float = 12.0,
                          outer_path: str = "") -> bool:
    """Probe a node for CVE-2022-22536 (ICMAD) — HTTP request smuggling.

    Combines two signals (per the locked design — see
    docs/research/10_icmad_implementation_plan.md §F.1):

      1. Patch-table lookup against SAP Note 3123396 v22's kernel boundaries.
         Fires whenever the node's kernel release + patch level are below
         the fix line.  Severity: info.
      2. Live smuggle probe (Onapsis-canonical CL=82646 payload) against
         every discovered ICM HTTP/HTTPS port.  A 2-response signature on a
         single TCP socket confirms the bug fires on the wire.  Severity:
         high (or critical if it later chains via D.2/D.3).

    The two halves are independent — patch-table can fire without a live
    signal (kernel info from RFC_SYSTEM_INFO + an unreachable ICM), and
    the live probe can fire even when we have no kernel info (operator
    runs against an unknown WD).  ``severity`` in the finding is set per
    the locked policy: info on patch-only, high on smuggle confirm.

    Per locked decision 1, this runs strictly opt-in from the context-menu
    action — no auto-fire from enrich_system_info() or any scanner pass.

    Returns True iff something was flagged (either signal).
    """
    try:
        from sap_cve_2022_22536 import assess_icmad
    except ImportError:
        logger.warning("sap_cve_2022_22536 not available — skipping")
        return False

    node_host_fallback = node.ip or node.hostname

    # Issue #255 — candidates carry the OWNING INSTANCE's host so a
    # multi-host node probes each ICM at the real app-server box
    # (previously one node-level host was paired with every per-instance
    # port — wrong target when ICM lives off the MS box).  Fallback 2
    # (no-instance) legitimately stays node-level; a host is required
    # only when we end up with candidates to probe.
    from sapmap_exploit import _inst_host
    candidates = []  # (host, port, use_https)
    for inst in node.instances:
        inst_host = _inst_host(inst, node)
        if not inst_host:
            continue
        for port, svc in (inst.ports or {}).items():
            svc_low = (svc or "").lower()
            # Reject non-HTTP protocols that happen to ride under an
            # icm_ prefix: ICMAD is an HTTP smuggle attack, there's
            # nothing to smuggle against SMTP/FTP/P4.  The operator-
            # reported case (issue #321 follow-up) was a 12s hang when
            # ICMAD probed port 25000 after the SAP ICM SMTP
            # fingerprint correctly labelled it ``icm_smtp`` — the
            # substring "icm" matched the glob below and the HTTP
            # request got dropped into an SMTP command parser.
            if any(tag in svc_low for tag in ("smtp", "mail", "ftp",
                                                "p4", "iiop", "diag",
                                                "gateway", "ms_",
                                                "sapms")):
                continue
            if any(tag in svc_low for tag in ("icm", "http", "wd",
                                                "webdisp")):
                use_https = (svc_low.find("https") != -1
                              or 44300 <= port <= 44399
                              or 50000 <= port <= 59999 and port % 100 == 1)
                candidates.append((inst_host, port, use_https))
    if not candidates:
        for inst in node.instances:
            try:
                nr = int(inst.instance_nr)
            except (ValueError, TypeError):
                continue
            inst_host = _inst_host(inst, node)
            if not inst_host:
                continue
            candidates.append((inst_host, 8000 + nr, False))         # ICM HTTP
            candidates.append((inst_host, 44300 + nr, True))         # ICM HTTPS
            candidates.append((inst_host, 50000 + nr * 100, False))  # AS Java HTTP
            candidates.append((inst_host, 50001 + nr * 100, True))   # AS Java HTTPS
    if not candidates and node_host_fallback:
        candidates = [(node_host_fallback, 8000, False),
                      (node_host_fallback, 44300, True),
                      (node_host_fallback, 50000, False)]
    if not candidates:
        return False

    node.cve_2022_22536_checked = True
    saprouter = node.saprouter or ""
    found_any = False

    for host, port, use_https in candidates:
        if not _scan_port(host, port, timeout=2.0):
            continue
        try:
            # When the operator didn't override outer_path, leave it
            # unset so assess_icmad / probe_icmad fall through to the
            # canonical /sap/wzip?aaa default.  Critical: do NOT pass
            # "/sap/admin/public/default.html" here — that path is
            # served LOCALLY by most WDs with connection: close, which
            # closes the socket before the smuggle re-parse can fire.
            kwargs = dict(
                https=use_https, saprouter=saprouter,
                timeout=timeout,
                kernel_release=node.kernel or "",
                kernel_patch=getattr(node, "kernel_patch", "") or "",
                is_web_dispatcher=node.is_web_dispatcher,
                verbose=True,
            )
            if outer_path:
                kwargs["outer_path"] = outer_path
            v = assess_icmad(host, port, **kwargs)
        except Exception as e:
            logger.warning("ICMAD probe error on %s:%d — %s",
                            host, port, e)
            continue

        sev = v.get("severity") or ""
        probe = v.get("probe") or {}
        patch = v.get("patch_status") or {}

        if probe.get("vulnerable"):
            node.cve_2022_22536_vulnerable = True
            node.cve_2022_22536_port = port
            node.cve_2022_22536_https = use_https
            node.cve_2022_22536_evidence = (
                probe.get("raw_head", b"")[:256].decode(
                    "iso-8859-1", errors="replace")
            )
            # Severity escalation: HIGH by default, CRITICAL when the
            # WD cache is enabled (ICMAD chain (b) is then directly
            # exploitable — smuggled responses get cached and served
            # to other clients).
            sev_label = ("CRITICAL"
                          if getattr(node, "wd_cache_enabled", False)
                          else "HIGH")
            emit_finding(sev_label, node.sid,
                          f"CVE-2022-22536 (ICMAD) smuggle confirmed on "
                          f"port {port}"
                          + (" — cache-poisoning chain reachable "
                             "(wdisp/cache_enabled=1 observed)"
                             if sev_label == "CRITICAL" else ""),
                          cve="CVE-2022-22536",
                          attack_capability="exploit.cve_2022_22536")
            if not any(f.name.startswith("CVE-2022-22536")
                          for f in node.findings):
                finding_sev = (Severity.CRITICAL
                                if getattr(node, "wd_cache_enabled", False)
                                else Severity.HIGH)
                finding_name = (
                    "CVE-2022-22536 (ICMAD) — smuggle confirmed + "
                    "WD cache enabled (cache-poisoning chain "
                    "reachable)"
                    if finding_sev == Severity.CRITICAL
                    else "CVE-2022-22536 (ICMAD) — smuggle confirmed "
                          "on the wire"
                )
                node.findings.append(Finding(
                    name=finding_name,
                    severity=finding_sev,
                    attack_techniques=_attack_for("exploit.cve_2022_22536"),
                    description=(
                        "SAP NetWeaver / Web Dispatcher ICM mis-handles "
                        "memory pipe (MPI) buffer boundaries, allowing "
                        "an unauthenticated attacker to prepend "
                        "arbitrary bytes onto a follow-up HTTP request. "
                        " The live smuggle probe observed ≥ 2 HTTP "
                        "responses on a single TCP socket — the "
                        "canonical wire-level vulnerability signature. "
                        " SAP rates this CVSS 10.0 and CISA listed it "
                        "in the Known Exploited Vulnerabilities "
                        "catalogue (due-date enforcement for U.S. "
                        "federal civilian agencies).\n\n"
                        "── On-the-wire bug vs. directly demonstrable "
                        "impact ──\n\n"
                        "Detection above proves the bug is exploitable "
                        "on the wire.  Which secondary impacts chain "
                        "from there depends on the deployment "
                        "topology.  SAP Note 3123396 lists three "
                        "documented scenarios; the realistic "
                        "engagement-day exploit chain for each is:\n\n"
                        "  (a) Front-end gateway upstream of this WD "
                        "(e.g. F5, nginx, another WD) — trust-spoof "
                        "chain: smuggle a request the WD treats as "
                        "originating from the upstream proxy, "
                        "inheriting that proxy's mTLS / SAP-trusted-"
                        "reverse-proxy attestations.  Reaches "
                        "/sap/wdisp/admin and any service gated by "
                        "icm/trusted_reverse_proxy_*.  Confirm by "
                        "running ACL Bypass Sweep and watching for "
                        "smuggled responses with admin-grade content.\n\n"
                        "  (b) WD with cache enabled "
                        "(wdisp/cache_enabled=1) — cache-poisoning "
                        "chain: smuggle a tampered response into the "
                        "WD's cache, served to subsequent legitimate "
                        "users.  Confirm by checking the WD's cache "
                        "config; if disabled, this chain doesn't apply.\n\n"
                        "  (c) WD with concurrent legitimate users — "
                        "session-hijack chain: smuggle prepends bytes "
                        "onto the NEXT user's request, hijacking their "
                        "session cookie / SAPLogonTicket.  Race-"
                        "conditional; not directly demonstrable "
                        "without volunteer traffic.\n\n"
                        "If NONE of (a)-(c) apply to this deployment "
                        "(single WD, no upstream gateway, cache off, "
                        "no concurrent users), the smuggle is still a "
                        "confirmed vulnerability — SAP itself does not "
                        "carve out exceptions to the CVSS 10.0 rating "
                        "based on topology, because future config "
                        "changes (adding an F5 in front, enabling "
                        "cache, going live with real users) "
                        "immediately unlock the chains.\n\n"
                        "Notably, the X-Forwarded-For: 127.0.0.1 "
                        "loopback-trust spoof primitive used by the "
                        "ACL Bypass Sweep (per SAPGateBreaker / "
                        "exploit-db 52109) only fires when the BACKEND "
                        "trusts loopback XFF headers — a properly "
                        "configured AS Java will reject those headers "
                        "from non-trusted-proxy sources, so a clean "
                        "'no path bypassed' from the sweep does NOT "
                        "mean the WD is safe.  It means the backend's "
                        "trust config is reasonable AND the only "
                        "missing piece is the WD's smuggle vulnerability."
                    ),
                    remediation=(
                        "Apply SAP Note 3123396: patch SAP Kernel and "
                        "SAP Web Dispatcher to the version-specific "
                        "PL listed in the note (7.22 ≥ 1101, 7.49 ≥ "
                        "1036, 7.53 ≥ 915, 7.77 ≥ 429, 7.81 ≥ 227, "
                        "7.85 ≥ 69, 7.86 ≥ 15, 7.87 ≥ 4, 8.04 ≥ 207).  "
                        "Workaround 3138881 sets "
                        "wdisp/additional_conn_close=1 but is being "
                        "deprecated per Note 3200257 and known to "
                        "break AS Java backends per Note 3147927.  "
                        "Patching is the only long-term fix."
                    ),
                    detail=(f"Port {port}{'/HTTPS' if use_https else '/HTTP'} "
                            f"· {probe.get('evidence', '')}"),
                ))
            found_any = True
            return True

        # No live signature, but patch-table flagged it as vulnerable.
        # Emit an info-severity finding so the operator sees patch hygiene.
        if (sev == "info" and patch.get("status") == "vulnerable"
                and not node.cve_2022_22536_vulnerable):
            node.cve_2022_22536_port = port
            node.cve_2022_22536_https = use_https
            node.cve_2022_22536_evidence = v.get("summary", "")
            emit_finding("INFO", node.sid,
                          v.get("summary",
                                 "CVE-2022-22536 (ICMAD) patch hygiene"),
                          cve="CVE-2022-22536",
                          attack_capability="exploit.cve_2022_22536")
            if not any(f.name.startswith("CVE-2022-22536")
                          for f in node.findings):
                node.findings.append(Finding(
                    name=("CVE-2022-22536 (ICMAD) — kernel patch hygiene"),
                    severity=Severity.INFO,
                    attack_techniques=_attack_for("exploit.cve_2022_22536"),
                    description=(
                        f"Kernel {patch.get('release', '?')}"
                        f"{' ' + patch.get('variant', '') if patch.get('variant') else ''} "
                        f"PL {patch.get('pl', '?')} is behind the fix "
                        f"boundary (≥ {patch.get('fixed_at', '?')}) for "
                        f"CVE-2022-22536 (ICMAD).  The live smuggle probe "
                        f"did not produce a 2-response signature in the "
                        f"retry budget.\n\n"
                        f"This does NOT mean the WD is patched — the "
                        f"ICMAD smuggle is race-conditional on every "
                        f"public PoC (Onapsis, SAPGateBreaker, exploit-db "
                        f"52109).  Hit rate empirically depends on the "
                        f"WD's internal backend connection-pool state: "
                        f"on a fresh backend connection (60-90s idle), "
                        f"the bug typically fires on the first attempt; "
                        f"during heavy keep-alive activity, hit rate "
                        f"drops to single digits per attempt.  Repeating "
                        f"the probe after a quiet period commonly turns "
                        f"a 'miss' into a confirmed signature.\n\n"
                        f"Other reasons for a quiet probe even on a "
                        f"vulnerable kernel:\n"
                        f"  (a) wdisp/additional_conn_close=1 is set "
                        f"(SAP Note 3138881 workaround — being deprecated "
                        f"per Note 3200257);\n"
                        f"  (b) the WD's URL filter denied the probe's "
                        f"outer path (try outer_path= a path the WD "
                        f"actually forwards to the backend; the default "
                        f"/sap/wzip is the Onapsis canonical and works "
                        f"on most NW configs).\n\n"
                        f"Patch level is unambiguously below SAP's "
                        f"declared fix line — patching to the boundary "
                        f"in 3123396 is the only durable fix."
                    ),
                    remediation=(
                        "Apply SAP Note 3123396 to bring the kernel to "
                        "the per-release fix PL (table in the note's "
                        "'Support Package Patches' section)."
                    ),
                    detail=(f"Port {port}{'/HTTPS' if use_https else '/HTTP'} "
                            f"· {probe.get('evidence', '')}"),
                ))
            found_any = True
            # Don't return — keep probing other ports in case one fires
            # the live signature, which promotes to HIGH.

        # Confirmed-WD-but-kernel-unknown branch.  When the WD has its
        # Server header suppressed (icm/HTTP/server_header_suppression=1)
        # and no kernel info reached us via RFC_SYSTEM_INFO / SAPControl,
        # the patch-table lookup returns "unknown" and the previous
        # branch above doesn't fire.  But this IS a confirmed WD — the
        # scanner ran fingerprint_web_dispatcher and labelled it.  Don't
        # let it fall through to silent "not vulnerable" just because
        # we can't extract a PL number — emit an info finding so the
        # operator sees the suspect node.
        elif (node.is_web_dispatcher
                and patch.get("status") == "unknown"
                and not probe.get("vulnerable")
                and not node.cve_2022_22536_vulnerable):
            node.cve_2022_22536_port = port
            node.cve_2022_22536_https = use_https
            node.cve_2022_22536_evidence = (
                "Confirmed Web Dispatcher; kernel/PL could not be "
                "extracted from server headers (likely suppressed via "
                "icm/HTTP/server_header_suppression=1).  Live smuggle "
                "probe inconclusive — ICMAD is race-conditional and a "
                "single negative is not proof of mitigation."
            )
            emit_finding(
                "INFO", node.sid,
                "CVE-2022-22536 (ICMAD) suspect — confirmed Web "
                "Dispatcher, kernel/PL unknown",
                cve="CVE-2022-22536",
                attack_capability="exploit.cve_2022_22536",
            )
            if not any(f.name.startswith("CVE-2022-22536")
                          for f in node.findings):
                node.findings.append(Finding(
                    name=("CVE-2022-22536 (ICMAD) — suspect "
                           "(confirmed WD, kernel unverified)"),
                    severity=Severity.INFO,
                    attack_techniques=_attack_for("exploit.cve_2022_22536"),
                    description=(
                        "This host is a confirmed SAP Web Dispatcher "
                        "(via /sap/wdisp/admin probe or Server banner), "
                        "but the kernel release + patch level couldn't "
                        "be determined automatically — the Server "
                        "header is likely suppressed via "
                        "icm/HTTP/server_header_suppression=1.\n\n"
                        "The live smuggle probe did not fire on this "
                        "attempt, but ICMAD is race-conditional and a "
                        "single negative attempt is not proof of "
                        "mitigation.  Manually verify the WD's patch "
                        "level by running `sapwebdisp -V` on the WD "
                        "host or asking the customer; cross-reference "
                        "against SAP Note 3123396 (7.22 ≥ PL1101, "
                        "7.49 ≥ PL1036, 7.53 ≥ PL915, 7.77 ≥ PL429, "
                        "7.81 ≥ PL227, 7.85 ≥ PL69, 7.86 ≥ PL15, "
                        "7.87 ≥ PL4, 8.04 ≥ PL207).\n\n"
                        "Alternatively: re-fire the ICMAD probe after "
                        "60 s of idle (the WD's backend connection "
                        "pool needs to be quiet for the smuggle to "
                        "re-parse), or try a different outer_path "
                        "that's known to forward to a backend on this "
                        "WD's wdisp/system_X config."
                    ),
                    remediation=(
                        "Apply SAP Note 3123396 if the WD's kernel "
                        "patch level is below the fix boundary."
                    ),
                    detail=(f"Port {port}{'/HTTPS' if use_https else '/HTTP'} "
                            f"· {probe.get('evidence', '')}"),
                ))
            found_any = True

    return found_any


def check_cve_2022_22536_passive(node: SAPNode) -> bool:
    """Non-invasive passive variant of :func:`check_cve_2022_22536`.

    Issue #310 PR B.  Reads SAP Note 3123396's patch-level fix table
    only (via :func:`sap_cve_2022_22536.assess_icmad_passive`) — no
    smuggle probe, no cross-user poisoning, zero bytes on the wire
    from this helper (the kernel release + patch level were collected
    passively via ``/sap/public/info`` during normal discovery).

    Returns True iff the passive verdict produced a finding
    (``vulnerable`` or ``unknown`` severity).  Updates node fields:

      ``cve_2022_22536_checked``    — True after any assessment attempt
      ``cve_2022_22536_evidence``   — human-readable summary

    Unlike the invasive sibling, this function does NOT set
    ``cve_2022_22536_vulnerable`` (that flag means a live smuggle fired
    on the wire, which only the invasive variant can observe).  A
    patch-table-only verdict is a hygiene finding, not a confirmed
    smuggle — the operator opts into the invasive check to upgrade it.
    """
    try:
        from sap_cve_2022_22536 import assess_icmad_passive
    except ImportError:
        logger.warning("sap_cve_2022_22536 not available — skipping passive")
        return False

    # Scope gate matches the invasive sibling: ABAP, Java, dual-stack,
    # or standalone Web Dispatcher.  Non-ICM nodes have nothing to say
    # about ICMAD.
    sys_type = (node.system_type or "").upper()
    in_scope = (any(tag in sys_type for tag in ("ABAP", "JAVA"))
                or getattr(node, "is_web_dispatcher", False))
    if not in_scope:
        logger.debug(f"{node.sid}: not an ICM-fronted node ({sys_type}) "
                     f"— skipping ICMAD passive")
        return False

    kr = (node.kernel or "").strip()
    kp = (getattr(node, "kernel_patch", "") or "").strip()
    is_wd = bool(getattr(node, "is_web_dispatcher", False))

    node.cve_2022_22536_checked = True

    v = assess_icmad_passive(
        node.ip or "",
        0,
        kernel_release=kr,
        kernel_patch=kp,
        is_web_dispatcher=is_wd,
        verbose=False,
    )
    severity = v.get("severity", "")
    summary = v.get("summary", "")
    patch = v.get("patch_status") or {}
    # Issue #310 PR B adversarial-review finding #5:  Do NOT overwrite
    # a prior invasive wire-evidence (raw_head bytes decoded from the
    # smuggle probe) with the softer patch-table summary string.  The
    # invasive sibling sets cve_2022_22536_vulnerable=True AND records
    # the raw_head[:256] as evidence — that's forensic signal the
    # passive run should not clobber on a subsequent re-scan.
    if not getattr(node, "cve_2022_22536_vulnerable", False):
        node.cve_2022_22536_evidence = summary

    if patch.get("status") == "fixed":
        logger.info(f"{node.sid}: ICMAD passive verdict: patched "
                    f"(kernel {patch.get('release')} PL {patch.get('pl')} "
                    f"≥ {patch.get('fixed_at')})")
        return False

    if not severity:
        return False

    sev_label = "HIGH" if severity == "high" else "INFO"
    emit_finding(
        sev_label, node.sid,
        f"CVE-2022-22536 (ICMAD) — {summary}",
        cve="CVE-2022-22536",
        attack_capability="exploit.cve_2022_22536",
    )
    if not any(f.name.startswith("CVE-2022-22536") for f in node.findings):
        fs = Severity.HIGH if severity == "high" else Severity.INFO
        node.findings.append(Finding(
            name=("CVE-2022-22536 (ICMAD) — passive patch-level verdict"
                  if patch.get("status") == "vulnerable" else
                  "CVE-2022-22536 (ICMAD) — passive coverage unknown"),
            severity=fs,
            attack_techniques=_attack_for("exploit.cve_2022_22536"),
            description=(
                "Passive detection (SAP Note 3123396 fix-boundary table): "
                f"{summary}.  No smuggle probe was sent — this is a "
                "hygiene verdict based on the kernel release + patch "
                "level collected from /sap/public/info during normal "
                "discovery.  Run the invasive smuggle probe "
                "(operator-authorized; may affect other ICM users) to "
                "confirm end-to-end exploitability."
            ),
            remediation=(
                "Apply SAP Security Note 3123396 kernel patches "
                "(the only reliable mitigation)."
            ),
            detail=summary,
        ))
    return True


# ---------------------------------------------------------------------------
# System info enrichment (unauthenticated)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# SNC posture classifier helpers (issue #167)
# ---------------------------------------------------------------------------

_SNC_POSTURE_RATE_LIMIT_S = 300   # skip SNC-auth probe within 5 min of a
                                  # prior probe on the same node — account
                                  # lockout risk capped per-node.


def _cred_user(c) -> str:
    """Read a Credentials object's username, tolerating both the
    dataclass's canonical ``username`` attribute and the loose ``user``
    attribute some legacy call sites expose on duck-typed stubs."""
    return (getattr(c, "username", "") or getattr(c, "user", "") or "")


def _pick_cred_for_node(node):
    """Pick the best Credentials for a node when the classifier wants
    to try an SNC-authenticated RFC_SYSTEM_INFO.  Prefers SAPMAP00
    (verified-foothold convention) over any other credential, else
    returns the first with a non-empty user+password.  Returns None
    when the node has no usable credential.

    This is a lightweight picker for the classifier specifically — the
    full per-instance resolver still lives in sapmap_rfc._get_connection
    and runs for real operator flows."""
    try:
        creds = list(getattr(node, "credentials", []) or [])
    except Exception:
        return None
    if not creds:
        return None

    def _usable(c):
        return bool(_cred_user(c)) and bool(getattr(c, "password", ""))

    for c in creds:
        if _cred_user(c).upper() == "SAPMAP00" and _usable(c):
            return c
    for c in creds:
        if _usable(c):
            return c
    return None


def _try_snc_auth_classify(*, host, inst_nr, snc_partnername, creds,
                           saprouter, timeout, state, info, sid_hint):
    """Attempt an SNC-authenticated RFC_SYSTEM_INFO probe and return
    the matching posture verdict (issue #167).

    Decision table:
      * No partner, no creds, no SNC posture on SAPMAP host, no
        backend, reach-hint blocked      → 'enforced_no_creds'
      * Rate-limited (<300s since last)   → '' (sticky — don't write)
      * SNC-auth succeeded                → 'reachable_auth' (also merges
                                            SID/host/kernel into ``info``
                                            and promotes ``sysinfo_source``
                                            to 'rfcsi_snc_auth')
      * phase=='logon'                    → 'enforced_logon_failed'
      * phase=='snc_handshake'            → 'enforced_handshake_failed'
      * phase=='transport'                → '' (sticky — don't downgrade
                                            on a transient reset/timeout)

    Our-side gaps (no creds, no backend, reach-hint) route to
    ``enforced_no_creds`` so the operator sees a clean "I need creds
    or a looted PSE" signal; verdicts that start with ``enforced_*_failed``
    are reserved for errors that prove the TARGET rejected us.
    """
    # Local imports — avoid a scanner→rfc import cycle at module load.
    import sapmap_rfc

    if not (snc_partnername or "").strip():
        return "enforced_no_creds"
    if not creds or not _cred_user(creds) \
            or not getattr(creds, "password", ""):
        return "enforced_no_creds"

    # SAPMAP host gating — operator posture OR active looted cred must
    # be configured for SNC to be emittable at all.
    try:
        _snc_params = sapmap_rfc._snc_params_for(snc_partnername)
    except Exception:
        _snc_params = {}
    if not _snc_params:
        return "enforced_no_creds"

    # Rate-limit — prevent a classifier-driven lockout storm.  Looks up
    # the node via state+sid_hint; harmless no-op if either is absent.
    node = None
    if state is not None and sid_hint:
        try:
            node = state.nodes.get(sid_hint)
        except Exception:
            node = None
    if node is not None:
        last_at = (getattr(node, "snc_info", {}) or {}).get("last_probe_at")
        try:
            last_at_f = float(last_at) if last_at else 0.0
        except (TypeError, ValueError):
            last_at_f = 0.0
        if last_at_f and (time.time() - last_at_f) < _SNC_POSTURE_RATE_LIMIT_S:
            info["snc_probe_phase"] = "rate_limited"
            return ""   # sticky — _apply skips a falsy posture write

    # Reach-hint gate — looted cred against a target NOT in its
    # STRUSTSSO2 reach would always fail the SNC ACL at the server,
    # mislabelling the box as 'enforced_handshake_failed'.  Skip and
    # route to 'enforced_no_creds' instead.
    active = getattr(sapmap_rfc, "_snc_active_cred", None)
    if active and state is not None and sid_hint:
        src_sid = (active.get("source_sid") or "").strip()
        if src_sid and hasattr(state, "reach_targets_for_snc_identity"):
            try:
                reach = set(state.reach_targets_for_snc_identity(src_sid))
            except Exception:
                reach = set()
            if reach and sid_hint not in reach:
                info["snc_probe_phase"] = "reach_hint_blocked"
                return "enforced_no_creds"

    # Normalise sysnr; fall back to the gw-port derived value.
    try:
        _sysnr = str(int(inst_nr)).zfill(2)
    except (TypeError, ValueError):
        _sysnr = "00"

    snc_info = sapmap_rfc.rfc_system_info_over_snc(
        host, _sysnr, snc_partnername,
        client=getattr(creds, "client", "001") or "001",
        user=_cred_user(creds),
        password=getattr(creds, "password", ""),
        saprouter=saprouter,
        timeout=int(timeout))

    info["snc_probe_error"] = snc_info.get("error", "")
    info["snc_probe_phase"] = snc_info.get("phase", "")
    info["snc_last_probe_at"] = time.time()

    if snc_info.get("source") == "rfcsi_snc_auth":
        for k in ("sid", "hostname", "os_type", "db_type",
                  "kernel", "sap_release", "ip"):
            v = snc_info.get(k, "")
            if v and not info.get(k):
                info[k] = v
        info["sysinfo_source"] = "rfcsi_snc_auth"
        return "reachable_auth"

    phase = snc_info.get("phase", "")
    if phase == "logon":
        return "enforced_logon_failed"
    if phase == "snc_handshake":
        return "enforced_handshake_failed"
    if phase == "transport":
        return ""   # sticky — _apply skips the falsy posture write

    return "enforced_no_creds"


def enrich_system_info(host: str, gw_port: int, timeout: float = 10,
                       verbose: bool = False,
                       instance_nrs: list = None,
                       sid_hint: str = "",
                       saprouter: str = "",
                       include_web_ports: bool = False,
                       snc_partnername: str = "",
                       creds=None,
                       state=None) -> dict:
    """Call RFC_SYSTEM_INFO (unauthenticated) to get OS, DB, kernel, hostname, SID.

    Args:
        instance_nrs: Explicit instance numbers to try for SAPControl (prioritized).
        sid_hint: Optional SID to use as log prefix (for already-known systems).
        saprouter: Optional SAProuter route string prefix for reaching the system.
        include_web_ports: When True, also probe the standard web ports 80
            (HTTP) and 443 (HTTPS) for /sap/public/info.  Set by the
            operator-initiated manual-add + re-run paths (a Web Dispatcher
            often listens on 80/443); left False for the automatic scan,
            which already covers 80/443 via ``WELL_KNOWN_WD_PORTS`` and
            shouldn't pay two extra probes per host (issue #89 point A).
    Returns dict with fields: sid, hostname, os, db_type, kernel, sap_release, ip, etc.
        May also carry ``alive_http_ports``: a list of ports that returned
        an HTTP response but no parseable RFCSI (4xx/5xx/200-no-rfcsi) —
        still evidence of a web service (issue #89 point C).
    """
    tag = sid_hint or host  # log prefix: SID if known, else IP

    info = {
        "sid": "",
        "hostname": "",
        "os_type": "",
        "db_type": "",
        "kernel": "",
        "kernel_patch": "",   # issue #310 PR B — fills from /sap/public/info
        "sap_release": "",
        "ip": host,
    }

    # If the caller already discovered this host's SID on a previous
    # instance, pre-seed it here so the DIAG / MS-HTTP SID-fallback
    # cascade short-circuits (they're all gated on `not info["sid"]`).
    # sid_hint is a real SID string (e.g. "W74") — anything that looks
    # like the synthetic "UNK_..." / IP-derived name is not a real SID
    # and should NOT short-circuit the fallbacks.
    if sid_hint and _re.match(r"^[A-Z][A-Z0-9]{2}$", sid_hint):
        info["sid"] = sid_hint

    # Parse SAProuter string into (host, port) tuple for probe_sap_system
    router_tuple = None
    if saprouter:
        try:
            from sap_saprouter import parse_route_string
            hops = parse_route_string(saprouter + f"/H/{host}/S/{gw_port}")
            router_tuple = (hops[0]["host"], int(hops[0]["port"]))
            print(f"[*] {tag}: Probing RFC_SYSTEM_INFO on {host}:{gw_port} "
                  f"via SAProuter {router_tuple[0]}:{router_tuple[1]} ...")
        except Exception as e:
            print(f"[-] {tag}: Invalid SAProuter string: {e}")
    else:
        print(f"[*] {tag}: Probing RFC_SYSTEM_INFO on {host}:{gw_port} ...")

    # Through a SAProuter every failed RFC method establishes a fresh
    # NI_ROUTE tunnel, so the default 10s × 3-methods chain can easily
    # reach 30s on a locked-down system.  Cap the per-method timeout at
    # 5s over the tunnel — local RFC paths keep the full timeout.
    rfc_timeout = min(timeout, 5) if saprouter else timeout

    # Stage 0 — pure-stdlib CPIC anonymous RFC_SYSTEM_INFO probe (from
    # Julian's sap-rfm-enum, https://github.com/randomstr1ng/sap-rfm-enum).
    # On modern kernels (verified 7.42 / 7.53 / 7.93) returns the full
    # 20-field RFCSI_EXPORT in ~50ms with no auth.  On older kernels or
    # locked-down gateways the probe returns {"error": ...} and we fall
    # through to the existing probe_sap_system chain below.  SAProuter
    # tunneling is not implemented in the pure-stdlib probe, so any
    # saprouter'd target also falls through.
    info["sysinfo_source"] = ""
    rfcsi_ok = False
    if not saprouter:
        try:
            from sap_rfc_sysinfo_probe import probe_rfcsi
            rfcsi = probe_rfcsi(host, gw_port, timeout=rfc_timeout)
        except Exception as _e:
            rfcsi = {"error": f"{type(_e).__name__}: {_e}"}
        if rfcsi and not rfcsi.get("error") and rfcsi.get("RFCSYSID"):
            _rfcsi_db_map = {"HDB": "HDB", "ADABAS D": "ADA",
                              "ORACLE": "ORA", "MSSQL": "MSS",
                              "DB6": "DB6", "SYB": "SYB", "SYBASE": "SYB",
                              "INFORMIX": "IFX", "MAXDB": "ADA"}
            raw_db = rfcsi.get("RFCDBSYS", "").strip()
            db_norm = _rfcsi_db_map.get(raw_db.upper(), raw_db.upper())
            info["sid"]         = info["sid"]         or rfcsi.get("RFCSYSID", "").strip()
            info["hostname"]    = info["hostname"]    or (rfcsi.get("RFCHOST2", "") or rfcsi.get("RFCHOST", "")).strip()
            info["os_type"]     = info["os_type"]     or rfcsi.get("RFCOPSYS", "").strip()
            info["db_type"]     = info["db_type"]     or db_norm
            info["kernel"]      = info["kernel"]      or rfcsi.get("RFCKERNRL", "").strip()
            info["sap_release"] = info["sap_release"] or rfcsi.get("RFCSAPRL", "").strip()
            rfcip = (rfcsi.get("RFCIPV6ADDR", "") or
                     rfcsi.get("RFCIPADDR", "")).strip()
            if rfcip:
                info["ip"] = rfcip
            info["sysinfo_source"] = "rfcsi_anon"
            rfcsi_ok = True
            if info["sid"]:
                tag = info["sid"]
            print(f"[+] {tag}: RFCSI_ANON (Stage 0, {host}:{gw_port}): "
                  f"SID={info['sid'] or '?'}, "
                  f"Host={info['hostname'] or '?'}, "
                  f"OS={info['os_type'] or '?'}, "
                  f"DB={info['db_type'] or '?'}, "
                  f"Kernel={info['kernel'] or '?'}, "
                  f"Release={info['sap_release'] or '?'}")
            try:
                emit_finding(
                    "INFO", tag,
                    f"Pre-auth kernel/hostname leak via anonymous "
                    f"RFC_SYSTEM_INFO on {host}:{gw_port} — "
                    f"SID={info['sid'] or '?'}, "
                    f"Host={info['hostname'] or '?'}, "
                    f"Kernel={info['kernel'] or '?'}",
                    ref="rfc.system_info.leak",
                    attack_capability="recon.rfc_system_info_leak")
            except Exception:
                pass
        elif verbose:
            _err = (rfcsi or {}).get("error", "unknown")
            print(f"[*] {tag}: RFCSI anonymous probe (Stage 0) skipped/"
                  f"failed on {host}:{gw_port} — {_err}; falling back "
                  f"to legacy chain")

    # If Stage 0 already got SID + hostname + kernel we can skip the
    # legacy 3-method chain entirely — it's slower and produces the
    # same fields.  Anything else missing (rare on modern kernels) is
    # picked up by the SAPControl / public_info stages further down.
    if rfcsi_ok and info["sid"] and info["hostname"] and info["kernel"]:
        result = {"status": "rfcsi_anon", "methods_tried": ["rfcsi_anon"],
                   "methods_success": ["rfcsi_anon"]}
        status = "rfcsi_anon"
    else:
        try:
            result = probe_sap_system(host, gw_port, timeout=rfc_timeout,
                                      verbose=verbose, router=router_tuple)
            status = result.get("status", "unknown")

            # Extract from standard RFCSI_EXPORT fields — only fill blanks so
            # a successful Stage 0 result isn't clobbered by the legacy chain.
            if status in ("rfc_success", "info_extracted", "partial_info",
                           "ok", "partial"):
                info["sid"] = info["sid"] or result.get("RFCSYSID", "").strip()
                info["hostname"] = info["hostname"] or (
                    result.get("RFCHOST2", "") or
                    result.get("RFCHOST", "")).strip()
                info["os_type"] = info["os_type"] or result.get("RFCOPSYS", "").strip()
                info["db_type"] = info["db_type"] or result.get("RFCDBSYS", "").strip()
                info["kernel"] = info["kernel"] or result.get("RFCKERNRL", "").strip()
                info["sap_release"] = info["sap_release"] or result.get("RFCSAPRL", "").strip()
                rfcip = (result.get("RFCIPV6ADDR", "") or
                         result.get("RFCIPADDR", "")).strip()
                if rfcip and not info.get("ip"):
                    info["ip"] = rfcip

            # Fallback: extract from gateway error parsing fields (chipik method).
            # These are populated when the v6/v2 full RFCSI parse fails but the
            # gateway still leaks info in error messages.
            if not info["sid"]:
                # Try to derive SID from hostname (format: hostname_SID_NN or just SID in gw name)
                gw_name = result.get("gateway_name", "")  # e.g. "sapgw00"
                hostname_full = result.get("hostname", "")  # e.g. "s4hanadev.mooo.com"
                if hostname_full and not info["hostname"]:
                    info["hostname"] = hostname_full.split(".")[0]  # short hostname
            if not info["kernel"]:
                info["kernel"] = result.get("kernel_release", "").strip()
            if not info["os_type"]:
                info["os_type"] = result.get("os_hint", "").strip()
            if not info["sap_release"]:
                info["sap_release"] = result.get("sap_release_approx", "").strip()
            # Try to extract SID from hostname pattern: <host>_<SID>_<inst>
            # or from the hostname itself if it follows SAP naming conventions
            if not info["sid"] and info["hostname"]:
                hn = info["hostname"].lower()
                # Common SAP naming: the SID is often embedded, e.g. "s4hanadev" -> S4H
                # Check instance number from result
                inst_nr = result.get("instance_number", "")
                gw_svc = result.get("gw_service", "")  # e.g. "sapgw00"
                if gw_svc and gw_svc.startswith("sapgw"):
                    inst_nr = inst_nr or gw_svc[5:]

            # Record legacy chain as the source ONLY when Stage 0 didn't
            # already claim provenance and we got at least the SID.
            if not info["sysinfo_source"] and info["sid"]:
                info["sysinfo_source"] = "rfc_system_info_legacy"

            if info["sid"] or info["hostname"] or info["kernel"]:
                # Update tag with discovered SID for subsequent messages
                if info["sid"]:
                    tag = info["sid"]
                print(f"[+] {tag}: RFC_SYSTEM_INFO ({status}): SID={info['sid'] or '?'}, "
                      f"Host={info['hostname'] or '?'}, OS={info['os_type'] or '?'}, "
                      f"DB={info['db_type'] or '?'}, Kernel={info['kernel'] or '?'}, "
                      f"Release={info['sap_release'] or '?'}")
                # Info-level ATT&CK-tagged finding so the heatmap lights
                # TA0043 Reconnaissance / TA0007 Discovery on the very
                # first thing SAPMAP does against a target.  Skips when
                # nothing meaningful leaked (pure gateway-alive result).
                # Stage 0 already emitted an equivalent finding when it
                # fired, so don't double-emit on its success path.
                if not rfcsi_ok:
                    try:
                        emit_finding(
                            "INFO", tag,
                            f"Pre-auth kernel/hostname leak via RFC_SYSTEM_INFO "
                            f"({status}) on {host}:{gw_port} — "
                            f"SID={info['sid'] or '?'}, "
                            f"Host={info['hostname'] or '?'}, "
                            f"Kernel={info['kernel'] or '?'}",
                            ref="rfc.system_info.leak",
                            attack_capability="recon.rfc_system_info_leak")
                    except Exception:
                        pass
            else:
                methods = result.get("methods_tried", [])
                methods_ok = result.get("methods_success", [])
                print(f"[!] {tag}: RFC_SYSTEM_INFO: no data extracted (status={status}, "
                      f"methods tried={methods}, success={methods_ok})")

        except Exception as e:
            print(f"[-] {tag}: RFC_SYSTEM_INFO error on {host}:{gw_port}: {e}")
            logger.debug(f"RFC_SYSTEM_INFO failed for {host}:{gw_port}: {e}")
            result = {"status": "error", "methods_tried": [], "methods_success": []}
            status = "error"

    # --- Issue #167: SNC posture classifier --------------------------------
    # 8-value taxonomy written to info['snc_posture'] (the shipping layer
    # then mirrors it onto SAPNode.snc_posture via _apply).  Values:
    #   ''                          — classifier did not run (out-of-gate)
    #   'no_sap_signal'             — classifier ran; plain blank + 4800 closed
    #   'none'                      — plain RFCSI SID; 4800 closed (no SNC)
    #   'optional'                  — plain RFCSI SID; 4800 open
    #   'enforced_no_creds'         — plain blocked; 4800 open; our-side can't
    #                                  attempt SNC-auth (no creds, no partner,
    #                                  no SNC posture, reach-hint blocks,
    #                                  rate-limited after a prior failure)
    #   'enforced_handshake_failed' — SNC-auth tried; crypto/handshake rejected
    #   'enforced_logon_failed'     — SNC-auth tried; app-layer logon rejected
    #   'reachable_auth'            — SNC-auth succeeded with real creds
    #                                  (SID/host/kernel merged into info,
    #                                   sysinfo_source promoted to
    #                                   'rfcsi_snc_auth')
    #
    # Gated on gw_port in the canonical gateway range (3300-3399) — non-
    # gateway ports (80/443/4800 themselves) are left at posture=''.
    # SAProuter is handled by _tcp_reach's own tunnel path, so we no
    # longer skip the classifier when a router is set (the previous
    # block did, which left router'd SNC-only targets permanently
    # mislabelled as "dead").
    info["snc_posture"] = ""
    info["snc_port_open"] = False
    info["snc_gw_port"] = None

    if 3300 <= gw_port <= 3399:
        snc_gw_port = 4800 + (gw_port - 3300)
        info["snc_gw_port"] = snc_gw_port

        # Skip the 4800 probe when the gateway itself is dark — saves N*M
        # wasted probes on a /24 of silent IPs.  "Gateway alive" is
        # already implied by anything in info (a SID or hostname means
        # a probe answered); otherwise a cheap _tcp_reach on gw_port
        # confirms.
        gateway_alive = bool(info.get("sid") or info.get("hostname")) or \
            _tcp_reach(host, gw_port, timeout=timeout, saprouter=saprouter)

        if gateway_alive:
            snc_port_open = _tcp_reach(
                host, snc_gw_port, timeout=timeout, saprouter=saprouter)
            info["snc_port_open"] = snc_port_open
            sid_found = bool(info.get("sid"))

            if sid_found and not snc_port_open:
                posture = "none"
            elif sid_found and snc_port_open:
                posture = "optional"
            elif not sid_found and not snc_port_open:
                posture = "no_sap_signal"
            else:
                # Plain probe blocked, 4800 open — try SNC-auth if we can.
                posture = _try_snc_auth_classify(
                    host=host,
                    inst_nr=(gw_port - 3300),
                    snc_partnername=snc_partnername,
                    creds=creds,
                    saprouter=saprouter,
                    timeout=timeout,
                    state=state,
                    info=info,
                    sid_hint=sid_hint,
                )

            info["snc_posture"] = posture

            # Preserve the legacy 'snc_required' sysinfo_source marker for
            # the enforced-no-creds / enforced-*-failed branches so
            # downstream consumers that pin this string stay green.  The
            # 'reachable_auth' branch promoted to 'rfcsi_snc_auth' already
            # inside _try_snc_auth_classify.
            if (posture in ("enforced_no_creds",
                            "enforced_handshake_failed",
                            "enforced_logon_failed")
                    and not info.get("sysinfo_source")):
                info["sysinfo_source"] = "snc_required"
                info["snc_required"] = True

            # Operator-facing one-liner.
            if posture == "enforced_no_creds":
                print(f"[!] {tag}: SNC posture = enforced_no_creds — plain "
                      f"RFCSI blocked, SNC gateway open on {host}:{snc_gw_port}; "
                      f"configure SNC + credentials or activate a looted PSE "
                      f"to attempt an SNC-authed probe.")
            elif posture == "enforced_handshake_failed":
                print(f"[!] {tag}: SNC posture = enforced_handshake_failed — "
                      f"SNC transport refused on {host}:{snc_gw_port} "
                      f"(crypto/PSE/GSS mismatch).")
            elif posture == "enforced_logon_failed":
                print(f"[!] {tag}: SNC posture = enforced_logon_failed — "
                      f"SNC transport OK on {host}:{snc_gw_port}; app-layer "
                      f"logon rejected (wrong credentials).")
            elif posture == "reachable_auth":
                print(f"[+] {tag}: SNC posture = reachable_auth — "
                      f"RFC_SYSTEM_INFO via SNC on {host}:{snc_gw_port} "
                      f"returned SID={info.get('sid','?')}, "
                      f"Host={info.get('hostname','?')}, "
                      f"Kernel={info.get('kernel','?')}.")

            # One INFO finding per classifier pass — never two.  The
            # previous rfc.system_info.snc_required emit is subsumed here
            # with the posture encoded in the ref slug so filters can
            # distinguish the sub-cases.
            if posture:
                try:
                    emit_finding(
                        "INFO", tag,
                        f"SNC posture: {posture} on {host}:{snc_gw_port} "
                        f"(gw={gw_port}) — see README SNC Posture "
                        f"Classification for operator action.",
                        ref=f"rfc.system_info.snc_posture.{posture}",
                        attack_capability="recon.rfc_system_info_leak")
                except Exception:
                    pass

    # Build ordered instance number list for SAPControl queries
    _seen = set()
    ordered_nrs = []
    for nr in (instance_nrs or []):
        n = int(nr) if isinstance(nr, str) and nr.isdigit() else nr
        if isinstance(n, int) and n not in _seen:
            _seen.add(n)
            ordered_nrs.append(n)
    if 3300 <= gw_port <= 3399:
        gw_nr = gw_port % 100
        if gw_nr not in _seen:
            _seen.add(gw_nr)
            ordered_nrs.append(gw_nr)
    # Only guess instance 00 as a LAST RESORT — when neither an explicit
    # operator instance nor a gateway-derived one is known.  Previously 00
    # was force-added whenever it wasn't already present, so a system the
    # operator added at e.g. inst 90 also probed inst-00 default ports
    # (8000/44300/…); on a shared host that parsed a *different* co-located
    # system's /sap/public/info and cross-contaminated the node (issue #89
    # point B).  A genuine inst-00 system is still discovered via its own
    # gateway, so nothing is lost.
    if not ordered_nrs:
        ordered_nrs.append(0)

    # Query SAPControl SOAP on 5XX13 for SID, DB type, and ABAP/JAVA detection.
    # Always run this even if SID/db_type are known, because the ABAP/JAVA
    # stack detection (is_abap, is_java) only comes from SAPControl properties.
    # Accumulate HTTP/HTTPS ports discovered across instances.
    #
    # CRITICAL: only honor the ABAP/JAVA flags when the SID returned by THIS
    # SAPControl matches the SID we already established for the current
    # enrichment context.  On hosts that run multiple SIDs (e.g. SM1 at inst
    # 00-01 and SJ1 at inst 02-03 on the same box) we'd otherwise OR SM1's
    # ABAP flag into SJ1's info dict, mis-labelling SJ1 as ABAP+JAVA.
    info.setdefault("http_ports", {})   # {inst_nr: (http_port, https_port)}
    # #248 — authoritative SAP INSTANCE_NAME per instance_nr ("ASCS01", etc.).
    # Threaded through to the node-build site so recompute_instance_roles can
    # prefer the SAP name over port-fingerprint inference.
    info.setdefault("instance_names", {})
    sc_to = min(timeout, 5 if saprouter else 3)

    # Fire all SAPControl probes in parallel — each is an independent SOAP
    # call on a different port (5XX13).  Wall-clock drops from sum-of-all
    # to max-of-slowest (typically 7s instead of 16s for 3 instances).
    from concurrent.futures import ThreadPoolExecutor as _SCPool
    _sc_futures = {}
    _sc_pool = _SCPool(max_workers=min(len(ordered_nrs), 5))
    for inst_nr in ordered_nrs:
        sc_port = 50000 + inst_nr * 100 + 13
        _sc_futures[inst_nr] = _sc_pool.submit(
            _query_sapcontrol_sid, host, sc_port,
            timeout=sc_to, saprouter=saprouter)

    # Process results in priority order (ordered_nrs) to respect SID
    # precedence and early-exit logic.
    for inst_nr in ordered_nrs:
        sc_port = 50000 + inst_nr * 100 + 13
        try:
            sid, is_java, is_abap, db_type, icm_http, icm_https, _inst_name = \
                _sc_futures[inst_nr].result()
        except Exception:
            continue
        if sid and not info["sid"]:
            info["sid"] = sid
            tag = sid
            print(f"[+] {tag}: SID from SAPControl ({host}:{sc_port}): {sid}")
        sid_matches = (
            (sid and info["sid"] and sid.upper() == info["sid"].upper())
            or (sid and not info["sid"])
        )
        if (is_java or is_abap) and not sid_matches:
            print(f"[*] {info['sid'] or tag}: ignoring stack reading from "
                  f"{host}:{sc_port} — that SAPControl reports SID={sid} "
                  f"(different system on the same host)")
        elif is_java or is_abap:
            info["_is_java"] = info.get("_is_java", False) or is_java
            info["_is_abap"] = info.get("_is_abap", False) or is_abap
            decided_by = getattr(_query_sapcontrol_sid,
                                   "_last_decided_by", "")
            print(f"[+] {tag}: Stack from SAPControl ({host}:{sc_port}):"
                  f"{'  [ABAP]' if is_abap else ''}"
                  f"{'  [JAVA]' if is_java else ''}"
                  f"  (SID match{', ' + decided_by if decided_by else ''})")
        if db_type and not info["db_type"] and sid_matches:
            info["db_type"] = db_type
            print(f"[+] {tag}: DB type from SAPControl ({host}:{sc_port}): "
                  f"{db_type}")
        if (icm_http or icm_https) and sid_matches:
            info["http_ports"][inst_nr] = (icm_http, icm_https)
            bits = []
            if icm_http:  bits.append(f"HTTP:{icm_http}")
            if icm_https: bits.append(f"HTTPS:{icm_https}")
            print(f"[+] {tag}: ICM ports for instance {inst_nr:02d} "
                  f"from SAPControl ({host}:{sc_port}): {', '.join(bits)}")
        if _inst_name and sid_matches:
            # #248 — authoritative SAP INSTANCE_NAME for this instance.
            info["instance_names"][inst_nr] = _inst_name
        if (info["sid"] and info["db_type"]
                and info.get("_is_java") and info.get("_is_abap")):
            break
    _sc_pool.shutdown(wait=False)

    # /sap/public/info pre-auth fingerprint — fills any RFCSI fields the
    # gateway probe couldn't extract.  ABAP-only ICF service: a Java
    # stack returns 404 on this path, so we skip when SAPControl has
    # already pinned the stack to Java-only.  When SAPControl never
    # exposed an ICM port (firewalled, no SAPControl, …) fall back to
    # the standard ABAP ICM defaults (80NN and 5XX80).
    is_java_only = info.get("_is_java") and not info.get("_is_abap")
    if is_java_only:
        print(f"[*] {tag}: skipping /sap/public/info — SAPControl reports "
              f"Java-only stack (ABAP ICF path not bound)")
    else:
        # Each candidate: (inst_nr, port, source, use_https).  For every
        # SAPControl-reported HTTP port we ALSO queue an HTTPS attempt
        # on the same port — covers the common case where SAPControl
        # advertises port 80NN as "HTTP" but ICM is actually configured
        # for TLS-only on that slot.
        pi_targets = []
        for inst_nr, (http_p, https_p) in (
                info.get("http_ports") or {}).items():
            if http_p:
                pi_targets.append((inst_nr, int(http_p), "sapcontrol",       False))
                pi_targets.append((inst_nr, int(http_p), "sapcontrol-tls",   True))
            if https_p:
                pi_targets.append((inst_nr, int(https_p), "sapcontrol-https", True))
        if not pi_targets:
            for inst_nr in ordered_nrs:
                # ABAP HTTP defaults
                pi_targets.append((inst_nr, 8000 + inst_nr,         "default-80NN",  False))
                pi_targets.append((inst_nr, 50080 + inst_nr * 100,  "default-5XX80", False))
                # ABAP HTTPS defaults (443NN and 5XX01)
                pi_targets.append((inst_nr, 44300 + inst_nr,        "default-443NN", True))
                pi_targets.append((inst_nr, 50001 + inst_nr * 100,  "default-5XX01", True))
            print(f"[*] {tag}: SAPControl exposed no ICM HTTP port — "
                  f"falling back to default ICM ports "
                  f"({', '.join(f'{p}({chr(115) if h else chr(104)})' for _, p, _, h in pi_targets)}) "
                  f"for /sap/public/info")
        else:
            def _fmt_target(t):
                _, p, _src, h = t
                return f"{p}(https)" if h else f"{p}(http)"
            print(f"[*] {tag}: probing /sap/public/info on "
                  f"{len(pi_targets)} ICM port(s) from SAPControl: "
                  f"{', '.join(_fmt_target(t) for t in pi_targets)}")
        if include_web_ports:
            # A Web Dispatcher commonly fronts services on the standard web
            # ports; probe 80/443 too (issue #89 point A).  Scoped to the
            # operator-initiated manual-add / re-run paths — the automatic
            # scan already covers 80/443 via WELL_KNOWN_WD_PORTS, so this
            # avoids two redundant probes per host there.  inst_nr=0 here is
            # a log placeholder only (these ports are not instance-derived).
            _have = {(p, h) for _, p, _s, h in pi_targets}
            for wp, whttps, wsrc in ((80, False, "default-http"),
                                     (443, True, "default-https")):
                if (wp, whttps) not in _have:
                    pi_targets.append((0, wp, wsrc, whttps))
                    print(f"[*] {tag}: also probing standard web port "
                          f"{wp}({'s' if whttps else 'h'}) for "
                          f"/sap/public/info (issue #89)")
        pi_to = min(timeout, 5)
        any_success = False
        for inst_nr, port, port_src, use_https in pi_targets:
            scheme = "https" if use_https else "http"
            print(f"[*] {tag}: GET {scheme}://{host}:{port}/sap/public/info "
                  f"(inst {inst_nr:02d}, source={port_src}, "
                  f"timeout={pi_to}s)"
                  f"{' via SAProuter' if saprouter else ''}")
            pi = query_public_info(host, port, timeout=pi_to,
                                    saprouter=saprouter,
                                    use_https=use_https)
            status = getattr(query_public_info, "_last_status", "?")
            if not pi:
                # An HTTP response (any status) is still proof of a live web
                # service on this port — record it as a qualified web
                # endpoint even though we couldn't parse RFCSI (issue #89
                # point C).  Only when we actually got HTTP back
                # (http_404/http_503/http_200_no_rfcsi), NOT on a transport
                # failure (connect_failed/no_response/error).
                if str(status).startswith("http_"):
                    info.setdefault("alive_http_ports", []).append({
                        "inst_nr": inst_nr, "port": port,
                        "https": use_https, "status": status})
                    print(f"[~] {tag}: /sap/public/info "
                          f"({scheme}://{host}:{port}): {status} — HTTP "
                          f"service present, qualifying port")
                else:
                    print(f"[-] {tag}: /sap/public/info "
                          f"({scheme}://{host}:{port}): {status}")
                continue
            for k in ("sid", "hostname", "os_type", "db_type",
                       "kernel", "kernel_patch", "sap_release", "ip"):
                if pi.get(k) and not info.get(k):
                    info[k] = pi[k]
            if pi.get("db_host") and not info.get("db_host"):
                info["db_host"] = pi["db_host"]
            if pi.get("timezone") and not info.get("timezone"):
                info["timezone"] = pi["timezone"]
            if info["sid"]:
                tag = info["sid"]
            # /sap/public/info answering is a positive ABAP signal — Java
            # stacks don't bind this ICF path.
            info["_is_abap"] = True
            info["_public_info_source"] = f"{scheme}://{host}:{port}"
            any_success = True
            print(f"[+] {tag}: /sap/public/info ({scheme}://{host}:{port}): "
                  f"SID={pi.get('sid') or '?'}, "
                  f"Host={pi.get('hostname') or '?'}, "
                  f"OS={pi.get('os_type') or '?'}, "
                  f"DB={pi.get('db_type') or '?'}, "
                  f"Kernel={pi.get('kernel') or '?'}, "
                  f"Release={pi.get('sap_release') or '?'}"
                  + (f", DBHost={pi['db_host']}" if pi.get('db_host')
                     else "")
                  + (f", TZ={pi['timezone']}" if pi.get('timezone')
                     else ""))
            break
        if not any_success and pi_targets:
            print(f"[-] {tag}: /sap/public/info exhausted "
                  f"{len(pi_targets)} candidate port(s) — no usable "
                  f"response")

    # SID still unknown?  Fall back to the DIAG dispatcher probe on 32XX.
    # This is the only metadata channel left when the gateway (33XX) and
    # SAPControl (5XX13) are both firewalled but the dispatcher port is
    # reachable — the DIAG init response embeds "<SID>/<host>_<SID>_<NN>",
    # and the pysap-style login-screen scrape additionally extracts the
    # DBNAME item as a SID.  Both paths are router-aware.
    if not info["sid"]:
        diag_to = min(timeout, 6 if saprouter else 3)
        for inst_nr in ordered_nrs:
            disp_port = 3200 + inst_nr
            print(f"[*] {tag}: Probing DIAG dispatcher {host}:{disp_port}"
                  f"{' via SAProuter' if saprouter else ''} "
                  f"for SID (timeout={diag_to}s) ...")
            sid, disp_host, disp_inst = _query_diag_dispatcher_info(
                host, disp_port, timeout=diag_to, saprouter=saprouter)
            if sid:
                info["sid"] = sid
                tag = sid
                if disp_host and not info["hostname"]:
                    info["hostname"] = disp_host
                print(f"[+] {tag}: SID from DIAG dispatcher "
                      f"({host}:{disp_port}): SID={sid}, "
                      f"Host={disp_host or '?'}, Inst={disp_inst or '?'}")
                break
            else:
                print(f"[-] {tag}: DIAG {host}:{disp_port} yielded no SID")

    # Still no SID?  Try the MS HTTP port (81XX) as a second fallback.
    # This is the path for systems where 32XX is firewalled but 36XX /
    # 39XX (message server) is open — the MS HTTP port on the same
    # instance serves /msgserver/text/logon anonymously and its body
    # contains "<host>_<SID>_<NN>" plus a "release N (SID)" banner.
    if not info["sid"]:
        ms_to = min(timeout, 6 if saprouter else 3)
        for inst_nr in ordered_nrs:
            ms_port = 8100 + inst_nr
            print(f"[*] {tag}: Probing MS HTTP {host}:{ms_port}"
                  f"{' via SAProuter' if saprouter else ''} "
                  f"for SID (timeout={ms_to}s) ...")
            sid, ms_host, ms_inst = _query_ms_http_info(
                host, inst_nr, timeout=ms_to, saprouter=saprouter)
            if sid:
                info["sid"] = sid
                tag = sid
                if ms_host and not info["hostname"]:
                    info["hostname"] = ms_host
                print(f"[+] {tag}: SID from MS HTTP "
                      f"({host}:{ms_port}): SID={sid}, "
                      f"Host={ms_host or '?'}, Inst={ms_inst or '?'}")
                break
            else:
                print(f"[-] {tag}: MS HTTP {host}:{ms_port} yielded no SID")

    # If OS still unknown, try SAPControl GetProcessList (.EXE = Windows)
    if not info["os_type"]:
        for inst_nr in ordered_nrs:
            sc_port = 50000 + inst_nr * 100 + 13
            os_type = _query_sapcontrol_os(host, sc_port, timeout=sc_to,
                                           saprouter=saprouter)
            if os_type:
                info["os_type"] = os_type
                print(f"[+] {tag}: OS type from SAPControl ({host}:{sc_port}): "
                      f"{os_type}")
                break

    # Last resort: infer DB from product name
    if not info["db_type"]:
        try:
            product = result.get("sap_product", "")
            if "HANA" in product.upper():
                info["db_type"] = "HDB"
                print(f"[!] {tag}: DB type inferred from product name '{product}'"
                      f" (weak heuristic, may be wrong)")
        except Exception:
            pass

    # SAPControl.GetProcessList — reliably reports the HANA engine
    # processes (hdbnameserver / hdbindexserver / hdbdaemon / …) when
    # HDB is co-hosted with the AS.  Kernel 9.16 (S/4 2025) sometimes
    # ships without the ``Database`` property in GetInstanceProperties,
    # so this is the fastest confirmatory signal we have short of
    # opening a HANA SQL socket.  Runs on every SAPControl port we
    # already discovered — stops at the first hit.
    if not info["db_type"]:
        for inst_nr in ordered_nrs:
            _inst_str = str(inst_nr) if not isinstance(inst_nr, str) else inst_nr
            if not _inst_str.isdigit():
                continue
            sc_port = 50000 + int(_inst_str) * 100 + 13
            names = _query_sapcontrol_process_names(
                host, sc_port, timeout=min(timeout, 3),
                saprouter=saprouter)
            if names and _detect_hdb_from_process_names(names):
                info["db_type"] = "HDB"
                hits = [n for n in names
                         if any((n or "").lower().startswith(m)
                                for m in _HDB_PROCESS_MARKERS)]
                print(f"[+] {tag}: HANA detected via SAPControl "
                      f"GetProcessList ({host}:{sc_port}) — "
                      f"{len(hits)} HDB process(es): "
                      f"{', '.join(hits[:4])}"
                      f"{' …' if len(hits) > 4 else ''}")
                break

    # Probe HANA SQL ports on the same host (3XX13/3XX15 where XX = instance).
    # Broadened from the original 0-3 range: HANA is often installed
    # on a dedicated instance nr outside the AS range (common: 00/02
    # for SoH, 30/40/50 for isolated HDB slots).  We union the
    # dispatcher-derived instance nrs with a standing candidate list
    # so DEDICATED-HANA deployments still get caught.
    if not info["db_type"]:
        import socket
        inst_candidates = set()
        # Anything the port scanner already saw as a dispatcher is a
        # strong candidate.
        for _n in ordered_nrs:
            _ns = str(_n) if not isinstance(_n, str) else _n
            if _ns.isdigit():
                inst_candidates.add(int(_ns))
        # Standing candidates: 0-9 (typical AS range) plus 30/40/50
        # (common dedicated-HDB slots).
        inst_candidates.update(range(0, 10))
        inst_candidates.update({30, 40, 50})
        if gw_port and 3300 <= gw_port <= 3399:
            inst_candidates.add(gw_port - 3300)
        for inst in sorted(inst_candidates):
            for port_offset in (13, 15):
                hana_port = 30000 + inst * 100 + port_offset
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(1)
                    s.connect((host, hana_port))
                    s.close()
                    info["db_type"] = "HDB"
                    print(f"[+] {tag}: HANA detected: port {hana_port} is open "
                          f"(instance {inst:02d})")
                    break
                except Exception:
                    pass
            if info["db_type"]:
                break

    return info


def _query_sapcontrol_sid(host: str, port: int, timeout: float = 3,
                          saprouter: str = "") -> tuple:
    """Quick SAPControl SOAP query to extract SID, system type, and DB type.

    Returns (sid, is_java, is_abap, db_type, http_port, https_port, inst_name)
    tuple.  http_port / https_port come from the 'ICM' / 'ICMS' properties
    (URLs like 'HTTP://host:50200/...'), 0 when not present.  Java stacks
    always publish these; ABAP stacks publish them too when ICM is configured.
    inst_name is the raw INSTANCE_NAME (e.g. "ASCS01", "DVEBMGS00"),
    authoritative for the SAP instance role (#248), empty when not surfaced.
    """
    import re as _re
    sid = ""
    is_java = False
    is_abap = False
    db_type = ""
    http_port = 0
    https_port = 0
    inst_name = ""

    # Map SAPControl "Database" values to RFCDBSYS-style codes
    _DB_MAP = {
        "sapdb": "ADA", "maxdb": "ADA", "ada": "ADA",
        "hdb": "HDB", "hana": "HDB",
        "ora": "ORA", "oracle": "ORA",
        "mss": "MSS", "mssql": "MSS",
        "db6": "DB6", "db2": "DB6",
    }

    try:
        if saprouter:
            from sap_saprouter import connect_through_saprouter
            sock = connect_through_saprouter(
                saprouter + f"/H/{host}/S/{port}",
                timeout=timeout, talk_mode=1,
            )
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))
        body = (
            '<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">'
            '<SOAP-ENV:Body><ns1:GetInstanceProperties xmlns:ns1="urn:SAPControl">'
            '</ns1:GetInstanceProperties></SOAP-ENV:Body></SOAP-ENV:Envelope>'
        )
        req = (
            f"POST / HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Content-Type: text/xml\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"\r\n{body}"
        )
        sock.sendall(req.encode())
        resp = b""
        try:
            while len(resp) < 32768:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
        except socket.timeout:
            pass
        sock.close()
        text = resp.decode("utf-8", errors="replace")

        # Build property dict
        props = _re.findall(r'<property>([^<]+)</property>', text)
        vals = _re.findall(r'<value>([^<]*)</value>', text)
        prop_dict = dict(zip(props, vals))

        # 1. SAPSYSTEMNAME (best source)
        if "SAPSYSTEMNAME" in prop_dict:
            sid = prop_dict["SAPSYSTEMNAME"].strip()

        # 2. DB Connection string fallback: DBName=XXX
        if not sid:
            for key in ("ABAP DB Connection", "J2EE DB Connection"):
                val = prop_dict.get(key, "")
                m = _re.search(r'DBName=(\w+)', val)
                if m:
                    sid = m.group(1).strip()
                    break

        # Extract database type from connection strings or standalone property
        # Format: "Database=SAPDB,DBHost=...,DBName=..." in ABAP/J2EE DB Connection
        for key in ("ABAP DB Connection", "J2EE DB Connection"):
            val = prop_dict.get(key, "")
            m = _re.search(r'Database=(\w+)', val)
            if m:
                raw_db = m.group(1).strip()
                db_type = _DB_MAP.get(raw_db.lower(), raw_db.upper())
                break
        # Fallback: standalone "Database" property
        if not db_type:
            raw_db = prop_dict.get("Database", "").strip()
            if raw_db:
                db_type = _DB_MAP.get(raw_db.lower(), raw_db.upper())

        # Detect ABAP vs JAVA — INSTANCE_NAME prefix is authoritative
        # because some kernels expose an empty "ABAP WP Table" key on
        # Java-only instances, which used to mis-classify clean Java
        # systems as "ABAP+JAVA" (seen on SJ1: J02 + SCS03 cluster).
        # Also captured for the per-instance SAP role (#248).
        inst_name = (prop_dict.get("INSTANCE_NAME", "") or "").strip()
        # ABAP-side instance prefixes:
        #   D / DVEBMGS = ABAP application server
        #   ASCS         = ABAP Central Services
        # Java-side instance prefixes:
        #   J / SCS / ERS = Java application server / Central Services /
        #                   Enqueue Replication Server (Java-side)
        ABAP_PREFIXES = ("DVEBMGS", "ASCS", "D")
        JAVA_PREFIXES = ("SCS", "ERS", "J")
        decided_by = ""
        if inst_name:
            # Order matters: check longer prefixes first so DVEBMGS isn't
            # caught by D, and SCS isn't caught by S-anything.
            if any(inst_name.startswith(p) for p in JAVA_PREFIXES):
                is_java = True
                decided_by = f"INSTANCE_NAME={inst_name!r} (Java prefix)"
            elif any(inst_name.startswith(p) for p in ABAP_PREFIXES):
                is_abap = True
                decided_by = f"INSTANCE_NAME={inst_name!r} (ABAP prefix)"
            else:
                # INSTANCE_NAME present but unknown prefix — fall back
                if "ABAP WP Table" in prop_dict:
                    is_abap = True
                    decided_by = (f"INSTANCE_NAME={inst_name!r} (unknown "
                                   f"prefix); 'ABAP WP Table' present")
                if any("J2EE" in p for p in prop_dict):
                    is_java = True
                    decided_by = (f"INSTANCE_NAME={inst_name!r} (unknown "
                                   f"prefix); J2EE keys present")
        else:
            # Fallback when INSTANCE_NAME is missing — older kernels and
            # half-initialised instances occasionally hide it.
            if "ABAP WP Table" in prop_dict:
                is_abap = True
                decided_by = "no INSTANCE_NAME; 'ABAP WP Table' key present"
            if any("J2EE" in p for p in prop_dict):
                is_java = True
                decided_by = "no INSTANCE_NAME; J2EE keys present"
        # Stash for callers that want to log the reasoning.  Not part of
        # the public tuple return because legacy callers don't unpack it.
        _query_sapcontrol_sid._last_decided_by = decided_by

        # Extract HTTP / HTTPS ports from the ICM and ICMS URL properties
        # (e.g. "HTTP://sapsjj:50200/sap/admin/public/index.html").
        for key, attr in (("ICM", "http_port"), ("ICMS", "https_port")):
            url = prop_dict.get(key, "")
            m = _re.search(r'://[^/:]+:(\d+)', url)
            if m:
                val = int(m.group(1))
                if attr == "http_port":
                    http_port = val
                else:
                    https_port = val

    except Exception:
        pass
    return (sid, is_java, is_abap, db_type, http_port, https_port, inst_name)


def query_public_info(host: str, http_port: int,
                       timeout: float = 5,
                       saprouter: str = "",
                       use_https: bool = False) -> dict:
    """GET /sap/public/info on an ABAP ICM port — returns parsed system info.

    `/sap/public/info` is an ICF service on NetWeaver ABAP that returns
    a SOAP envelope wrapping RFCSI_EXPORT (same shape as authenticated
    RFC_SYSTEM_INFO), pre-auth on most kernels.  Java stacks do not bind
    this path (404), so a successful parse is also a positive ABAP
    signal.

    Pass ``use_https=True`` to wrap the socket in TLS (with cert
    verification disabled — SAP ICM self-signs by default).  Useful
    when SAPControl reports the HTTPS port, or when an operator has
    swapped a normally-HTTP port to TLS-only.

    Returns dict with whichever keys were populated: sid, hostname,
    os_type, db_type, kernel, sap_release, ip, db_host, timezone.
    Returns {} on any failure (port closed, non-200, non-SAP body,
    parse error).
    """
    import re as _re

    # Stash a short status code on the function object for callers that
    # want to log the failure reason.  Mirrors the
    # _query_sapcontrol_sid._last_decided_by pattern used elsewhere
    # in this module.
    query_public_info._last_status = "init"

    try:
        if saprouter:
            from sap_saprouter import connect_through_saprouter
            sock = connect_through_saprouter(
                saprouter + f"/H/{host}/S/{http_port}",
                timeout=timeout, talk_mode=1,
            )
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, http_port))
        if use_https:
            # SAP ICM almost always uses self-signed certs in non-prod
            # and even prod systems usually run an internal CA — disable
            # verification so the probe stays a low-friction info-only
            # check.  We never send credentials over this connection.
            import ssl as _ssl
            ctx = _ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = _ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        # Plain GET — ABAP ICF returns the SOAP envelope without auth on
        # most kernels.  Use HTTP/1.0 + Connection: close so the server
        # signals end-of-body by closing the socket (no chunked parsing).
        req = (
            f"GET /sap/public/info HTTP/1.0\r\n"
            f"Host: {host}:{http_port}\r\n"
            f"User-Agent: sapmap\r\n"
            f"Accept: text/xml,*/*\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        )
        sock.sendall(req.encode())
        resp = b""
        try:
            while len(resp) < 65536:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
        except socket.timeout:
            pass
        try:
            sock.close()
        except Exception:
            pass
    except (ConnectionRefusedError, OSError) as e:
        query_public_info._last_status = f"connect_failed:{type(e).__name__}"
        return {}
    except Exception as e:
        query_public_info._last_status = f"error:{type(e).__name__}"
        return {}

    if not resp:
        query_public_info._last_status = "no_response"
        return {}

    # Split header / body
    sep = resp.find(b"\r\n\r\n")
    if sep < 0:
        query_public_info._last_status = "malformed_response"
        return {}
    head = resp[:sep].decode("iso-8859-1", errors="replace")
    body_bytes = resp[sep + 4:]

    # Only accept HTTP 200.  404 = ABAP service is hidden or this is a
    # Java stack; 401 = old kernels that gate /sap/public/* behind auth
    # (pre-Note 1486029).
    status_line = head.split("\r\n", 1)[0]
    m_status = _re.search(r"HTTP/\S+\s+(\d{3})", status_line)
    http_code = m_status.group(1) if m_status else "???"
    if " 200" not in status_line:
        query_public_info._last_status = f"http_{http_code}"
        return {}
    if b"RFCSI_EXPORT" not in body_bytes and b"RFCSYSID" not in body_bytes:
        query_public_info._last_status = "http_200_no_rfcsi"
        return {}

    body = body_bytes.decode("iso-8859-1", errors="replace")

    def _field(name: str) -> str:
        # Namespace prefixes vary across kernels ("rfc:", "n0:", default).
        # Strip any namespace prefix off the tag name when matching.
        m = _re.search(
            rf'<(?:[A-Za-z0-9_]+:)?{name}(?:\s[^>]*)?>([^<]*)'
            rf'</(?:[A-Za-z0-9_]+:)?{name}>',
            body)
        return m.group(1).strip() if m else ""

    out = {
        "sid": _field("RFCSYSID"),
        "hostname": _field("RFCHOST2") or _field("RFCHOST"),
        "os_type": _field("RFCOPSYS"),
        "db_type": _field("RFCDBSYS"),
        "kernel": _field("RFCKERNRL"),
        # Issue #310 PR B — best-effort RFCKERNPL extraction so the
        # passive ICMAD (CVE-2022-22536) verdict has a kernel patch
        # level to compare against SAP Note 3123396's fix-boundary
        # table.  WARNING: RFCKERNPL is NOT in the canonical 20-field
        # RFCSI record (see tools/rfc_sysinfo.py:RFCSI_FIELDS) — it is
        # a non-standard extension that some ICM configurations / newer
        # kernels do ship in the /sap/public/info SOAP envelope, but
        # most systems will NOT include it.  On those systems the
        # passive ICMAD check correctly falls back to severity=info
        # "patch coverage unknown — run live probe to confirm".  A
        # future PR will add a Server-header patchlevel fallback for
        # the common case; until then operators on ABAP-only nodes
        # should expect the passive verdict to be "unknown" until
        # they opt into the invasive smuggle probe.
        "kernel_patch": _field("RFCKERNPL"),
        "sap_release": _field("RFCSAPRL"),
        "ip": _field("RFCIPV6ADDR") or _field("RFCIPADDR"),
        "db_host": _field("RFCDBHOST"),
        "timezone": _field("RFCTZONE"),
    }
    query_public_info._last_status = "ok"
    return {k: v for k, v in out.items() if v}


# ---------------------------------------------------------------------------
# Web Dispatcher fingerprint
# ---------------------------------------------------------------------------
#
# CVE-2022-22536 (ICMAD) only exploits to its full chain when an HTTP
# gateway sits in front (Web Dispatcher or 3rd-party reverse proxy).
# We surface that distinction in the node model via
# ``SAPNode.is_web_dispatcher`` so the ICMAD severity logic can promote
# "patch missing" from info → high only when there's a real gateway.
#
# Confidence ladder for the signals below, strongest → weakest:
#   * server_banner          — Server: SAP Web Dispatcher <version>
#                                literally identifies the binary.  Most
#                                reliable when present, but suppressed
#                                by `icm/HTTP/server_header_suppression=1`.
#   * wdisp_admin_realm      — /sap/wdisp/admin returns 401 with
#                                WWW-Authenticate Basic realm; the
#                                /sap/wdisp/* prefix is specifically a
#                                WD admin handler (NOT bound by app-
#                                server ICMs).  Strong hint even when
#                                Server is suppressed.
#   * icm_no_server_err      — 503 + x-sap-icm-err-id: ICMENOSERVERFOUND
#                                on a path with no SRCURL match.  Both
#                                WD and ICM emit this; weaker hint
#                                without corroboration.
#   * sap_icm_err_id_present — any x-sap-icm-err-id header value is
#                                proof we're talking to a SAP ICM/WD,
#                                without telling us which.

_WD_PATTERNS = (
    (re.compile(rb"\r\nServer:\s*SAP\s+Web\s+Dispatcher", re.I),
        "server_banner"),
    # The WD's own error pages carry this comment in the body even
    # when icm/HTTP/server_header_suppression=1 strips the Server
    # header.  Most reliable signal when the WD has been hardened.
    (re.compile(rb"This\s+error\s+page\s+was\s+generated\s+by\s+SAP\s+"
                  rb"Web\s+Dispatcher", re.I),
        "error_page_comment"),
    # Both ICMENOSERVERFOUND and ICMENOSYSTEMFOUND are WD-specific
    # error IDs:
    #   ICMENOSERVERFOUND  — no app server in the load-balancing group
    #   ICMENOSYSTEMFOUND  — no wdisp/system_X matched the URI
    # Both indicate "this is a WD that knows about routing tables",
    # which app-server ICMs don't have.
    (re.compile(rb"x-sap-icm-err-id:\s*ICMENO(?:SERVER|SYSTEM)FOUND",
                  re.I),
        "icm_no_server_err"),
    # Redirect to /sap/wdisp/admin/public/default.html is also a
    # WD-specific binding — only WDs have this admin handler.
    (re.compile(rb"\r\nLocation:\s*[^\r\n]*?/sap/wdisp/admin/public/",
                  re.I),
        "wdisp_admin_redirect"),
)

_WD_VERSION_RE = re.compile(
    rb"SAP\s+Web\s+Dispatcher[\s/]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)
_KERNEL_RELEASE_RE = re.compile(
    rb"sapwebdisp[^0-9]*([0-9]{3})\b", re.I)


# PR 5e: known non-SAP Server header banners.  When the first fingerprint
# probe answers with a clear non-SAP banner, we DON'T retry the opposite
# scheme — a wrong-scheme probe against nginx isn't going to find SAP, and
# paying 2x the probe cost on every non-SAP WD-candidate port on a /24
# sweep is a real regression (review Performance #0).  The HTTPS-on-8000
# case the retry is for is characterised by EMPTY or ambiguous banners (SAP
# ICM with icm/HTTP/server_header_suppression=2) — exactly the cases this
# list does NOT short-circuit.
_KNOWN_NON_SAP_BANNER_PREFIXES = (
    "nginx", "apache", "microsoft-iis", "caddy", "cloudflare",
    "envoy", "jetty", "tomcat", "lighttpd", "haproxy", "openresty",
    "varnish", "artifactory", "gunicorn", "uvicorn", "werkzeug",
    "ecs", "awselb", "kestrel", "jsp",
)


def fingerprint_wd_with_scheme_fallback(
        host: str, port: int,
        *, is_https_first: bool,
        timeout: float = 5,
        saprouter: str = "") -> tuple[dict, bool]:
    """Fingerprint a WD/ICM candidate port, retrying with the opposite
    scheme if the first guess fails AND the result is ambiguous (PR 5e).

    Returns ``(fp_dict, is_https_used)``.

    The default WD-candidate loop guesses HTTP vs HTTPS from a hardcoded
    list (``(443, 8443, 44300, 50001)`` → TLS, everything else → plain).
    That's the SAP canonical scheme, but operators routinely override
    ``icm/server_port_<N>`` to serve TLS on a canonical-HTTP port (or
    vice versa).  Lab-verified case: S4H at ``192.168.2.209`` serves
    HTTPS on 8000 — the HTTP fingerprint fails, the port is dropped,
    wsRFC never sees it, and the operator sees a missing ICM port.

    Retry policy — the second probe fires ONLY when the first fails or
    returns an ambiguous result:

    * First probe raises → retry opposite scheme; if the second
      succeeds with a SAP signal, use it; if the second also raises,
      re-raise the first exception (preserves the current drop path).
    * First probe succeeds with ``is_wd`` OR ``is_sap_icm`` True →
      return it as-is; no retry (fast path for correctly-configured
      SAP landscapes).
    * First probe returns a clear non-SAP ``server_header`` matching a
      known non-SAP prefix (``_KNOWN_NON_SAP_BANNER_PREFIXES``) →
      return as-is; no retry.  Prevents paying 2x the probe cost on
      every nginx/apache port in a /24 sweep (PR 5e review:
      Performance #0).
    * First probe returns no SAP signal AND no clear non-SAP banner
      (ambiguous: empty / garbled / server_header suppressed) → retry
      opposite scheme; prefer the SAP-signal result if any; otherwise
      keep the first.

    The returned ``is_https_used`` drives the service label downstream
    (``wd_https`` vs ``wd_http``, ``icm_https`` vs ``icm_http``), so a
    port that was guessed HTTP but turned out to be HTTPS is tagged as
    HTTPS — and vice versa.  This is the signal the wsRFC probe reads
    at ``_ICM_LABELS`` to decide whether a port is a wsRFC candidate.
    """
    def _is_sap(fp):
        return bool(fp.get("is_wd") or fp.get("is_sap_icm"))

    def _is_clearly_non_sap(fp):
        srv = (fp.get("server_header") or "").strip().lower()
        if not srv:
            # Empty / suppressed banner is the AMBIGUOUS case — this is
            # exactly when SAP's icm/HTTP/server_header_suppression=2
            # would leave us probing blind, so we DO want to retry.
            return False
        return any(srv.startswith(b) for b in _KNOWN_NON_SAP_BANNER_PREFIXES)

    first_fp, first_exc = None, None
    try:
        first_fp = fingerprint_web_dispatcher(
            host, port, https=is_https_first, timeout=timeout,
            saprouter=saprouter)
        if _is_sap(first_fp):
            return first_fp, is_https_first
        if _is_clearly_non_sap(first_fp):
            # Clear non-SAP banner — wrong-scheme retry can't find SAP.
            # Skip the retry to keep /24 sweeps fast.
            return first_fp, is_https_first
    except Exception as e:
        first_exc = e

    # First attempt failed to find a SAP signal (or raised).  Retry
    # with the opposite scheme.
    try:
        second_fp = fingerprint_web_dispatcher(
            host, port, https=(not is_https_first), timeout=timeout,
            saprouter=saprouter)
    except Exception:
        # Both attempts raised — surface the first exception so the
        # caller's existing drop-with-reason branch behaves identically
        # to the pre-PR-5e code path.
        if first_exc is not None:
            raise first_exc
        return first_fp, is_https_first

    if _is_sap(second_fp):
        # Operator-visible log: the hardcoded HTTPS-heuristic list was
        # wrong for this port.  Naming the flip helps the operator spot
        # custom icm/server_port_<N> configs (e.g. HTTPS-on-8000) and
        # update their mental model of what the landscape looks like.
        _was = "HTTPS" if is_https_first else "HTTP"
        _now = "HTTP" if is_https_first else "HTTPS"
        print(f"[*]   {host}:{port:<6} fingerprint retry: {_was} failed, "
              f"{_now} found SAP signal — port kept (likely custom "
              f"icm/server_port_<N>)")
        return second_fp, (not is_https_first)
    # Neither scheme found SAP.  If the first raised, surface the second
    # (it's the only fp we have).  Otherwise keep the first — its
    # ``server_header`` is more informative than a garbled response from
    # the wrong-scheme probe (common: an HTTPS-only ICM answering
    # TLS alert on an HTTP probe looks like binary garbage, not a server
    # banner — the operator sees "non-SAP service (<garbage>)" which is
    # confusing; the HTTPS probe's banner is cleaner).
    if first_fp is None:
        return second_fp, (not is_https_first)
    return first_fp, is_https_first


_FP_BOGUS_PATH = "/sapmap-no-such-path-fingerprint-9b3f7c"
_SAP_ICF_PATHS = ("/sap/public/info", "/sap/public/ping", "/sap/bc/soap/rfc")


def _sap_icf_differential(path_status: dict) -> bool:
    """True when per-path HTTP statuses show a HARDENED SAP ICM.

    An SAP-specific ICF path answered non-404 (200/401/403) — i.e. the path
    is routed (``/sap/public/ping`` 200, or ``/sap/public/info`` /
    ``/sap/bc/soap/rfc`` 403 bound-but-restricted) — WHILE the deliberately
    unknown bogus path 404'd.  A non-SAP server would not selectively serve
    ``/sap/public/*``; the bogus==404 guard rejects blanket-4xx / catch-all-
    200 servers (which would 4xx/200 the bogus path too).  Live-verified on
    the SecurityBridge lab (172.31.14.107 :8000/:44300), whose ICM suppresses
    every positive banner/marker yet still routes these ICF paths.
    """
    if path_status.get(_FP_BOGUS_PATH) != 404:
        return False
    return any(path_status.get(p) in (200, 401, 403) for p in _SAP_ICF_PATHS)


def fingerprint_web_dispatcher(host: str, port: int,
                                 *, https: bool = False,
                                 timeout: float = 5,
                                 saprouter: str = "") -> dict:
    """HTTP-fingerprint a host:port pair as a Web Dispatcher.

    Returns a dict:
        {
          "is_wd": bool,        — True iff any WD-specific signal matched
          "confidence": str,    — "high" | "medium" | "low" | ""
          "evidence": str,      — short label naming the matched signal
          "server_header": str, — full Server: header if not suppressed
          "wd_version": str,    — "7.53.0" / "7.77.123" — extracted from
                                  the Server banner if present
          "status": int,        — HTTP status on the first probe
          "via": str,           — "direct" | "saprouter"
          "is_sap_icm": bool,   — True iff ANY x-sap-icm-err-id seen
                                  (confirms a SAP ICM, even when we
                                  can't tell WD vs app-server ICM apart)
        }

    Three probes, executed in order — stop early on first definitive hit:
      1. ``GET /`` — most WDs answer with a ``Server: SAP Web Dispatcher
         <version>`` banner unless the header is suppressed.
      2. ``GET /sap/wdisp/admin`` — the WD's own admin handler.  This
         path is specifically bound to WD (NOT to AS Java / AS ABAP
         ICMs), so a 401/403 (auth required) is a strong WD signal.
         403 with ICMENOSERVERFOUND means /sap/wdisp/admin isn't
         routed and we're talking to an ICM, not a WD.
      3. ``GET /sapmap-no-such-path-<random>`` — designed to miss any
         backend group; a WD answers 503 with ``x-sap-icm-err-id:
         ICMENOSERVERFOUND``, while a non-SAP service won't.

    Confidence:
      * high   — server_banner OR wdisp_admin_realm matched.
      * medium — icm_no_server_err on the bogus-path probe.
      * low    — only is_sap_icm (proves SAP ICM but not WD).
      * ""     — no SAP signals at all (probably a non-SAP HTTP svc).
    """
    out = {"is_wd": False, "confidence": "", "evidence": "",
            "server_header": "", "wd_version": "", "status": 0,
            "via": "saprouter" if saprouter else "direct",
            "is_sap_icm": False,
            # RFCSI_EXPORT fields lifted from /sap/public/info when the
            # target is an ABAP ICM.  When populated, the node-builder
            # uses the real SID instead of synthesising a Wxx
            # placeholder from the host IP's last-octet hex.  All empty
            # for pure WDs and Java stacks (those paths 404 or don't
            # answer /sap/public/info).
            "sid": "", "hostname": "", "kernel": "",
            "sap_release": "", "os_type": "", "db_type": "",
            # Two-digit SAP instance number lifted from RFCDEST — the
            # RFCSI_EXPORT destination name is conventionally
            # "<HOST>_<SID>_<NN>", so the trailing _NN is the instance.
            # Populated only when /sap/public/info answered; empty
            # otherwise.  Used by the node-builder to replace the
            # port-scanner's "WD" placeholder instance_nr with the
            # real one (e.g. port 80 → inst 00 for a W74 ICM).
            "instance_nr": ""}

    paths = [
        "/",
        # The 301 from /sap/wdisp/admin matches via _WD_PATTERNS's
        # Location: header regex.  The final /default.html catches the
        # real 401 Basic realm when the WD is fully configured.
        "/sap/wdisp/admin",
        "/sap/wdisp/admin/public/default.html",
        _FP_BOGUS_PATH,
        # ICM-specific probes — these fire even when the operator has
        # set icm/HTTP/server_header_suppression=2 AND hidden the
        # ICMENOSERVERFOUND error page.  Without them, an ABAP ICM
        # serving HTTPS-only on 443 (no dispatcher, no gateway, no
        # /sap/wdisp/admin handler) silently fails the fingerprint and
        # the operator sees a "no SAP" verdict on a real SAP system.
        #
        # /sap/public/info — unauthenticated SOAP-wrapped RFCSI_EXPORT
        # on every NetWeaver ABAP kernel; returns 200 OK with
        # <RFCSYSID>SID</RFCSYSID> in the body.  Java stacks 404.
        #
        # /sap/public/ping — minimal ICF service.  Returns 200 with a
        # body matching "Server reached successfully" on a healthy ABAP
        # ICM.  Note this path is sometimes disabled in production —
        # not authoritative on its own, only corroborates.
        #
        # /sap/bc/soap/rfc — the SOAP-RFC bridge.  Hidden behind Basic
        # auth on ABAP systems with the realm string
        # "SAP NetWeaver Application Server [SID/CLNT]" — a literal
        # SAP signature that no other product emits.
        "/sap/public/info",
        "/sap/public/ping",
        "/sap/bc/soap/rfc",
    ]

    # Per-path HTTP status, for the hardened-ICM differential after the loop.
    path_status: dict = {}

    for path in paths:
        try:
            if saprouter:
                from sap_saprouter import connect_through_saprouter
                sock = connect_through_saprouter(
                    saprouter + f"/H/{host}/S/{port}",
                    timeout=timeout, talk_mode=1,
                )
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                sock.connect((host, port))
            if https:
                import ssl as _ssl
                ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = _ssl.CERT_NONE
                try:
                    ctx.minimum_version = _ssl.TLSVersion.TLSv1
                except (AttributeError, ValueError):
                    pass
                sock = ctx.wrap_socket(sock, server_hostname=host)
            sock.sendall(
                f"GET {path} HTTP/1.0\r\n"
                f"Host: {host}:{port}\r\n"
                f"User-Agent: sapmap-wd-fp\r\n"
                f"Connection: close\r\n\r\n".encode("iso-8859-1")
            )
            resp = b""
            try:
                while len(resp) < 8192:
                    chunk = sock.recv(2048)
                    if not chunk:
                        break
                    resp += chunk
            except socket.timeout:
                pass
            try:
                sock.close()
            except Exception:
                pass
        except Exception:
            continue

        if not resp:
            continue

        # Extract status + Server header (first probe wins)
        m_status = re.search(rb"HTTP/\S+\s+(\d{3})", resp)
        if m_status and not out["status"]:
            out["status"] = int(m_status.group(1))
        if m_status:
            path_status[path] = int(m_status.group(1))
        m_server = re.search(rb"\r\nServer:\s*([^\r\n]+)", resp)
        if m_server and not out["server_header"]:
            out["server_header"] = m_server.group(1).decode(
                "iso-8859-1", errors="replace").strip()
        # WD version from the Server banner
        m_ver = _WD_VERSION_RE.search(resp)
        if m_ver and not out["wd_version"]:
            out["wd_version"] = m_ver.group(1).decode("ascii",
                                                         errors="replace")
        # SAP ICM marker (weakest signal — tells us SAP, not WD/ICM)
        if b"x-sap-icm-err-id:" in resp.lower() or b"X-SAP-ICM-ERR-ID:" in resp:
            out["is_sap_icm"] = True
        # ICM signals that survive icm/HTTP/server_header_suppression=2:
        #
        # 1. /sap/public/info body carries <RFCSYSID> + <RFCSAPRL> +
        #    other RFCSI_EXPORT fields, wrapped in a SOAP envelope.
        #    These tag names are SAP-proprietary — no other product
        #    emits them.
        #
        # 2. WWW-Authenticate: Basic realm="SAP NetWeaver Application
        #    Server <SID>/<CLNT>"  — emitted by ABAP ICMs on any path
        #    that needs auth (/sap/bc/*).  The realm string is a
        #    literal SAP signature.
        #
        # 3. x-csrf-token header (any value) — SAP ABAP CSRF protection,
        #    emitted by /sap/bc/* on first GET.  Some hardened ICMs
        #    suppress server_header_suppression=2 AND ICMENO error pages
        #    but still need to ship CSRF tokens for the WebGUI flow.
        resp_low = resp.lower()
        if (b"<rfcsysid>" in resp_low
                or b"rfcsi_export" in resp_low
                or b"sap netweaver application server"
                    in resp_low):
            out["is_sap_icm"] = True
        # Lift RFCSI_EXPORT fields out of /sap/public/info's SOAP body.
        # Namespace prefixes vary across kernels (rfc:, n0:, default)
        # — strip any prefix off the tag name when matching, mirroring
        # the identical logic in query_public_info().  Once populated,
        # the node-builder promotes these into the SAPNode so the
        # operator sees the real SID + kernel + OS + DB on first draw,
        # avoiding the Wxx / UNK_<ip> placeholder path.
        if (path == "/sap/public/info"
                and b"<rfcsysid" in resp_low):
            def _field(name: str) -> str:
                pat = (rb"<(?:[A-Za-z0-9_]+:)?" + name.encode()
                       + rb"(?:\s[^>]*)?>([^<]*)</(?:[A-Za-z0-9_]+:)?"
                       + name.encode() + rb">")
                m = re.search(pat, resp, re.I)
                return (m.group(1).decode("iso-8859-1", "replace")
                        .strip() if m else "")
            if not out["sid"]:
                out["sid"] = _field("RFCSYSID")
            if not out["hostname"]:
                out["hostname"] = (_field("RFCHOST2")
                                    or _field("RFCHOST"))
            if not out["os_type"]:
                out["os_type"] = _field("RFCOPSYS")
            if not out["db_type"]:
                out["db_type"] = _field("RFCDBSYS")
            if not out["kernel"]:
                out["kernel"] = _field("RFCKERNRL")
            if not out["sap_release"]:
                out["sap_release"] = _field("RFCSAPRL")
            if not out["instance_nr"]:
                # RFCDEST convention: "<HOST>_<SID>_<NN>".  The
                # trailing _NN is the real two-digit instance number.
                _rd = _field("RFCDEST")
                if _rd:
                    _mi = re.search(r'_(\d{2})$', _rd)
                    if _mi:
                        out["instance_nr"] = _mi.group(1)

        # Fallback SID / host / instance lift: the ICF "service not
        # found" error page carries a canonical marker with the
        # server-side identity baked in — "ICF-NF-http-i<HOST>_<SID>_<NN>-".
        # Fires on any 404 from the ICM (including the bogus-path
        # probe above), so we catch systems where /sap/public/info is
        # blocked (SICF service inactive, hardened kernel) but a
        # simple GET on an unknown path still returns the ICF error
        # frame.  Confirmed live against 192.168.2.29 (W74).
        if not out["sid"]:
            _icf = re.search(
                rb'ICF-NF-http-i([A-Za-z0-9._-]+)_([A-Z0-9]{3})_(\d{2})-',
                resp)
            if _icf:
                out["hostname"] = out["hostname"] or _icf.group(1).decode(
                    "iso-8859-1", "replace")
                out["sid"] = out["sid"] or _icf.group(2).decode("ascii",
                                                                  "replace")
                out["instance_nr"] = out["instance_nr"] or _icf.group(3).decode(
                    "ascii", "replace")
                out["is_sap_icm"] = True
        if b"\r\nx-csrf-token:" in resp_low:
            out["is_sap_icm"] = True
        # /sap/public/ping body — "Server reached successfully" is the
        # standard ICM response on a 200.  Match on the canonical
        # phrase to avoid generic 200 OK pages being mis-flagged.
        if (path == "/sap/public/ping"
                and b"server reached successfully" in resp_low):
            out["is_sap_icm"] = True
        # Strong signals — definitive
        for pat, label in _WD_PATTERNS:
            if pat.search(resp):
                out["is_wd"] = True
                out["evidence"] = label
                out["confidence"] = (
                    "high" if label == "server_banner" else "medium")
                # server_banner is fully definitive; bail
                if label == "server_banner":
                    return out
        # /sap/wdisp/admin gives a 301 redirect on most WD configs
        # (matched via _WD_PATTERNS Location: regex above);
        # /sap/wdisp/admin/public/default.html is where the actual auth
        # gate sits — 401 with WWW-Authenticate: Basic realm="WEB ADMIN"
        # is the definitive signal.  If we got ICMENO(SERVER|SYSTEM)FOUND
        # on either path, it means the path is NOT bound — this server
        # isn't a WD (or the WD is hardened past identifying itself
        # via the admin handler).
        #
        # CRITICAL: a 401/403 alone is NOT enough — any generic web
        # service with global basic auth (or that returns 403 for
        # unknown paths) would otherwise be flagged as a WD.  Require
        # the auth realm to mention SAP/WEB ADMIN, OR a corroborating
        # SAP-ICM marker (x-sap-icm-err-id header / SAP server banner).
        # Operator-reported false positive: non-SAP HTTP service on
        # port 80 was promoted to W1B WEB_DISPATCHER because it
        # returned 403 for /sap/wdisp/admin and no ICM error.
        if path in ("/sap/wdisp/admin",
                     "/sap/wdisp/admin/public/default.html"):
            probe_status = int(m_status.group(1)) if m_status else 0
            has_icm_err = (b"ICMENOSERVERFOUND" in resp
                            or b"ICMENOSYSTEMFOUND" in resp)
            # WD admin uses Basic realm="WEB ADMIN" specifically.
            # Realms like realm="Restricted" / realm="protected" /
            # realm="Login" are generic web servers, not WDs.
            m_wd_realm = re.search(
                rb'WWW-Authenticate:\s*Basic\s+realm\s*=\s*"?'
                rb'(?:WEB\s+ADMIN|SAP[^"\r\n]*)',
                resp, re.I)
            sap_marker = (m_wd_realm
                          or out["is_sap_icm"]
                          or (b"SAP" in (out["server_header"] or "")
                              .encode("iso-8859-1", "replace")))
            if (probe_status in (401, 403)
                    and not has_icm_err
                    and sap_marker):
                out["is_wd"] = True
                out["evidence"] = "wdisp_admin_realm"
                out["confidence"] = "high"
                # Definitive — no more probes needed
                return out

    # Belt-and-braces final gate:
    # A confirmed WD must have emitted at least ONE unambiguous
    # SAP-ICM signal across its probes — either:
    #   (a) the `server_banner` pattern matched (literally
    #       "Server: SAP Web Dispatcher" — that returned early
    #       above so it doesn't reach this point), or
    #   (b) an `x-sap-icm-err-id` header appeared in ANY probe's
    #       response (out["is_sap_icm"] is True).
    # The bogus-path probe `/sapmap-no-such-path-...` is designed
    # to elicit `x-sap-icm-err-id: ICMENOSERVERFOUND` from any
    # real WD/ICM — so real WDs reliably satisfy this gate.
    #
    # Why the gate: softer patterns (`wdisp_admin_redirect`,
    # `error_page_comment`) can theoretically match a non-SAP
    # server that happens to return a Location header containing
    # `/sap/wdisp/admin/public/` or a body containing
    # "SAP Web Dispatcher" (e.g. a documentation proxy, a captured
    # error page, a honeypot).  Without an x-sap-icm-err-id
    # somewhere in the session, we can't be sure it's a real WD.
    # Operator-reported false positive: W1B at 10.10.1.27:80
    # plotted as WEB_DISPATCHER from a non-SAP service.
    if out["is_wd"] and out["evidence"] != "server_banner":
        if not out["is_sap_icm"]:
            # Demote — pattern matched but no SAP-ICM corroboration
            # anywhere across all four probes.  This is a non-SAP
            # service squatting on a WD-candidate port.
            out["is_wd"] = False
            out["confidence"] = ""
            out["evidence"] = ""

    # Hardened-ICM recovery.  An ICM with icm/HTTP/server_header_suppression
    # + suppressed ICM error pages + access-restricted /sap/public/* emits
    # NONE of the positive markers above: no Server banner, no
    # x-sap-icm-err-id, no ICF-NF frame, no CSRF token, and /sap/public/ping
    # answers 200 but WITHOUT the "server reached successfully" body.  It
    # still ROUTES the SAP-specific ICF paths, though — live on the
    # SecurityBridge lab (172.31.14.107 :8000/:44300): /sap/public/info and
    # /sap/bc/soap/rfc answer 403 (bound-but-restricted), /sap/public/ping
    # answers 200, while unknown paths (/, /sap/wdisp/admin, the bogus path)
    # 404.  A non-SAP server would not selectively serve /sap/public/* — so
    # "an SAP ICF path answers non-404 AND a deliberately-unknown path 404s"
    # is a tight, low-false-positive SAP-ICM signal.  The bogus==404 guard
    # rejects blanket-4xx / catch-all-200 servers (they'd 4xx/200 the bogus
    # path too).
    if not out["is_sap_icm"] and _sap_icf_differential(path_status):
        out["is_sap_icm"] = True
        out["evidence"] = out["evidence"] or "sap_icf_paths_routed"

    if out["is_wd"]:
        return out

    # No definitive WD signal — set the SAP-ICM-only "low" confidence
    # so the operator sees we hit *something* SAP, just not specifically
    # a WD.
    if out["is_sap_icm"]:
        out["confidence"] = out["confidence"] or "low"
        out["evidence"] = out["evidence"] or "sap_icm_err_id_present"
    return out


# ---------------------------------------------------------------------------
# Web Dispatcher cache detection
# ---------------------------------------------------------------------------
#
# `wdisp/cache_enabled=1` is the parameter that turns on HTTP response
# caching in the WD.  When ON, the WD caches backend responses based on
# `sap-cache-control` directives the backend ships (e.g.
# `sap-cache-control: +86400`).  This MATTERS for ICMAD because it
# unlocks documented exploit chain (b) — cache poisoning, where a
# smuggled response gets cached and served to legitimate users.
#
# Detection (unauthenticated):
#   1. Pick a path the WD forwards to backend that we expect to be
#      cacheable (the SAP logon-page assets carry `sap-cache-control:
#      +86400` by default on virtually every NW Java backend).
#   2. Fire two identical GETs with a brief gap.
#   3. Compare responses for cache evidence:
#       * RFC-7234 `Age: N` header with N>0 on the SECOND response →
#         definitive HIT.
#       * `x-cache: HIT` / `x-cache-status` (some kernels add this).
#       * Significantly faster second response time (T2 < 30% of T1)
#         → medium confidence (could also be TCP keep-alive warmup).
#       * Same exact response body + matching `Last-Modified` header →
#         only weak — backends serving static assets always return
#         same body.
#
# Returns a dict matching the same shape as fingerprint_web_dispatcher
# so the scan-result pipeline can carry it forward consistently.

# Paths that almost always carry `sap-cache-control: +86400` on a
# default AS Java backend.  Probed in order until one returns 200.
_WD_CACHE_PROBES = (
    "/sap/public/bc/ur/Login/assets/corbu/sap_logo.png",
    "/logon_ui_resources/layout/sap_logo.png",
    "/sap/public/bc/ur/Login/assets/sap/sap_logo.gif",
)


def detect_wd_cache(host: str, port: int, *,
                      https: bool = False,
                      timeout: float = 5,
                      saprouter: str = "") -> dict:
    """Detect whether the WD has HTTP caching enabled.

    Returns:
        {
          "enabled": bool,
          "confidence": "high" | "medium" | "low" | "",
          "evidence": str,        — short label naming the matched signal
          "age_seconds": int,     — value of Age: header on hit (0 if none)
          "probe_path": str,      — which DETECT_PATH actually responded 200
          "t1_ms": int,           — first-request round-trip time
          "t2_ms": int,           — second-request round-trip time
        }
    """
    import time as _time
    out = {"enabled": False, "confidence": "", "evidence": "",
            "age_seconds": 0, "probe_path": "", "t1_ms": 0, "t2_ms": 0}

    # Find a probe path that the WD will forward AND that should be
    # cacheable.  Returns the first one that 200's.
    probe_path = ""
    for path in _WD_CACHE_PROBES:
        try:
            sock = _open_socket_for_wd(host, port, https=https,
                                          timeout=timeout,
                                          saprouter=saprouter)
        except Exception:
            continue
        try:
            sock.sendall(
                f"GET {path} HTTP/1.0\r\n"
                f"Host: {host}:{port}\r\n"
                f"Connection: close\r\n\r\n".encode("iso-8859-1")
            )
            buf = b""
            while len(buf) < 4096:
                try:
                    c = sock.recv(2048)
                except (socket.timeout, ConnectionResetError,
                         ssl.SSLEOFError):
                    break
                if not c:
                    break
                buf += c
        finally:
            try: sock.close()
            except Exception: pass
        m = re.search(rb"HTTP/\S+\s+(\d{3})", buf)
        if m and m.group(1) == b"200":
            probe_path = path
            break
    if not probe_path:
        out["evidence"] = "no_cacheable_path_found"
        return out
    out["probe_path"] = probe_path

    # Helper: one GET; returns (elapsed_ms, response_bytes).
    def _fetch():
        t0 = _time.time()
        try:
            sock = _open_socket_for_wd(host, port, https=https,
                                          timeout=timeout,
                                          saprouter=saprouter)
        except Exception:
            return 0, b""
        try:
            sock.sendall(
                f"GET {probe_path} HTTP/1.0\r\n"
                f"Host: {host}:{port}\r\n"
                f"Connection: close\r\n\r\n".encode("iso-8859-1")
            )
            buf = b""
            while len(buf) < 16384:
                try:
                    c = sock.recv(4096)
                except (socket.timeout, ConnectionResetError,
                         ssl.SSLEOFError):
                    break
                if not c:
                    break
                buf += c
        finally:
            try: sock.close()
            except Exception: pass
        return int((_time.time() - t0) * 1000), buf

    out["t1_ms"], buf1 = _fetch()
    _time.sleep(1.2)
    out["t2_ms"], buf2 = _fetch()
    if not buf2:
        return out

    # Signal 1: Age: N (N > 0) on the second response → cache HIT
    m_age = re.search(rb"\r\n[Aa]ge:\s*(\d+)", buf2)
    if m_age:
        age_val = int(m_age.group(1))
        if age_val > 0:
            out["enabled"] = True
            out["confidence"] = "high"
            out["evidence"] = f"age_header:{age_val}"
            out["age_seconds"] = age_val
            return out
    # Signal 2: x-cache: HIT (some WD versions add this)
    m_xc = re.search(rb"\r\n[Xx]-[Cc]ache:\s*([^\r\n]+)", buf2)
    if m_xc and b"HIT" in m_xc.group(1).upper():
        out["enabled"] = True
        out["confidence"] = "high"
        out["evidence"] = ("x_cache_hit:" +
                            m_xc.group(1).decode("iso-8859-1",
                                                  errors="replace").strip())
        return out
    # Signal 3: significantly faster second response — medium confidence
    if (out["t1_ms"] >= 50 and out["t2_ms"] > 0
            and out["t2_ms"] < out["t1_ms"] * 0.35):
        out["enabled"] = True
        out["confidence"] = "medium"
        out["evidence"] = (f"timing_ratio:t1={out['t1_ms']}ms,"
                            f"t2={out['t2_ms']}ms")
        return out
    # No cache signal — cache is off OR this path isn't cached
    out["evidence"] = "no_cache_signal"
    return out


def _open_socket_for_wd(host: str, port: int, *,
                          https: bool, timeout: float,
                          saprouter: str) -> socket.socket:
    """Internal helper — same socket setup as fingerprint_web_dispatcher.

    Pulled out so the cache detection + backend discovery can reuse the
    SAProuter + SSL wrapping without duplicating the boilerplate.
    """
    if saprouter:
        from sap_saprouter import connect_through_saprouter
        sock = connect_through_saprouter(
            saprouter + f"/H/{host}/S/{port}",
            timeout=timeout, talk_mode=1,
        )
    else:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
    if https:
        import ssl as _ssl
        ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = _ssl.CERT_NONE
        try:
            ctx.minimum_version = _ssl.TLSVersion.TLSv1
        except (AttributeError, ValueError):
            pass
        sock = ctx.wrap_socket(sock, server_hostname=host)
    return sock


# ---------------------------------------------------------------------------
# WD-to-backend edge discovery
# ---------------------------------------------------------------------------
#
# Probe a curated set of SAP-canonical URL prefixes through the WD and
# observe which prefixes get forwarded (versus served locally with the
# WD's own 503).  Forwarded responses carry the backend's `Server:`
# header (e.g. "SAP NetWeaver Application Server 7.54 / AS Java 7.50")
# — we group prefixes by that signature, treating each unique signature
# as one backend.  This works WITHOUT authentication on the WD's admin
# UI: the WD exposes every backend it touches just by responding from
# it, and the `Server:` header is the discriminator.
#
# Edge cases handled:
#   * `connection: close` responses from the WD's local handlers
#     (e.g. `/sap/admin/public/default.html`) are filtered out — they
#     don't represent a real backend.
#   * `503 ICMENOSERVERFOUND` / `ICMENOSYSTEMFOUND` are filtered out —
#     the WD's URL filter rejected before any backend was touched.
#   * Stripped `Server:` headers (when the backend ALSO suppresses)
#     get bucketed under an "unidentified backend" signature so the
#     operator at least sees that the prefix forwarded somewhere.

# Curated probe paths — covers ABAP, Java, SCC, SLD, NWA, Webdynpro.
# Order matters: paths most likely to give a unique backend response
# come first.
_WD_BACKEND_PROBE_PATHS = (
    "/sap/wzip?aaa",                            # canonical 404-friendly
    "/sap/public/info",                          # ABAP RFCSI_EXPORT mirror
    "/sap/public/bc/ur/Login/assets/corbu/sap_logo.png",
    "/sap/bc/ping",                              # ABAP ping
    "/sap/bc/webdynpro/sap/itadmin",             # WebDynpro admin
    "/heapdump/",                                # AS Java heapdump
    "/heapdump",                                 # AS Java (no slash variant)
    "/nwa/",                                     # NetWeaver Admin
    "/UserAdmin/",                               # AS Java UME
    "/sld/",                                     # System Landscape Directory
    "/logon_ui_resources/",                      # Java logon assets
    "/sapmc/sapmc.html",                         # SAP Management Console
    "/CTC/ConfigServlet",                        # Java CTC
    "/EemAdminService/EemAdmin",                 # SolMan EEM
    "/scc/",                                     # SAP Cloud Connector
    "/run/jsp/index.jsp",                        # Java JSP runtime
    "/webdynpro/dispatcher/",                    # WebDynpro entry
)


def discover_wd_backends(host: str, port: int, *,
                            https: bool = False,
                            timeout: float = 5,
                            saprouter: str = "",
                            verbose: bool = True) -> dict:
    """Probe SAP-canonical URL prefixes and group responses by backend.

    Returns:
        {
          "wd_endpoint": "<host>:<port>",
          "https": bool,
          "prefix_results": {
              prefix: {
                  "status": int,
                  "server_header": str,        — "" when suppressed
                  "served_by": "wd_local" | "backend" | "wd_rejected",
                  "elapsed_ms": int,
              },
              ...
          },
          "backends": [
              {
                  "signature": str,             — Server header text
                                                  OR "<suppressed>"
                                                  (one bucket per
                                                  unique backend)
                  "url_prefixes": list[str],   — prefixes that route
                                                  to this backend
                  "server_header": str,
                  "wd_version_hint": str,      — extracted from header
                  "likely_sid": str,            — heuristic guess from
                                                  banner or prefix
                  "is_suppressed": bool,
              },
              ...
          ],
          "wd_local_prefixes": list[str],      — paths served by the WD
                                                  itself (Connection: close)
          "wd_rejected_prefixes": list[str],   — 503 ICMENO… paths
        }
    """
    if verbose:
        scheme = "https" if https else "http"
        print(f"[*] WD backends: discovering on {scheme}://{host}:{port} "
              f"(probing {len(_WD_BACKEND_PROBE_PATHS)} canonical "
              f"prefixes)")

    out = {
        "wd_endpoint": f"{host}:{port}",
        "https": https,
        "prefix_results": {},
        "backends": [],
        "wd_local_prefixes": [],
        "wd_rejected_prefixes": [],
    }

    # Per-signature bucket: signature → list of prefixes
    from collections import defaultdict, OrderedDict
    by_signature = OrderedDict()
    backend_headers = {}    # signature → first observed Server header

    for path in _WD_BACKEND_PROBE_PATHS:
        import time as _t
        t0 = _t.time()
        try:
            sock = _open_socket_for_wd(host, port, https=https,
                                          timeout=timeout,
                                          saprouter=saprouter)
        except Exception as e:
            out["prefix_results"][path] = {
                "status": 0, "server_header": "",
                "served_by": "error",
                "elapsed_ms": int((_t.time() - t0) * 1000),
                "error": type(e).__name__,
            }
            continue

        try:
            sock.sendall(
                f"GET {path} HTTP/1.0\r\n"
                f"Host: {host}:{port}\r\n"
                f"User-Agent: sapmap-wd-bk\r\n"
                f"Connection: close\r\n\r\n".encode("iso-8859-1")
            )
            buf = b""
            while len(buf) < 8192:
                try:
                    c = sock.recv(2048)
                except (socket.timeout, ConnectionResetError,
                         ssl.SSLEOFError):
                    break
                if not c:
                    break
                buf += c
        finally:
            try: sock.close()
            except Exception: pass

        elapsed = int((_t.time() - t0) * 1000)
        m_status = re.search(rb"HTTP/\S+\s+(\d{3})", buf)
        status = int(m_status.group(1)) if m_status else 0
        m_server = re.search(rb"\r\n[Ss]erver:\s*([^\r\n]+)", buf)
        server_hdr = (m_server.group(1).decode("iso-8859-1",
                                                  errors="replace").strip()
                        if m_server else "")
        # Classify the response source
        is_wd_rejected = (status == 503
                            and (b"ICMENOSERVERFOUND" in buf
                                 or b"ICMENOSYSTEMFOUND" in buf))
        is_wd_local = (
            not is_wd_rejected and
            (b"This error page was generated by SAP Web Dispatcher"
                in buf
                or b"SAP Web Dispatcher" in (server_hdr.encode()
                                                if server_hdr else b""))
        )
        # Connection: close in the response from a 200 path = WD-local
        # static handler (forces close on its own static responses).
        if (not is_wd_rejected and not is_wd_local
                and status == 200
                and re.search(rb"\r\n[Cc]onnection:\s*close",
                                buf.split(b"\r\n\r\n", 1)[0]
                                if b"\r\n\r\n" in buf else buf)
                and b"sap-cache-control" not in buf.lower()):
            # Connection: close without backend cache headers — looks
            # WD-local.  But if the Server header names a NetWeaver
            # AS, treat as backend.
            if "Application Server" not in server_hdr:
                is_wd_local = True

        if is_wd_rejected:
            served_by = "wd_rejected"
            out["wd_rejected_prefixes"].append(path)
        elif is_wd_local:
            served_by = "wd_local"
            out["wd_local_prefixes"].append(path)
        else:
            served_by = "backend"
            sig = server_hdr or "<suppressed>"
            by_signature.setdefault(sig, []).append(path)
            backend_headers[sig] = server_hdr

        out["prefix_results"][path] = {
            "status": status, "server_header": server_hdr,
            "served_by": served_by, "elapsed_ms": elapsed,
        }
        if verbose:
            verdict = {
                "wd_rejected": "REJECTED  (WD URL filter)",
                "wd_local":    "WD-LOCAL  (static handler)",
                "backend":     f"BACKEND   ({server_hdr[:60] or 'suppressed'})",
                "error":       "ERROR",
            }.get(served_by, served_by)
            print(f"[*]   {path:55s} {status:>3}  {verdict}")

    # Assemble backend records
    for sig, prefixes in by_signature.items():
        srv = backend_headers[sig]
        is_supp = sig == "<suppressed>"
        # Heuristic SID extraction from prefixes the backend serves —
        # not always present, but cheap signal.
        likely_sid = ""
        # Heuristic kernel/release extraction from "SAP NetWeaver
        # Application Server X.YZ / AS Java X.YY" banner.
        m_ver = re.search(r"AS\s+(?:Java|ABAP)\s+([0-9]+\.[0-9]+)", srv)
        wd_version_hint = m_ver.group(1).replace(".", "") if m_ver else ""
        out["backends"].append({
            "signature": sig,
            "url_prefixes": list(prefixes),
            "server_header": srv,
            "wd_version_hint": wd_version_hint,
            "likely_sid": likely_sid,
            "is_suppressed": is_supp,
        })

    if verbose:
        print(f"[+] WD backends: discovered {len(out['backends'])} "
              f"distinct backend(s), {len(out['wd_local_prefixes'])} "
              f"WD-local, {len(out['wd_rejected_prefixes'])} rejected")
        for bk in out["backends"]:
            print(f"      • {bk['server_header'] or '<suppressed>':60s} "
                  f"({len(bk['url_prefixes'])} prefix(es))")
    return out


def _query_sapstart_banner(host: str, port: int,
                              timeout: float = 3,
                              use_ssl: bool = False) -> dict:
    """Fallback SID grab via plain HTTP GET on a sapstartsrv port.

    `sapstartsrv` responds to GET / with an HTML process-list page that
    typically contains strings like:

        <title>SAP Management Console J45/00 - ...</title>
        SAPControl (SID=J45, Nr=00)

    Nmap's service-probe matcher parses exactly this to produce the
    "SAP Management Console (SID J45, NR 00)" service line.  We
    reimplement the match so we can fall back to banner-scraping when
    SOAP GetInstanceProperties is refused or returns nothing.
    """
    import re as _re
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        if use_ssl:
            try:
                import ssl as _ssl
                ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = _ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=host)
            except Exception:
                sock.close()
                return None
        sock.sendall(
            f"GET / HTTP/1.0\r\nHost: {host}:{port}\r\n"
            f"User-Agent: sapmap\r\n\r\n".encode())
        resp = b""
        try:
            while len(resp) < 32768:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
        except socket.timeout:
            pass
        sock.close()
        text = resp.decode("utf-8", errors="replace")

        # Patterns observed in sapstartsrv responses (across 7.0x–7.5x
        # kernels).  Try each until one hits.
        patterns = [
            # "SAPControl (SID=J45, Nr=00)"  — preferred, most specific
            r"SID\s*=\s*([A-Z][A-Z0-9]{2})[^A-Za-z0-9]+(?:Nr|NR)\s*=\s*(\d{1,2})",
            # "<title>SAP Management Console J45/00"
            r"Management Console\s+([A-Z][A-Z0-9]{2})/(\d{1,2})",
            # "SAP Management Console (SID J45, NR 00)"  (nmap-style)
            r"SID\s+([A-Z][A-Z0-9]{2})\s*,\s*NR\s+(\d{1,2})",
            # "SAPSystemName: J45\r\nSAPSystemInstance: 00"  (header)
            r"SAPSystemName:\s*([A-Z][A-Z0-9]{2}).*?SAPSystemInstance:\s*(\d{1,2})",
        ]
        for pat in patterns:
            m = _re.search(pat, text, _re.IGNORECASE | _re.DOTALL)
            if m:
                sid = m.group(1).upper()
                inst = f"{int(m.group(2)):02d}"
                return {"sid": sid, "instance_nr": inst,
                         "is_abap": False, "is_java": False,
                         "db_type": "", "os_type": "",
                         "http_port": 0, "https_port": 0,
                         "banner_source": "sapstart_http"}
        # SID-only match (NR not captured) — still better than nothing.
        m = _re.search(r"SID[=\s]+([A-Z][A-Z0-9]{2})",
                        text, _re.IGNORECASE)
        if m:
            return {"sid": m.group(1).upper(), "instance_nr": "00",
                     "is_abap": False, "is_java": False,
                     "db_type": "", "os_type": "",
                     "http_port": 0, "https_port": 0,
                     "banner_source": "sapstart_http_sid_only"}
    except Exception:
        pass
    return None


def _query_msghttp_banner(host: str, port: int,
                             timeout: float = 3) -> dict:
    """Fallback SID grab via SAP message server HTTP (81NN).

    `msghttp` answers GET /msgserver/text/logon with a plain-text list
    of logon servers, one per line in the form:

        J45_00_srv01j45 srv01j45 3201 DIAG

    First token is <SID>_<INST>_<HOST>.  Also the HTTP Server: header
    on 81NN / 8080 reads "SAP Message Server httpd release 745" —
    useful but doesn't include the SID, so we primarily rely on the
    logon list.  GET / also works on many builds and returns similar.
    """
    import re as _re
    # Try the msgserver-specific endpoint first, fall back to root.
    for path in ("/msgserver/text/logon", "/", "/msgserver/text/lgon"):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))
            sock.sendall(
                f"GET {path} HTTP/1.0\r\nHost: {host}:{port}\r\n"
                f"User-Agent: sapmap\r\n\r\n".encode())
            resp = b""
            try:
                while len(resp) < 32768:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            except socket.timeout:
                pass
            sock.close()
            text = resp.decode("utf-8", errors="replace")
            # Msgserver logon-list line: "<SID>_<NR>_<host>  <host>  <port>  DIAG"
            m = _re.search(
                r"^([A-Z][A-Z0-9]{2})_(\d{2})_\S+\s+\S+\s+\d+\s+\S+",
                text, _re.MULTILINE)
            if m:
                return {"sid": m.group(1).upper(),
                         "instance_nr": m.group(2),
                         "is_abap": False, "is_java": False,
                         "db_type": "", "os_type": "",
                         "http_port": 0, "https_port": 0,
                         "banner_source": "msghttp_logon"}
            # Header-style "SAP Message Server httpd release XXX" —
            # carries release but not SID; combine with SID fallback.
            if "SAP Message Server" in text:
                m = _re.search(r"SID[=\s]+([A-Z][A-Z0-9]{2})",
                                text, _re.IGNORECASE)
                if m:
                    return {"sid": m.group(1).upper(),
                             "instance_nr": "00",
                             "is_abap": False, "is_java": False,
                             "db_type": "", "os_type": "",
                             "http_port": 0, "https_port": 0,
                             "banner_source": "msghttp_header"}
        except Exception:
            continue
    return None


def quick_probe_sid(host: str, saprouter: str = None,
                      timeout: float = 2,
                      instance_hint: int = None,
                      total_budget: float = 10.0) -> dict:
    """Fast SAPControl probe to discover the SID of a host not yet on
    the map.  Used by the secstore/JCo extraction path when a recovered
    destination points at a host whose SID we can't derive from
    J2EE_CONFIGENTRY metadata (typical for WEBADMIN, DEST3BSNJ, and
    any destination that stores only ashost).

    Strategy (cheapest → most expensive):

    * Port 1128 — SAP Host Agent (if reachable).  GetSystemInstanceList
      returns every live SAPSYSTEMNAME on that host in one call.  But
      1128 is often firewalled from non-SAP networks, so we fall back
      to per-instance ports.

    * Ports 500NN3 (NN=00..04) — per-instance sapcontrol HTTP.  First
      one that answers with a non-empty SAPSYSTEMNAME wins.

    * Ports 500NN4 (HTTPS variants) — same via HTTPS if plain HTTP
      refused.

    Returns a dict or None.  On success:
      { sid, instance_nr, is_abap, is_java, http_port, https_port,
        db_type, os_type, source_port }
    """
    if not host:
        return None

    # Order of probe ports — host agent first (one call returns every
    # instance's SID), then per-instance pairs HTTP/HTTPS 00-04.
    tried_insts = [f"{instance_hint:02d}"] if instance_hint is not None else []
    for n in (0, 1, 2, 3, 4):
        k = f"{n:02d}"
        if k not in tried_insts:
            tried_insts.append(k)

    probe_ports = []
    # SAP Host Agent — special handling below (different SOAP method)
    probe_ports.append((1128, "host_agent_http", "XX"))
    # Per-instance sapcontrol + message-server HTTP.  For each instance
    # we try four ports in priority order:
    #   sapcontrol HTTP  (500NN3)  — SOAP + banner, richest info
    #   sapcontrol HTTPS (500NN4)  — same, over TLS
    #   msghttp           (81NN)    — msgserver logon list, has SID+NR
    for inst in tried_insts:
        n = int(inst)
        probe_ports.append((50013 + n * 100, "sapcontrol", inst))
        probe_ports.append((50014 + n * 100, "sapcontrol_https", inst))
        probe_ports.append((8100 + n,         "msghttp", inst))

    import time as _time
    deadline = _time.monotonic() + float(total_budget)

    def _remaining_timeout():
        left = deadline - _time.monotonic()
        if left <= 0:
            return 0
        return max(0.4, min(timeout, left))

    for port, kind, inst in probe_ports:
        if _time.monotonic() >= deadline:
            break
        per_port = _remaining_timeout()
        if per_port <= 0:
            break
        if kind == "host_agent_http":
            got = _query_host_agent_systems(host, port, timeout=per_port)
            if got and got.get("sid"):
                got["source_port"] = port
                got.setdefault("instance_nr", inst)
                return got
            # Fallback to banner-scrape — host agent root page also has
            # "SID SAP, Nr 99" for the host agent itself, but if the
            # real agent for another instance is on 1128 the banner
            # will carry that SID instead.
            got = _query_sapstart_banner(host, port, timeout=per_port)
            if got and got.get("sid") and got["sid"] != "SAP":
                got["source_port"] = port
                return got
            continue

        if kind == "msghttp":
            got = _query_msghttp_banner(host, port, timeout=per_port)
            if got and got.get("sid"):
                got["source_port"] = port
                return got
            continue

        # sapcontrol / sapcontrol_https — banner-scrape FIRST (one plain
        # HTTP GET, nmap-style SID regex); SOAP GetInstanceProperties
        # as enrichment fallback when the banner doesn't carry enough
        # info.  Banner is almost always faster AND works even on
        # instances that refuse unauthenticated SOAP.  When both
        # return a SID we prefer SOAP (stack type / DB / ICM URLs).
        use_ssl = (kind == "sapcontrol_https")
        banner_hit = _query_sapstart_banner(host, port, timeout=per_port,
                                                 use_ssl=use_ssl)

        # Only attempt SOAP on plain-HTTP variant — SOAP-over-HTTPS
        # is rarely exposed and doubles the connect time.
        soap_sid = ""
        soap_info = None
        if not use_ssl:
            try:
                (sid_val, is_java, is_abap, db_type,
                 http_port, https_port, inst_name) = (
                    _query_sapcontrol_sid(host, port, timeout=per_port))
                if sid_val:
                    soap_sid = sid_val
                    soap_info = {
                        "sid": sid_val,
                        "instance_nr": inst,
                        "is_abap": bool(is_abap),
                        "is_java": bool(is_java),
                        "db_type": db_type,
                        "http_port": http_port,
                        "https_port": https_port,
                        # #248 — authoritative SAP instance name (e.g.
                        # "ASCS01", "DVEBMGS00"); drives per-instance role.
                        "instance_name": inst_name,
                    }
            except Exception:
                pass

        # SOAP (richer) wins when both succeed; banner wins when only
        # it succeeded; OS-type enrichment is always attempted once.
        if soap_info:
            os_type = _query_sapcontrol_os(host, port, timeout=per_port) or ""
            soap_info["os_type"] = os_type
            soap_info["source_port"] = port
            # Prefer banner's instance_nr when it's more specific (banner
            # reads from the page title, SOAP returns generic "00").
            if banner_hit and banner_hit.get("instance_nr") not in ("", "00"):
                soap_info["instance_nr"] = banner_hit["instance_nr"]
            return soap_info

        if banner_hit and banner_hit.get("sid"):
            banner_hit["source_port"] = port
            return banner_hit
    return None


def _query_host_agent_systems(host: str, port: int,
                                 timeout: float = 3,
                                 use_tls: bool = False) -> dict:
    """Query SAP Host Agent (1128/1129) for the SID list via
    GetSystemInstanceList.  Returns a dict with the first system's
    SID + lowest instance number, or None.  The host agent runs as
    'saphostctrl' and returns info for every SAP system on the box
    without authentication on an unhardened install.

    ``use_tls=True`` wraps the socket in SSL for the HTTPS port (1129).
    Many hardened installations mute plaintext 1128 but keep 1129 open.
    """
    import re as _re
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        if use_tls:
            import ssl as _ssl
            ctx = _ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = _ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        body = (
            '<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">'
            '<SOAP-ENV:Body><ns1:GetSystemInstanceList xmlns:ns1="urn:SAPControl">'
            '</ns1:GetSystemInstanceList></SOAP-ENV:Body></SOAP-ENV:Envelope>'
        )
        req = (f"POST / HTTP/1.1\r\nHost: {host}:{port}\r\n"
                f"Content-Type: text/xml\r\n"
                f'SOAPAction: ""\r\n'
                f"Content-Length: {len(body)}\r\n"
                f"\r\n{body}")
        sock.sendall(req.encode())
        resp = b""
        try:
            while len(resp) < 32768:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
        except socket.timeout:
            pass
        sock.close()
        text = resp.decode("utf-8", errors="replace")
        # Each instance returns an <item> block with SAPSYSTEMNAME and
        # instanceNr; pull the first populated pair we see.
        hits = _re.findall(
            r"<item>(.*?)</item>", text, flags=_re.DOTALL)
        for item in hits:
            m_sid = _re.search(r"<hostname>[^<]*</hostname>.*?"
                                r"<instanceNr>(\d+)</instanceNr>.*?"
                                r"<httpPort>(\d*)</httpPort>.*?"
                                r"<httpsPort>(\d*)</httpsPort>",
                                item, flags=_re.DOTALL)
            # Find SAPSYSTEMNAME separately — layout varies per kernel
            sid_m = _re.search(r"<SAPSYSTEMNAME>([^<]+)</SAPSYSTEMNAME>",
                                item) or _re.search(
                r"<sapSystem[Nn]ame>([^<]+)</", item)
            if sid_m and sid_m.group(1).strip():
                sid = sid_m.group(1).strip()
                if m_sid:
                    inst = f"{int(m_sid.group(1)):02d}"
                    http_port = int(m_sid.group(2) or 0)
                    https_port = int(m_sid.group(3) or 0)
                else:
                    inst = "00"
                    http_port = 0
                    https_port = 0
                return {
                    "sid": sid, "instance_nr": inst,
                    "is_abap": False, "is_java": False,
                    "db_type": "", "os_type": "",
                    "http_port": http_port, "https_port": https_port,
                }
    except Exception:
        pass
    return None


def query_host_agent_sid(host: str, timeout: float = 2.5) -> dict:
    """Public wrapper: probe SAP Host Agent for SID on both HTTP:1128
    and HTTPS:1129, returning the first hit.  Logs one-liner status
    so operators can see WHY placeholder SIDs like "10_" / "172" turn
    up when the agent isn't running or is TLS-only.

    BTP tenant hostnames (``*.ondemand.com`` / ``*.cfapps.*``) short-
    circuit immediately — SAP Host Agent doesn't run on cloud
    frontends, so both probes would silently time out (10 s wasted
    per BTP destination).  Callers should have plotted the host as a
    ``BTPSubaccountNode`` already; this guard is a safety net.

    Returns the same dict shape as :func:`_query_host_agent_systems`
    (sid, instance_nr, http_port, https_port, …) or None when both
    probes miss.
    """
    if not host:
        return None
    _hl = host.lower()
    if (".ondemand.com" in _hl
            or ".cfapps." in _hl
            or ".hana.ondemand.com" in _hl):
        print(f"[*] Host Agent probe: {host} — skipped, BTP tenant "
              f"hostname does not run SAP Host Agent")
        return None
    # HTTP first — cheaper, most agents accept plain.
    ha = _query_host_agent_systems(host, 1128, timeout=timeout)
    if ha and ha.get("sid"):
        print(f"[+] Host Agent probe: {host}:1128 -> "
              f"SID={ha['sid']} inst={ha.get('instance_nr', '?')}")
        return ha
    # HTTPS 1129 — common when 1128 is muted or the agent enforces TLS.
    ha = _query_host_agent_systems(host, 1129, timeout=timeout,
                                     use_tls=True)
    if ha and ha.get("sid"):
        print(f"[+] Host Agent probe: {host}:1129 (TLS) -> "
              f"SID={ha['sid']} inst={ha.get('instance_nr', '?')}")
        return ha
    print(f"[*] Host Agent probe: {host} — no SID via 1128/1129 "
          f"(port silent, not Host Agent, or GetSystemInstanceList "
          f"returned empty)")
    return None


def _query_sapcontrol_process_names(host: str, port: int,
                                     timeout: float = 3,
                                     saprouter: str = "") -> list:
    """Fetch the list of process names from SAPControl.GetProcessList.

    Returns a list of strings (may be empty) or None on transport error.
    Empty list means the endpoint answered but no <name> element was
    parseable — most commonly a 401.  Callers use the same list to
    infer OS (``.EXE`` suffix) and to spot HDB (``hdbnameserver`` /
    ``hdbindexserver`` etc.) without paying a second SOAP round-trip.
    """
    import re as _re
    try:
        if saprouter:
            from sap_saprouter import connect_through_saprouter
            sock = connect_through_saprouter(
                saprouter + f"/H/{host}/S/{port}",
                timeout=timeout, talk_mode=1,
            )
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))
        body = (
            '<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">'
            '<SOAP-ENV:Body><ns1:GetProcessList xmlns:ns1="urn:SAPControl">'
            '</ns1:GetProcessList></SOAP-ENV:Body></SOAP-ENV:Envelope>'
        )
        req = (
            f"POST / HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Content-Type: text/xml\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"\r\n{body}"
        )
        sock.sendall(req.encode())
        resp = b""
        try:
            while len(resp) < 32768:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
        except socket.timeout:
            pass
        sock.close()
        text = resp.decode("utf-8", errors="replace")
        if "401" in text[:80]:
            return []
        return _re.findall(r'<name>([^<]+)</name>', text)
    except Exception:
        return None


def _query_sapcontrol_os(host: str, port: int, timeout: float = 3,
                         saprouter: str = "") -> str:
    """Detect OS type via SAPControl GetProcessList.

    Process names ending with .EXE indicate Windows; otherwise Linux/Unix.
    GetProcessList is usually available without authentication.

    Returns os_type string ("Linux", "Windows") or "" if detection fails.
    """
    names = _query_sapcontrol_process_names(
        host, port, timeout=timeout, saprouter=saprouter)
    if not names:
        return ""
    if any(n.upper().endswith(".EXE") for n in names):
        return "Windows"
    return "Linux"


# HANA process names published by SAPControl.GetProcessList on a
# co-hosted HDB (S/4HANA "Suite on HANA" and "HANA Live" deployments).
# nameserver + indexserver are the two we can rely on; the daemon /
# preprocessor / xsengine / compileserver names show up on richer
# deployments and are extras that reinforce the verdict.
_HDB_PROCESS_MARKERS = (
    "hdbnameserver", "hdbindexserver", "hdbdaemon",
    "hdbpreprocessor", "hdbxsengine", "hdbcompileserver",
    "hdbstatisticsserver",
)


def _detect_hdb_from_process_names(names: list) -> bool:
    """True when SAPControl.GetProcessList reports at least one HDB
    engine process on the target host.  Matches lowercase-prefix so
    kernels that append PID / suffix to the name still trigger.
    """
    if not names:
        return False
    for raw in names:
        lo = (raw or "").lower()
        if any(lo.startswith(m) for m in _HDB_PROCESS_MARKERS):
            return True
    return False


# ---------------------------------------------------------------------------
# Client enumeration
# ---------------------------------------------------------------------------

def enumerate_system_clients(host: str, disp_port: int, timeout: float = 5,
                             max_workers: int = 20, verbose: bool = False,
                             sid_hint: str = "", saprouter: str = "",
                             terminal: str = "sapscanner") -> list:
    """Enumerate SAP clients via DIAG protocol.

    Args:
        sid_hint: Optional SID to use as log prefix (for already-known systems).
        saprouter: Optional SAProuter route string prefix.
        terminal: DIAG terminal-name string (Tier 2 T2.1 spoof support).
    Returns list of client number strings, e.g. ["000", "001", "100"].
    """
    tag = sid_hint or host
    print(f"[*] {tag}: Enumerating clients on {host}:{disp_port} via DIAG"
          f"{' (via SAProuter)' if saprouter else ''} ...")
    try:
        result = enumerate_clients(host, disp_port, timeout=timeout,
                                   max_workers=max_workers, verbose=verbose,
                                   saprouter=saprouter,
                                   sid_hint=sid_hint, terminal=terminal)
        clients = result.get("clients", [])
        status = result.get("status", "unknown")
        probed = result.get("probed", 0)
        errors = result.get("errors", 0)
        err_msg = result.get("error", "")
        if clients:
            print(f"[+] {tag}: Found {len(clients)} clients: {', '.join(clients[:15])}"
                  f"{'...' if len(clients) > 15 else ''}"
                  f" (probed={probed}, errors={errors})")
        else:
            # Surface the underlying error string so the operator
            # sees WHY enumeration produced nothing — previously
            # only status/probed/errors was shown, which reads as
            # "silently gave up" on SNC-required kernels.
            print(f"[*] {tag}: No clients found (status={status}, "
                  f"probed={probed}, errors={errors})")
            if err_msg:
                print(f"      reason: {err_msg}")
            # Break down the per-probe failure codes (issue #193) so the
            # operator can tell an SNC/compression drop (no_login_response)
            # from a load/firewall problem (timeout) at a glance.
            reasons_breakdown = result.get("error_reasons")
            if reasons_breakdown:
                parts = ", ".join(
                    f"{code}×{n}" for code, n in
                    sorted(reasons_breakdown.items(), key=lambda kv: -kv[1]))
                print(f"      probe failures: {parts}")
            # Even when DIAG init fails, client 000 is ALWAYS
            # present on any SAP system.  Return it so downstream
            # code (default-cred probe, RFC login) has something
            # concrete to try instead of an empty list.
            if status == "error":
                print(f"      (falling back to guaranteed client "
                      f"'000' so downstream tests still run)")
                return ["000"]
        return clients
    except Exception as e:
        print(f"[-] {tag}: Client enumeration error on {host}:{disp_port}: {e}")
        logger.debug(f"Client enum failed for {host}:{disp_port}: {e}")
        return []


# ---------------------------------------------------------------------------
# Build HostControlNode from scan result (SAP Host Agent, issue #91)
# ---------------------------------------------------------------------------

def _hostcontrol_colocated_sids(host_nodes) -> list:
    """SIDs the SAP Host Agent genuinely manages on this host.

    Excludes SAProuter nodes: a SAProuter is a network relay, not a SAP
    application instance managed by the Host Agent, so it must not appear
    in the HostControl entity's managed/linked list or earn a topology
    edge to it (operator-reported on issue #91).
    """
    return [n.sid for n in (host_nodes or [])
            if (getattr(n, "system_type", "") or "").upper() != "SAPROUTER"]


def _maybe_build_hostcontrol_node(scan_result: dict,
                                  co_located_sids=None,
                                  timeout: float = 2.5,
                                  saprouter: str = "") -> HostControlNode:
    """If the host exposes the SAP Host Agent (1128 saphost_http /
    1129 saphost_https), return a populated HostControlNode; else None.

    Reads the ORIGINAL scan_result (the SAP node builder has already
    stripped these ports from the app-server nodes), so the Host Agent
    becomes its own first-class map entity instead of an 'Inst XX' rider
    on a co-located SAP system (issue #91).

    Gated to avoid false positives on a non-SAP service squatting on
    1128/1129: the node is plotted only when EITHER
      * a positive Host-Agent fingerprint answers (query_host_agent_sid
        returns a SID via GetSystemInstanceList), OR
      * a real SAP system was discovered on the same host
        (``co_located_sids`` non-empty) — then an open 1128/1129 is
        almost certainly the box's own Host Agent.
    A bare open 1128/1129 with neither signal is NOT plotted (mirrors the
    METADATA_ONLY_SERVICES anti-clutter guard in _build_nodes_from_fast_scan).
    """
    host = scan_result.get("host", "")
    open_ports = scan_result.get("open_ports", {})
    # open_ports is a {port: {service, instance_nr}} dict on the fast-scan
    # path, but a plain list of open port numbers on the SAProuter path.
    # Support both so this builder works from either entry point.
    ha_ports = {}
    if isinstance(open_ports, dict):
        for p, info in open_ports.items():
            svc = info.get("service") if isinstance(info, dict) else None
            if svc in ("saphost_http", "saphost_https"):
                ha_ports[p] = svc
    else:
        try:
            portset = {int(p) for p in (open_ports or [])}
        except (TypeError, ValueError):
            portset = set()
        if 1128 in portset:
            ha_ports[1128] = "saphost_http"
        if 1129 in portset:
            ha_ports[1129] = "saphost_https"
    if not host or not ha_ports:
        return None

    co_located = [s for s in (co_located_sids or []) if s]

    # Positive fingerprint — skip the direct socket probe when tunnelling
    # through a SAProuter (the host-agent SOAP probe uses a plain socket
    # that won't traverse the tunnel; rely on co-located corroboration).
    ha = None
    if not saprouter:
        try:
            ha = query_host_agent_sid(host, timeout=timeout)
        except Exception as e:
            logger.debug("host-agent probe failed for %s: %s", host, e)
            ha = None

    if not ha and not co_located:
        # No agent answer and no co-located SAP system — likely not a
        # real Host Agent.  Don't clutter the map.
        return None

    http_port = next((p for p, s in ha_ports.items()
                      if s == "saphost_http"), 1128)
    https_port = next((p for p, s in ha_ports.items()
                       if s == "saphost_https"), 1129)

    managed = []
    version = ""
    sid_primary = ""
    if ha and ha.get("sid"):
        sid_primary = ha["sid"]
        managed = [ha["sid"]]
        version = str(ha.get("version", "") or "")

    node = HostControlNode(
        host=host,
        ip=host,
        http_port=http_port,
        https_port=https_port,
        ports=dict(ha_ports),
        reachable=True,
        version=version,
        sid_primary=sid_primary,
        managed_sids=managed,
        linked_sids=co_located,
        fingerprint_source="hostagent_soap" if ha else "scan",
    )
    node.findings.append(Finding(
        name="SAP Host Agent (SAPHostControl) exposed",
        severity=Severity.INFO,
        description=(
            f"SAP Host Agent reachable on {host} "
            f"({', '.join(f'{p}/{s}' for p, s in sorted(ha_ports.items()))}). "
            "Host-level management service (SAPHostControl / sapstartsrv) "
            "managing every SAP instance on the box. Surfaced as its own "
            "SAP(Host)Control entity so its ports are not mis-attributed to "
            "a co-located SAP instance."),
    ))
    return node


# ---------------------------------------------------------------------------
# Build SCCNode from scan result (Cloud Connector fingerprint)
# ---------------------------------------------------------------------------

def _maybe_build_scc_node(scan_result: dict, timeout: float = 5.0,
                          probe_default_creds: bool = False) -> SCCNode:
    """If 8443/tcp is open and looks like SCC, run the read-only fingerprint
    module and return a populated SCCNode.  Returns ``None`` when the host
    isn't an SCC (or 8443 is closed / fingerprint inconclusive).

    When ``probe_default_creds`` is True, additionally attempts a single
    form-auth POST per credential pair from
    ``sapmap_scc_admin.DEFAULT_CREDENTIALS`` and emits a finding either way.
    """
    host = scan_result.get("host", "")
    open_ports = scan_result.get("open_ports", {})
    if SCC_DEFAULT_PORT not in open_ports:
        return None

    try:
        from sapmap_scc_fingerprint import scc_fingerprint
    except ImportError as e:
        logger.debug("SCC fingerprint module unavailable: %s", e)
        return None

    fp = scc_fingerprint(host, port=SCC_DEFAULT_PORT, timeout=timeout)
    if not fp or not fp.get("is_scc"):
        return None

    node = SCCNode(
        host=host,
        ip=host,
        admin_ui_port=SCC_DEFAULT_PORT,
        version=fp.get("version", ""),
        version_source=fp.get("version_source", ""),
        bundle_hash=fp.get("bundle_hash", ""),
        favicon_sha256=fp.get("favicon_sha256", ""),
        favicon_mmh3=fp.get("favicon_mmh3", 0),
        tls_fingerprint=fp.get("tls", {}) or {},
        server_header=fp.get("server_header", ""),
        admin_ui_reachable=True,
    )
    print(f"[+] {host}: SAP Cloud Connector detected on :{SCC_DEFAULT_PORT}"
          f"{' v' + node.version if node.version else ''} "
          f"[server={node.server_header or '?'}]")

    ver_label = f" v{node.version}" if node.version else ""
    tls_v = (node.tls_fingerprint or {}).get("tls_version", "")
    emit_finding("INFO", host,
                 f"SAP Cloud Connector discovered on :{SCC_DEFAULT_PORT}{ver_label}"
                 f" (TLS {tls_v or '?'}, Server: {node.server_header or '?'})",
                 ref="scc.discovered",
                 meta={"port": SCC_DEFAULT_PORT,
                       "version": node.version,
                       "version_source": node.version_source,
                       "tls_version": tls_v,
                       "server": node.server_header})

    # Passive CVE buckets — version-range lookup with bundle-hash promotion.
    if node.version:
        try:
            from sapmap_scc_cve_buckets import score as _cve_score
            res = _cve_score(node.version, node.bundle_hash or "")
            node.cves_confirmed = list(res["confirmed"])
            node.cves_suspected = list(res["suspected"])
            node.cve_details = list(res["details"])
            for c in res["details"]:
                status = c.get("status", "suspected")
                tag = "CONFIRMED" if status == "confirmed" else "suspected"
                emit_finding(c["severity"], host,
                             f"SCC {node.version} [{tag}]: {c['headline']}",
                             cve=c["cve"], ref=c.get("ref", ""),
                             attack_capability="recon.scc_fingerprint")
        except Exception as e:
            logger.debug("CVE bucket lookup failed for %s: %s", host, e)

    # Opt-in default-credential probe (one POST per pair, no brute force).
    if probe_default_creds:
        try:
            from sapmap_scc_admin import probe_default_creds as _probe, logout
            live, sess, attempts = _probe(host, port=SCC_DEFAULT_PORT, timeout=timeout)
            if live and sess:
                node.default_creds_live = True
                node.admin_session_obtained = True
                node.pwned = True
                if sess.version:
                    node.version = sess.version
                    node.version_source = "api"
                emit_finding("CRITICAL", host,
                             f"SCC default credentials live: {sess.user}/manage",
                             ref="scc.default.creds.live",
                             attack_capability="creds.default_probe")
                logout(sess)
            else:
                tried = ", ".join(a["user"] for a in attempts) or "none"
                emit_finding("HIGH", host,
                             f"SCC default-cred probe ran (rejected): tried {tried}",
                             ref="scc.default.creds.absent.but.probed",
                             attack_capability="creds.default_probe")
        except Exception as e:
            logger.debug("Default-creds probe failed for %s: %s", host, e)

    return node


# ---------------------------------------------------------------------------
# Build SAPNode from scan results
# ---------------------------------------------------------------------------

def _reconcile_instance_sid(host, inst_nr, rfc_sid, rfc_sysinfo,
                            timeout=3, saprouter=""):
    """Prefer the authoritative per-instance SAPControl SID (50N13) over the
    gateway RFC_SYSTEM_INFO SID when they conflict (issue #155).

    On a host running more than one SAP SID, the gateway RFC probe for a
    *secondary* system's instance can return the *primary* system's SID
    (gateway proxying / sid_hint contamination).  That would attribute the
    instance's dispatcher + gateway ports to the wrong node, leaving the real
    owner with no gateway.  SAPControl's ``50N13`` is the instance agent for
    instance ``NN`` (gateway ``3300+NN`` and SAPControl ``50000+NN*100+13``
    are keyed by the same instance number, and an instance belongs to exactly
    one SID), so its SID is the ground truth.

    Returns ``(sid, sysinfo)`` — unchanged for a non-digit instance, or when
    SAPControl has no answer or agrees with the RFC SID.
    """
    if not (inst_nr or "").isdigit():
        return rfc_sid, rfc_sysinfo
    try:
        sc_port = 50000 + int(inst_nr) * 100 + 13
        (sc_sid, sc_j, sc_a, sc_db, _sc_http, _sc_https,
         _sc_name) = _query_sapcontrol_sid(
            host, sc_port, timeout=min(timeout, 3), saprouter=saprouter)
    except Exception:
        return rfc_sid, rfc_sysinfo
    if not sc_sid or sc_sid.upper() == (rfc_sid or "").upper():
        return rfc_sid, rfc_sysinfo
    # Conflict — trust SAPControl, but keep the RFC probe's enrichment
    # (kernel / hostname / release) which SAPControl doesn't carry.
    merged = dict(rfc_sysinfo or {})
    merged["sid"] = sc_sid
    if sc_j:
        merged["_is_java"] = True
    if sc_a:
        merged["_is_abap"] = True
    if sc_db and not merged.get("db_type"):
        merged["db_type"] = sc_db
    print(f"[*] {host}: instance {inst_nr} — gateway RFC reported SID="
          f"{rfc_sid} but SAPControl ({sc_port}) reports SID={sc_sid}; "
          f"trusting SAPControl so this instance's ports follow the real "
          f"owner (issue #155)")
    return sc_sid, merged


def _build_nodes_from_fast_scan(scan_result: dict, timeout: float = 10,
                                verbose: bool = False,
                                saprouter: str = "") -> list:
    """Build one or more SAPNodes from fast scan results + system info enrichment.

    Queries each discovered instance's gateway individually so that multiple SAP
    systems sharing the same IP address (different SIDs on different instance
    numbers) are detected as separate nodes rather than being collapsed into one.

    Args:
        saprouter: Optional SAProuter route prefix.  When set, all enrichment
                   (RFC_SYSTEM_INFO, client enum) is performed through the tunnel.
    """
    from collections import defaultdict

    host = scan_result["host"]
    # Filter out ports that belong exclusively to the SCC fingerprint
    # path.  When 8443 fails the WD fingerprint, it's retagged as
    # 'scc_admin' (see Pass-1 fingerprinting around line ~870) — that
    # port is then handed to _maybe_build_scc_node, which decides
    # whether to plot an SCCNode.  The SAP node builder must NOT
    # synthesise a UNK_* SAPNode purely from leftover scc_admin ports
    # — that produces false positives for non-SAP services squatting
    # on 8443 (Fortinet, custom admin UIs, etc.) when the SCC
    # fingerprint correctly rejects them.
    # Strip ports that belong to HOST-level services, not SAP application
    # instances, so the SAP node builder never attributes them to a SID:
    #   * scc_admin (8443) — the SCC fingerprint path (_maybe_build_scc_node)
    #     reads the ORIGINAL scan_result and plots an SCCNode when 8443 is a
    #     real Cloud Connector.  Synthesising a UNK_* SAPNode from a leftover
    #     scc_admin port produces false positives for non-SAP services
    #     squatting on 8443 (Fortinet, custom admin UIs, etc.).
    #   * saphost_http (1128) / saphost_https (1129) — the SAP Host Agent is
    #     a per-HOST management service managing every SID on the box, not a
    #     property of any one instance (issue #91).  _maybe_build_hostcontrol_node
    #     reads the ORIGINAL scan_result and plots a SAP(Host)Control entity
    #     for them.  Stripping them here is what stops Phase B folding the
    #     pseudo-instance 'XX' (1128/1129) onto a co-located SAP SID — the
    #     "Inst XX / ports 1128,1129" mis-attribution.
    _NON_SAP_NODE_SERVICES = {"scc_admin", "saphost_http", "saphost_https"}
    open_ports = {p: info for p, info in scan_result["open_ports"].items()
                  if info["service"] not in _NON_SAP_NODE_SERVICES}
    if not open_ports:
        # Nothing but host-level services (SCC / Host Agent) — no SAP
        # system to plot.  A host running ONLY the Host Agent is a
        # management endpoint; its SAP(Host)Control entity (if any) is
        # built separately from the original scan_result, so returning
        # [] here no longer loses the 1128/1129 information.
        return []

    # Backstop: should a future path ever re-introduce a host-level
    # service into open_ports, a host left with only metadata-only
    # services after filtering is still not a plottable SAP system.
    # (Normally unreachable now that saphost_* is stripped above —
    # kept as a defensive guard, mirroring the ticket-propagate
    # _ICM_ADMIN_PORTS denylist backstop.)
    METADATA_ONLY_SERVICES = {"saphost_http", "saphost_https"}
    remaining_services = {info["service"] for info in open_ports.values()}
    if remaining_services and remaining_services.issubset(
            METADATA_ONLY_SERVICES):
        print(f"[*] {host}: only SAP Host Agent ports open "
              f"({sorted(remaining_services)}) — no SAP system to "
              f"plot; skipping UNK_* node synthesis")
        return []

    # Collect instance numbers
    instance_nrs = sorted(set(
        v["instance_nr"] for v in open_ports.values()
    ))

    # Phase A: Query SID for EACH instance individually
    instance_sid_map = {}   # {instance_nr: sid}
    instance_sysinfo = {}   # {instance_nr: sys_info dict}

    # Track first SID discovered on this host so later per-instance
    # enrichments can short-circuit the DIAG/MS-HTTP SID fallbacks.
    known_host_sid = ""

    for inst_nr in instance_nrs:
        # Find gateway port belonging to this instance
        gw_port = None
        for port, info in sorted(open_ports.items()):
            if info["service"] == "gateway" and info["instance_nr"] == inst_nr:
                gw_port = port
                break

        # Try gateway port for this instance
        if gw_port:
            sys_info = enrich_system_info(host, gw_port, timeout=timeout,
                                          verbose=verbose,
                                          sid_hint=known_host_sid,
                                          saprouter=saprouter)
            if sys_info.get("sid"):
                _sid, sys_info = _reconcile_instance_sid(
                    host, inst_nr, sys_info["sid"], sys_info,
                    timeout=timeout, saprouter=saprouter)
                instance_sid_map[inst_nr] = _sid
                # #248 — promote this instance's authoritative SAP name
                # (captured by enrich_system_info's SAPControl fan-out) onto
                # the per-instance sys_info so the downstream InstanceInfo
                # construction stamps it.  Without this, the main ABAP path
                # (gateway-RFC succeeds → SID set → SAPControl fallback at
                # ~6230 is skipped by `if inst_nr in instance_sid_map:
                # continue`) would never surface the name.
                _names_map = sys_info.get("instance_names") or {}
                sys_info["instance_name"] = _names_map.get(inst_nr, "")
                instance_sysinfo[inst_nr] = sys_info
                if not known_host_sid:
                    known_host_sid = _sid
                continue

        # No gateway open (or gateway enrichment yielded no SID) — try the
        # dispatcher+100 formula, but skip when it would land on the same
        # port we already probed (wasted ~25s of fallback timeouts over a
        # SAProuter).  Also keep the partial sys_info from the first call
        # so hostname / kernel / OS aren't lost when only the SID is missing.
        first_sys_info = sys_info if gw_port else None
        for port, info in sorted(open_ports.items()):
            if info["service"] == "dispatcher" and info["instance_nr"] == inst_nr:
                derived_gw = port + 100  # 32XX -> 33XX
                if derived_gw == gw_port:
                    print(f"[*] {host}: dispatcher+100 ({derived_gw}) == "
                          f"gateway already tried — skipping redundant retry")
                    break
                print(f"[*] {host}: No gateway for instance {inst_nr}, trying dispatcher+100 = {derived_gw}")
                sys_info = enrich_system_info(host, derived_gw, timeout=timeout,
                                              verbose=verbose,
                                              sid_hint=known_host_sid,
                                              saprouter=saprouter)
                if sys_info.get("sid"):
                    _sid, sys_info = _reconcile_instance_sid(
                        host, inst_nr, sys_info["sid"], sys_info,
                        timeout=timeout, saprouter=saprouter)
                    instance_sid_map[inst_nr] = _sid
                    # #248 — same instance_name promotion as the gw_port branch.
                    _names_map = sys_info.get("instance_names") or {}
                    sys_info["instance_name"] = _names_map.get(inst_nr, "")
                    instance_sysinfo[inst_nr] = sys_info
                    if not known_host_sid:
                        known_host_sid = _sid
                # Restore the derived gateway port to open_ports when the
                # RFC_SYSTEM_INFO probe returned any SAP-shaped evidence
                # (sid / hostname / kernel / sap_release).  The Phase-1
                # CPIC verifier is stricter than the RFC-SYSTEM-INFO
                # Chipik F_SAP_INIT path — a gateway that silently drops
                # the startrfc CPIC handshake but happily leaks
                # component=SAP-Gateway + kernel_release + hostname on
                # the RFC probe is a real SAP gateway that the CPIC
                # verifier dropped as "non-SAP" (operator-reported SB6:
                # port 3300 confirmed by RFC probe but missing from the
                # Open Ports panel because it was deleted at CPIC time).
                if any(sys_info.get(k) for k in
                       ("sid", "hostname", "kernel", "sap_release")):
                    if derived_gw not in open_ports:
                        open_ports[derived_gw] = {
                            "service": "gateway",
                            "instance_nr": inst_nr,
                        }
                        print(f"[+] {host}:{derived_gw} restored as "
                              f"gateway — CPIC verify dropped it but "
                              f"RFC_SYSTEM_INFO confirmed SAP presence "
                              f"(kernel={sys_info.get('kernel') or '?'}, "
                              f"host={sys_info.get('hostname') or '?'})")
                break
        # Preserve what we learned from the first enrichment so downstream
        # node-build can still show hostname/kernel/OS even without a SID.
        if (inst_nr not in instance_sysinfo) and first_sys_info and any(
                first_sys_info.get(k) for k in
                ("hostname", "kernel", "os_type", "sap_release")):
            instance_sysinfo[inst_nr] = first_sys_info

        if inst_nr in instance_sid_map:
            continue

        # Try SAPControl as last resort for this instance — pure Java stacks
        # without an open ABAP gateway end up here, and the node would otherwise
        # land on the map with empty OS/DB/kernel fields.  Capture db_type
        # (returned by _query_sapcontrol_sid) and os_type (via _query_sapcontrol_os)
        # so the downstream node-build reads them.
        if inst_nr.isdigit():
            sc_port = 50000 + int(inst_nr) * 100 + 13
            (sc_sid, sc_j, sc_a, sc_db, sc_http, sc_https,
             sc_inst_name) = _query_sapcontrol_sid(
                 host, sc_port, timeout=min(timeout, 3))
            if sc_sid:
                instance_sid_map[inst_nr] = sc_sid
                sc_os = _query_sapcontrol_os(
                    host, sc_port, timeout=min(timeout, 3)) or ""
                instance_sysinfo[inst_nr] = {
                    "sid": sc_sid,
                    "_is_java": sc_j, "_is_abap": sc_a,
                    "db_type": sc_db or "",
                    "os_type": sc_os,
                    # #248 — authoritative SAP instance name (e.g. ASCS01)
                    "instance_name": sc_inst_name,
                    "icm_http": sc_http,
                    "icm_https": sc_https,
                }
                bits = []
                if sc_j: bits.append("JAVA")
                if sc_a: bits.append("ABAP")
                if sc_db: bits.append(f"DB={sc_db}")
                if sc_os: bits.append(f"OS={sc_os}")
                print(f"[+] {host}: SID from SAPControl ({host}:{sc_port}): "
                      f"{sc_sid}  [{', '.join(bits) if bits else '?'}]")

    # Phase A1.5: promote SID discovered by fingerprint_web_dispatcher
    # from /sap/public/info into instance_sid_map + instance_sysinfo.
    # A host that ONLY exposes an ICM (say port 80 or 443, with the
    # dispatcher / gateway / SAPControl all firewalled) reaches this
    # point with instance_sid_map still empty for its WD-tagged
    # instance.  Without this pass, Phase A3 would synthesise a Wxx
    # placeholder even though the WD fingerprint just lifted the real
    # SID out of RFCSI_EXPORT.  Operator-reported: 192.168.2.29:80
    # (W74) was plotting as W1D because Phase A3 fired first.
    wd_info = scan_result.get("wd_info", {}) or {}
    for p, fp in wd_info.items():
        real_sid = (fp.get("sid") or "").strip()
        if not real_sid:
            continue
        port_info = open_ports.get(p)
        if not port_info:
            continue
        # When /sap/public/info returned RFCDEST with the "_NN"
        # instance suffix, replace the port-scanner's "WD" placeholder
        # instance_nr with the real one.  Also update the parent list
        # of instance_nrs so downstream phases group correctly.
        real_inst = (fp.get("instance_nr") or "").strip()
        placeholder_inst = port_info.get("instance_nr", "")
        if real_inst and placeholder_inst == "WD":
            port_info["instance_nr"] = real_inst
            if placeholder_inst in instance_nrs:
                instance_nrs.remove(placeholder_inst)
            if real_inst not in instance_nrs:
                instance_nrs.append(real_inst)
            instance_nrs.sort()
        inst_nr = port_info.get("instance_nr", "")
        if not inst_nr or inst_nr in instance_sid_map:
            continue
        instance_sid_map[inst_nr] = real_sid
        merged = {
            "sid": real_sid,
            "hostname": fp.get("hostname", ""),
            "os_type": fp.get("os_type", ""),
            "db_type": fp.get("db_type", ""),
            "kernel": fp.get("kernel", ""),
            "sap_release": fp.get("sap_release", ""),
            "_is_abap": True,
        }
        existing = instance_sysinfo.get(inst_nr) or {}
        for k, v in merged.items():
            if v and not existing.get(k):
                existing[k] = v
        instance_sysinfo[inst_nr] = existing
        if not known_host_sid:
            known_host_sid = real_sid
        print(f"[+] {host}:{p}: SID from /sap/public/info: {real_sid} "
              f"[{fp.get('sap_release') or '?'} kernel="
              f"{fp.get('kernel') or '?'} OS={fp.get('os_type') or '?'} "
              f"DB={fp.get('db_type') or '?'}]")

    # Phase A2: Split off SAProuter-only instances into their own synthetic
    # SID *before* the default-SID fallback, so port 3299 on a host that
    # also has real SAP instances doesn't get folded into the SAP SID's
    # node.  A SAProuter belongs on the map as its own box.
    #
    # SID scheme: "R" + hex of IPv4 last octet (e.g. 192.168.2.209 → "RD1",
    # 192.168.2.210 → "RD2").  Unique per-host within a /24 and stable
    # across runs (crc32 fallback for non-IPv4 inputs so hostnames also
    # map to a reproducible SID).  To pin a custom SID for scripting,
    # register the router up-front with `add_system sid: <SID> ip: <IP>
    # instance: "99"` — the scanner reuses an existing node at that IP
    # rather than synthesising a new one.
    def _router_sid_for(ip_str: str) -> str:
        try:
            last = int(ip_str.split(".")[-1]) & 0xFF
        except Exception:
            import zlib
            last = zlib.crc32(ip_str.encode("utf-8", "replace")) & 0xFF
        return f"R{last:02X}"

    router_sid = None
    for inst_nr in list(instance_nrs):
        inst_services = {
            info["service"] for port, info in open_ports.items()
            if info["instance_nr"] == inst_nr
        }
        if inst_services == {"saprouter"} and inst_nr not in instance_sid_map:
            router_sid = router_sid or _router_sid_for(host)
            instance_sid_map[inst_nr] = router_sid

    # Phase A3: WD-only / ICM-only instances.  A host that runs ONLY a
    # Web Dispatcher (no co-located ABAP/Java instance) or that only
    # exposes a hardened ICM port (e.g. ABAP/Java with the dispatcher
    # firewalled and only HTTPS 443 reachable) doesn't expose a 32XX
    # dispatcher or 5XX13 SAPControl, so the SID-discovery cascade
    # above yields nothing.  Synthesise a stable per-host SID of the
    # form "W" + last-octet-hex so the system lands on the map as its
    # own node (matching the saprouter convention) and gets
    # fingerprinted downstream — for ICM-only ports the downstream
    # /sap/public/info correction will rename the placeholder to the
    # real SID once the HTTP probe lands.
    #
    # ICM-only nuance: WD ports and standalone-HTTPS ABAP hosts belong
    # on the map as their own boxes, but a stray ICM port co-located
    # with an already-discovered SAP system (e.g. 8080 sitting on a
    # host that already has S4D on inst 02) is almost always the same
    # system's ICM under a non-canonical instance number, not a fresh
    # box.  Only synthesise a Wxx SID for an ICM-only instance when
    # NO other real SID exists on this host — otherwise let Phase B
    # fold the ICM port into the host's default_sid (the first known
    # non-router SID).  Operator-reported false positive: S4D + ICM
    # on 8080 at 192.168.2.209 produced a phantom WD1 node.
    non_router_sids_present = any(
        s != router_sid for s in instance_sid_map.values()
    )
    wd_sid = None
    wd_services_set = {"wd_http", "wd_https"}
    icm_services_set = {"icm_http", "icm_https"}
    wd_or_icm_set = wd_services_set | icm_services_set
    for inst_nr in list(instance_nrs):
        inst_services = {
            info["service"] for port, info in open_ports.items()
            if info["instance_nr"] == inst_nr
        }
        if inst_nr in instance_sid_map:
            continue
        is_pure_wd = (inst_services & wd_services_set
                       and not (inst_services - wd_or_icm_set))
        is_pure_icm = (inst_services
                        and not (inst_services & wd_services_set)
                        and inst_services.issubset(icm_services_set))
        if not (is_pure_wd or (is_pure_icm and not non_router_sids_present)):
            continue
        try:
            last = int(host.split(".")[-1]) & 0xFF
        except Exception:
            import zlib
            last = zlib.crc32(host.encode("utf-8", "replace")) & 0xFF
        wd_sid = wd_sid or f"W{last:02X}"
        instance_sid_map[inst_nr] = wd_sid

    # Phase B: Assign unresolved instances to the first known SID (or UNK).
    # Skip router_sid when picking the default — the router should never
    # become the host for orphan instances on the same IP.
    default_sid = next(
        (s for s in instance_sid_map.values() if s != router_sid),
        f"UNK_{host.replace('.', '_')}",
    )
    for inst_nr in instance_nrs:
        if inst_nr not in instance_sid_map:
            instance_sid_map[inst_nr] = default_sid

    # Phase C: Group instances by their SID
    sid_instances = defaultdict(list)
    for inst_nr in instance_nrs:
        sid_instances[instance_sid_map[inst_nr]].append(inst_nr)

    # Phase D: Build one SAPNode per discovered SID
    nodes = []
    for sid, inst_nrs_for_sid in sid_instances.items():
        # Merge enrichment data across all instances of this SID.  On dual-
        # stack or pure-Java systems the ABAP gateway (kernel/release) and
        # the Java dispatcher (SAPControl OS/DB) sit on different instances,
        # so a simple "take the first" picks one and leaves the other's
        # fields empty.  Prefer non-empty values.
        sys_info = {}
        for inr in inst_nrs_for_sid:
            s = instance_sysinfo.get(inr) or {}
            if not s.get("sid"):
                continue
            for k, v in s.items():
                if v and not sys_info.get(k):
                    sys_info[k] = v

        sc_is_java = sys_info.get("_is_java", False)
        sc_is_abap = sys_info.get("_is_abap", False)

        # Build InstanceInfo objects for only this SID's instances
        instances = []
        for inst_nr in inst_nrs_for_sid:
            inst_ports = {
                port: info["service"]
                for port, info in open_ports.items()
                if info["instance_nr"] == inst_nr
            }
            # Record HTTP/HTTPS ports we learned from the SAPControl
            # GetInstanceProperties -> ICM / ICMS URLs for this instance,
            # so downstream code (e.g. create_user_java via GW SAPXPG) can
            # find the Java dispatcher URL without relying on the
            # 50000+nn*100 convention.
            isi = instance_sysinfo.get(inst_nr) or {}
            icm_http = isi.get("icm_http", 0)
            icm_https = isi.get("icm_https", 0)
            if icm_http and icm_http not in inst_ports:
                inst_ports[icm_http] = "java_http"
            if icm_https and icm_https not in inst_ports:
                inst_ports[icm_https] = "java_https"
            instances.append(InstanceInfo(
                instance_nr=inst_nr,
                ip=host,
                ports=inst_ports,
                # #248 — authoritative SAP instance name (e.g. ASCS01).
                # Empty when SAPControl did not surface it; port inference
                # then fills the role in SAPNode.recompute_instance_roles().
                instance_name=(isi.get("instance_name") or ""),
            ))

        # Detect HANA from this SID's instance ports
        sid_port_services = [
            open_ports[p]["service"]
            for p in open_ports
            if open_ports[p]["instance_nr"] in inst_nrs_for_sid
        ]
        has_hana_port = "hana_sql" in sid_port_services
        db_type = sys_info.get("db_type", "")
        if has_hana_port and not db_type:
            db_type = "HDB"
            print(f"[+] {sid}: HANA database detected via SQL port")

        # Co-hosted HDB — the HANA SQL port lives on a DIFFERENT
        # instance nr on the SAME host (typical Suite-on-HANA
        # deployment: SBD-ABAP on inst 00/01, HDB on inst 10 with
        # port 31013).  The per-instance grouping above missed it
        # because instance 10's SID is the HDB tenant name (e.g.
        # "S4H"), so this SID's own ports don't include hana_sql.
        # Only apply when we haven't already resolved db_type via
        # RFCSI / SAPControl / /sap/public/info, and skip pure-HANA
        # tenants themselves (they're handled by has_hana_port).
        if not db_type and not has_hana_port:
            all_host_services = {info["service"]
                                  for info in open_ports.values()}
            if "hana_sql" in all_host_services:
                db_type = "HDB"
                _hana_ports = sorted(
                    p for p, info in open_ports.items()
                    if info["service"] == "hana_sql")
                print(f"[+] {sid}: HDB co-hosted on same host — "
                      f"HANA SQL port(s) {_hana_ports} present on a "
                      f"sibling instance; marking db_type=HDB")

        # Determine system type from this SID's ports + SAPControl hints
        has_dispatcher = "dispatcher" in sid_port_services
        has_saprouter = "saprouter" in sid_port_services
        has_saphost = any(s in ("saphost_http", "saphost_https") for s in sid_port_services)
        has_wd = any(s in ("wd_http", "wd_https") for s in sid_port_services)
        has_icm_only = (not has_dispatcher
                          and any(s in ("icm_http", "icm_https")
                                    for s in sid_port_services))
        type_parts = []
        if sc_is_abap or has_dispatcher:
            type_parts.append("ABAP")
        if sc_is_java:
            type_parts.append("JAVA")
        if type_parts:
            system_type = "+".join(type_parts)
        elif has_wd:
            system_type = "WEB_DISPATCHER"
        elif has_saprouter:
            system_type = "SAPROUTER"
        elif has_hana_port:
            system_type = "HANA"
        elif has_icm_only:
            # A host exposing only ICM HTTP/HTTPS (fingerprinted as SAP ICM
            # but not positively confirmed wd_http/wd_https) is an HTTP
            # front-end — classify it WEB_DISPATCHER rather than letting it
            # fall through to the generic "SAP" default (issue #90).  Placed
            # AFTER has_saprouter/has_hana_port so a real router or a HANA
            # host that also exposes an ICM port keeps its specific type;
            # an open 3299 can no longer force SAPROUTER anyway because the
            # saprouter label is now NI-handshake-gated.  is_web_dispatcher
            # stays driven by the WD fingerprint; this only sets the label.
            system_type = "WEB_DISPATCHER"
        elif has_saphost:
            system_type = "SAP"
        else:
            system_type = "SAP"
        # SAPControl is the authority on ABAP vs JAVA when available.
        if sc_is_java and not sc_is_abap:
            system_type = "JAVA"

        # Verbose explanation of the stack decision — useful for spotting
        # cross-SID contamination on multi-SID hosts and for understanding
        # why the badge ended up the way it did.
        reasons = []
        if sc_is_abap:
            reasons.append("sc_is_abap=True (SAPControl reported ABAP for "
                            "an instance owned by this SID)")
        if sc_is_java:
            reasons.append("sc_is_java=True (SAPControl reported JAVA for "
                            "an instance owned by this SID)")
        if has_dispatcher:
            reasons.append(f"has_dispatcher=True (port 32xx open: "
                            f"{[p for p,s in open_ports.items() if s['service']=='dispatcher' and s['instance_nr'] in inst_nrs_for_sid]})")
        if has_saprouter:
            reasons.append("has_saprouter=True (port 3299 open)")
        if has_hana_port:
            reasons.append("has_hana_port=True (HANA SQL port detected)")
        if has_saphost:
            reasons.append("has_saphost=True (SAP Host Agent port 1128/1129)")
        if not reasons:
            reasons.append("no positive signal — defaulted to 'SAP'")
        print(f"[*] {sid}: stack decision -> '{system_type}' "
              f"(instances {','.join(inst_nrs_for_sid)})")
        for r in reasons:
            print(f"[*] {sid}:   reason: {r}")

        # Enumerate clients from this SID's dispatcher ports
        clients = []
        for port, info in sorted(open_ports.items()):
            if (info["service"] == "dispatcher"
                    and info["instance_nr"] in inst_nrs_for_sid):
                client_list = enumerate_system_clients(host, port, timeout=timeout,
                                                       verbose=verbose,
                                                       saprouter=saprouter)
                if client_list:
                    clients = [{"nr": c, "category": ""} for c in client_list]
                    break

        node = SAPNode(
            sid=sid,
            system_type=system_type,
            hostname=sys_info.get("hostname", ""),
            ip=host,                       # the REACHABLE IP we scanned
            # RFC_SYSTEM_INFO's self-reported IP (RFCIPADDR), kept only when it
            # differs from the reachable one — it's often an internal/NAT
            # address (e.g. Docker 172.17.x) that isn't routable from here.
            reported_ip=(sys_info.get("ip", "")
                         if sys_info.get("ip", "")
                         and sys_info.get("ip", "") != host else ""),
            instances=instances,
            os_type=sys_info.get("os_type", ""),
            db_type=db_type or sys_info.get("db_type", ""),
            kernel=sys_info.get("kernel", ""),
            kernel_patch=sys_info.get("kernel_patch", ""),
            sap_release=sys_info.get("sap_release", ""),
            clients=clients,
            sysinfo_source=sys_info.get("sysinfo_source", ""),
        )
        # Tag confirmed Web Dispatchers (drives ICMAD severity ladder
        # in check_cve_2022_22536 + GUI menu gating in sapmap_html).
        # Also stash the kernel/version extracted from the WD's Server
        # banner if we got it — feeds the patch-table verdict.
        wd_info_map = scan_result.get("wd_info", {}) if isinstance(
            scan_result, dict) else {}
        for inst in instances:
            for p in inst.ports:
                if p in wd_info_map and wd_info_map[p].get("is_wd"):
                    node.is_web_dispatcher = True
                    fp = wd_info_map[p]
                    if fp.get("wd_version") and not node.kernel:
                        # WD version is reported like "7.53.0" — keep
                        # only the major.minor for the kernel field.
                        try:
                            node.kernel = fp["wd_version"].split(".")[0] \
                                + fp["wd_version"].split(".")[1]
                        except (IndexError, AttributeError):
                            pass
                    # Stamp cache state + discovered backends onto the
                    # node so the GUI / report / ICMAD severity logic
                    # can use them without re-probing.
                    cache_info = fp.get("cache") or {}
                    if cache_info.get("enabled"):
                        node.wd_cache_enabled = True
                        node.wd_cache_evidence = cache_info.get(
                            "evidence", "")
                    backends_info = fp.get("backends") or {}
                    raw_backends = backends_info.get("backends", []) or []
                    if raw_backends:
                        node.wd_backends = [
                            dict(b, linked_node_sid="")
                            for b in raw_backends
                        ]
                    break
            if node.is_web_dispatcher:
                break
        # Attach saprouter prefix so all subsequent operations (exploit, RFC,
        # secstore, SXPG) automatically route through the tunnel.
        if saprouter:
            node.saprouter = saprouter

        # Tag dpmon virtual SAP* eligibility (kernel >= 790 AND ABAP
        # stack present).  SAP Note 3303172 — gates a kernel-blessed
        # path from OS-exec to a SAP* one-time password.  ABAP-only
        # feature, so pure-Java / HANA / WD / SAProuter nodes never
        # qualify even on a 790+ kernel.
        try:
            from sap_dpmon_sapstar import is_dpmon_sap_star_available
            node.dpmon_sap_star_available = is_dpmon_sap_star_available(
                node.kernel, node.system_type)
        except Exception:
            # Module not importable yet (test isolation) — leave default
            node.dpmon_sap_star_available = False

        # SNC posture probe — info only, no Finding raised.  Pick the right
        # carrier based on system_type: dispatcher (DIAG) for app servers,
        # router port for SAProuter nodes.  Failures are silently swallowed
        # so an offline SNC check never blocks a successful discovery.
        try:
            snc_port = 0
            snc_protocol = ""
            if system_type == "SAPROUTER":
                for p, pinfo in open_ports.items():
                    if pinfo["service"] == "saprouter":
                        snc_port = p
                        snc_protocol = "router"
                        break
            else:
                # Prefer this SID's own dispatcher (3200-3299)
                for p, pinfo in sorted(open_ports.items()):
                    if (pinfo["service"] == "dispatcher"
                            and pinfo["instance_nr"] in inst_nrs_for_sid):
                        snc_port = p
                        snc_protocol = "diag"
                        break

            if snc_port and snc_protocol:
                from sap_snc import (
                    scan_snc_diag, scan_snc_router, format_summary,
                )
                if snc_protocol == "diag":
                    node.snc_info = scan_snc_diag(
                        host, snc_port, timeout=min(timeout, 6),
                        saprouter=saprouter)
                else:
                    node.snc_info = scan_snc_router(
                        host, snc_port, timeout=min(timeout, 6),
                        saprouter=saprouter)
                print(f"[+] {sid}: {format_summary(node.snc_info)} "
                      f"(probed {snc_protocol}://{host}:{snc_port})")

            # Harvest the SNC partner name from the MS text/logon list (issue
            # #167) so network-scanned systems show their SNC identity in the
            # SNC panel without a separate Re-probe.  Only when the node has a
            # discovered MS port, so we don't GET every scanned node blindly.
            if system_type != "SAPROUTER" and _has_ms_port(node):
                try:
                    _cands = _ms_http_candidates(node)
                    if _cands:
                        harvest_ms_snc_name(node, _cands,
                                            timeout=min(timeout, 6),
                                            saprouter=saprouter)
                except Exception as _he:
                    logger.debug(f"SNC-name harvest failed for {sid}: {_he}")
        except Exception as e:
            # Probe is best-effort — don't let it block node creation.
            logger.debug(f"SNC probe failed for {sid} on {host}: {e}")

        nodes.append(node)

    # Issue #321 follow-up — attach a single INFO finding on each
    # built node that lists the non-SAP TCP ports Pass 3 found open
    # on the host.
    _attach_extra_tcp_open_finding(scan_result, nodes)

    return nodes


def _attach_extra_tcp_open_finding(scan_result: dict, nodes: list) -> None:
    """Attach the INFO Finding that lists ``extra_tcp_open`` ports
    on every SAP node built from the host (issue #321 follow-up).

    Factored out of ``_build_nodes_from_fast_scan`` so tests can
    exercise the emission without stubbing the full network-dependent
    enrichment chain.  Idempotent: safe to call twice; the duplicate
    finding would simply be appended again (callers shouldn't do
    that, but it's not corrupting).

    Signals the host-level exposure that all-ports (Pass 3) surfaced
    — adjacent services like SSH, SMTP, custom HTTP, DB cockpits,
    etc. that the operator should enumerate manually.  Only emitted
    when Pass 3 actually ran AND found non-SAP open ports.  Matches
    plan §2 "Store non-SAP discovered ports? -> No, log-only via a
    single INFO finding".
    """
    extras = sorted(set(scan_result.get("extra_tcp_open") or ()))
    if not extras or not nodes:
        return
    host = scan_result.get("host", "?")
    extras_str = ", ".join(str(p) for p in extras)
    finding = Finding(
        name="Non-SAP TCP ports open on host",
        severity=Severity.INFO,
        description=(
            f"The all-ports (Pass 3) sweep found {len(extras)} "
            f"TCP port(s) open on {host} that did NOT match any "
            f"SAP fingerprint: {extras_str}.  These are logged "
            f"for operator awareness — they may be adjacent "
            f"services (SSH, SMTP, custom HTTP, DB cockpits, "
            f"etc.) and can broaden the engagement's attack "
            f"surface if they share credentials or host filesystem "
            f"with the SAP instance.  Enumerate manually "
            f"(nmap -sV / manual banner-grab) if they are in "
            f"scope."),
        remediation=(
            "Audit each listed port against the system's "
            "intended exposure.  Close or firewall off any that "
            "are not required.  Rotate any shared credentials "
            "(local OS, DB, management-plane) that an attacker "
            "with host access via these services could use to "
            "pivot into the SAP instance."),
    )
    # Attach to EVERY SAP node built from this host — multiple SIDs
    # may co-exist on one host (SB1/SB2 lab case); each deserves to
    # see the host-level exposure.
    for n in nodes:
        n.findings.append(finding)


def match_wd_backends_to_nodes(nodes: list,
                                  promote_unmatched: bool = False) -> list:
    """Post-scan pass: link each WD's wd_backends entries to existing
    SAPNodes on the map.

    For each (WD-node, backend-entry) pair, set
    backend["linked_node_sid"] to the SID of the SAPNode that most
    likely IS this backend.  Match heuristics, in order:

      1. The same IP appears in another node's instances.ports (rare
         on truly standalone WDs but common on co-located lab setups).
      2. The Server-header signature contains a SAPNode's
         sap_release / kernel.
      3. The Server-header signature contains a SAPNode's hostname
         (rare — most banners don't leak hostnames).

    Unmatched backends — i.e. the WD revealed there's a backend it
    talks to, but the wire-level data is too thin to identify it as
    an existing on-map SAPNode — are LEFT WITH linked_node_sid=""
    by default.  Engagement-day reality: a Server-header bucket
    ("AS Java 7.50") is too generic to deserve a synthetic node on
    the map — the WD's wd_backends list (visible in the node-details
    panel) carries the same information without cluttering the SVG.
    Real-SID placeholders are created only by the admin-table
    extraction path (_enrich_wd_backends_from_admin_table) which
    has authoritative SID + MSHOST + MSPORT.

    Pass ``promote_unmatched=True`` to opt into the legacy behaviour
    where each unmatched backend gets a synthetic placeholder SAPNode
    with a B-prefix SID (e.g. ``B0B1`` for WD ``W0B``'s first
    unmatched backend).  Kept as an option for operators who want
    *some* visual signal even when the bucket is generic.

    Returns the list of newly-created placeholder SAPNodes (empty
    when promote_unmatched=False or every backend already linked).
    Caller is responsible for adding them to whatever state
    container holds the map.
    """
    if not nodes:
        return []
    new_nodes: list = []
    # Snapshot the current node set so each placeholder gets a unique
    # SID based on a counter local to the source WD.
    existing_sids = {n.sid for n in nodes}
    for wd in nodes:
        if not getattr(wd, "is_web_dispatcher", False):
            continue
        backends = getattr(wd, "wd_backends", []) or []
        # Per-WD index for synthetic-SID synthesis ("BK0B1", "BK0B2"...)
        synth_idx = 0
        # Strip the "W" prefix off the WD's SID for the placeholder
        # prefix.  e.g. WD "W0B" -> placeholder "B0B<n>"; WD "WDP"
        # (operator-typed) -> placeholder "BDP<n>".
        wd_sid = wd.sid or "WD"
        prefix_hex = wd_sid[1:3] if len(wd_sid) >= 3 else "XX"
        for bk in backends:
            sig = bk.get("server_header", "") or ""
            if not sig:
                continue
            # Strategy 1+2: look for a SAPNode whose release/kernel
            # appears in the Server string.  "SAP NetWeaver
            # Application Server 7.54 / AS Java 7.50" should match
            # any Java node with sap_release=750 OR kernel=754.
            sig_lower = sig.lower()
            matched = False
            for other in nodes:
                if other is wd:
                    continue
                hits = []
                # Look for "AS Java X.YY" / "AS ABAP X.YY" tokens
                for key in (other.sap_release, other.kernel):
                    if not key:
                        continue
                    if (key.isdigit() and len(key) in (3, 4)):
                        dotted = f"{key[0]}.{key[1:]}"
                        if dotted in sig:
                            hits.append(dotted)
                # Strategy 3: hostname substring match (when available)
                if (other.hostname
                        and other.hostname.lower() in sig_lower
                        and len(other.hostname) > 3):
                    hits.append(other.hostname)
                if hits:
                    bk["linked_node_sid"] = other.sid
                    matched = True
                    break
            if matched or not promote_unmatched:
                continue
            # Synthesise a placeholder node for this backend.  The
            # SID has a leading "B" so it can't collide with the
            # router (R-prefix), WD (W-prefix), or real-system SIDs.
            synth_idx += 1
            candidate_sid = f"B{prefix_hex}{synth_idx}"
            # Bump if collision (rare, but guard anyway)
            while candidate_sid in existing_sids:
                synth_idx += 1
                candidate_sid = f"B{prefix_hex}{synth_idx}"
            existing_sids.add(candidate_sid)
            # Pull stack hint from the Server header
            stype = "SAP"
            if "AS Java" in sig:
                stype = "JAVA"
            elif "AS ABAP" in sig:
                stype = "ABAP"
            # Kernel: prefer the wd_version_hint already extracted
            kernel = bk.get("wd_version_hint", "") or ""
            placeholder = SAPNode(
                sid=candidate_sid,
                system_type=stype,
                hostname="",        # unknown — only the WD knows
                ip="",              # unknown
                instances=[],       # nothing scanned directly
                kernel=kernel,
            )
            placeholder.discovered_via_wd_sid = wd_sid
            bk["linked_node_sid"] = candidate_sid
            new_nodes.append(placeholder)
    return new_nodes


def discover_systems(targets: list, instance_range: tuple = DEFAULT_INSTANCE_RANGE,
                     timeout: float = DEFAULT_TIMEOUT, threads: int = DEFAULT_THREADS,
                     fast_mode: bool = True, cancel_event: threading.Event = None,
                     progress_callback=None, verbose: bool = False,
                     skip_alive: bool = False, concurrent_hosts: int = 5,
                     port_timeout: float = 3.0,
                     node_callback=None,
                     scc_callback=None,
                     hostcontrol_callback=None,
                     scc_probe_default_creds: bool = False,
                     all_ports: bool = False,
                     port_range: tuple = (1, 65535),
                     all_ports_timeout: float = 1.0,
                     all_ports_threads: int = 64) -> list:
    """Main entry point: discover SAP systems on the network.

    Args:
        targets: list of IP addresses (from parse_targets)
        instance_range: (start, end) instance numbers
        timeout: socket timeout
        threads: scan threads
        fast_mode: if True, only scan 32XX/33XX ports
        cancel_event: cancellation signal
        progress_callback: callable for progress updates
        verbose: print detailed output
        skip_alive: skip the alive sweep (scan all targets)
        concurrent_hosts: max hosts to port-scan in parallel
        port_timeout: TCP timeout for port probes
        node_callback: callable(SAPNode) invoked as each system is discovered
        scc_callback:  callable(SCCNode) invoked as each Cloud Connector is fingerprinted
        hostcontrol_callback: callable(HostControlNode) invoked as each SAP Host Agent
                   (SAP(Host)Control, issue #91) is fingerprinted

    Returns:
        list of SAPNode objects
    """
    nodes = []
    # SCC nodes are routed straight to the caller via scc_callback; we
    # also keep a local list so the discovery summary at the end can
    # report SAP + SCC counts together (the GUI's caller doesn't share
    # back its accumulated state from inside this function).
    scc_nodes_local = []
    # SAP(Host)Control entities (#91) are likewise routed to the caller
    # via hostcontrol_callback and kept locally for the summary count.
    host_control_nodes_local = []
    total_start = time.time()

    print(f"[*] ========================================")
    print(f"[*]  SAPMAP Discovery — {'Fast' if fast_mode else 'Deep'} Scan")
    print(f"[*]  {len(targets)} target(s), "
          f"instances {instance_range[0]:02d}-{instance_range[1]:02d}")
    print(f"[*] ========================================")

    if fast_mode:
        # Phase 1: Fast port scan
        scan_results = fast_scan_network(
            targets, instance_range, timeout, threads,
            cancel_event, progress_callback,
            skip_alive=skip_alive,
            concurrent_hosts=concurrent_hosts,
            port_timeout=port_timeout,
            all_ports=all_ports, port_range=port_range,
            all_ports_timeout=all_ports_timeout,
            all_ports_threads=all_ports_threads,
        )

        if not scan_results:
            print(f"[*] No SAP systems found during port scan")
            return nodes

        # Phase 2: Enrich each found host with system info + client enum
        print(f"")
        print(f"[*] === PHASE 2: System Enrichment ===")
        print(f"[*] Enriching {len(scan_results)} discovered SAP host(s) "
              f"with RFC_SYSTEM_INFO + client enumeration ...")
        print(f"")

        for idx, result in enumerate(scan_results):
            if cancel_event and cancel_event.is_set():
                print("[!] Scan cancelled by user")
                break
            host = result["host"]
            port_count = len(result["open_ports"])
            print(f"[*] {host}: --- Host {idx + 1}/{len(scan_results)}: "
                  f"{host} ({port_count} open ports) ---")

            host_nodes = _build_nodes_from_fast_scan(result, timeout=timeout, verbose=verbose)
            nodes.extend(host_nodes)

            # Notify caller immediately so nodes appear on the map progressively
            if node_callback:
                for node in host_nodes:
                    node_callback(node)

            # SCC fingerprint — independent of SAP node enrichment so a host
            # that is *only* a Cloud Connector still surfaces on the map.
            scc_node = _maybe_build_scc_node(
                result, timeout=min(timeout, 5.0),
                probe_default_creds=scc_probe_default_creds,
            )
            if scc_node:
                scc_nodes_local.append(scc_node)
                if scc_callback:
                    try:
                        scc_callback(scc_node)
                    except Exception as e:
                        logger.debug("scc_callback failed for %s: %s", host, e)

            # SAP(Host)Control (issue #91) — the Host Agent is a host-level
            # service, so it is plotted as its own entity rather than an
            # 'Inst XX' rider on a co-located SAP node.  Corroborate a bare
            # 1128/1129 with the SIDs just discovered on this host.
            hc_node = _maybe_build_hostcontrol_node(
                result,
                co_located_sids=_hostcontrol_colocated_sids(host_nodes),
                timeout=min(timeout, 2.5),
            )
            if hc_node:
                host_control_nodes_local.append(hc_node)
                if hostcontrol_callback:
                    try:
                        hostcontrol_callback(hc_node)
                    except Exception as e:
                        logger.debug("hostcontrol_callback failed for %s: %s",
                                     host, e)

            # WebSocket RFC detection (issue #305) — probe /sap/bc/rfc on
            # each node's ICM HTTP/HTTPS ports.  Runs post-node-build so
            # the InstanceInfo.ports labels are populated.  Pre-auth, read-
            # only, TLS-autodetected.  SAProuters have no ICM; skip them.
            for node in host_nodes:
                if (node.system_type or "").upper() == "SAPROUTER":
                    continue
                try:
                    check_wsrfc_endpoint(node, timeout=min(timeout, 5.0),
                                         saprouter=node.saprouter,
                                         verbose=verbose)
                except Exception as e:
                    logger.debug("check_wsrfc_endpoint failed for %s: %s",
                                 node.sid, e)

            # Summary line per discovered system on this host
            for node in host_nodes:
                client_count = len(node.clients)
                inst_list = ", ".join(node.instance_nrs()) or "?"
                print(f"[+] {node.sid}: => {node.system_type} | "
                      f"Host: {node.hostname or '?'} | "
                      f"OS: {node.os_type or '?'} | "
                      f"DB: {node.db_type or '?'} | "
                      f"Kernel: {node.kernel or '?'} | "
                      f"Instances: [{inst_list}] | "
                      f"Clients: {client_count}")
            print(f"")
    else:
        # Deep scan: use SAPology if available
        if all_ports:
            print(f"[*] NOTE: --all-ports is ignored in deep mode — "
                  f"SAPology already scans its own full port set.  "
                  f"Use --fast --all-ports to combine the canonical "
                  f"scan with the exhaustive Pass 3.")
        _fallback_reason = None
        try:
            import SAPology
            # Guard: `import SAPology` can succeed while returning an
            # empty namespace package (a bare directory called SAPology
            # somewhere on sys.path, no __init__.py, no SAPology.py
            # inside).  Classic symptom is a colleague seeing
            #     AttributeError: module 'SAPology' has no attribute
            #                     'discover_systems'
            # — usually because they cloned SAPology *inside* SAPMAP
            # instead of as a sibling directory.
            if not hasattr(SAPology, "discover_systems"):
                loaded_from = getattr(SAPology, "__file__", None) \
                    or getattr(SAPology, "__path__", ["<unknown>"])
                _fallback_reason = (
                    f"imported SAPology from {loaded_from} but it is "
                    f"missing discover_systems() — likely an empty "
                    f"namespace directory, wrong clone location, or an "
                    f"unrelated package with the same name")
                raise ImportError(_fallback_reason)
            _deep_scan_with_sapology(targets, instance_range, timeout, threads,
                                     cancel_event, progress_callback, nodes,
                                     hostcontrol_callback=hostcontrol_callback)
        except ImportError as _e:
            _reason = _fallback_reason or str(_e) or "not installed"
            logger.warning(f"SAPology unavailable ({_reason}), "
                           f"falling back to fast scan + enrichment")
            print(f"[!] SAPology unavailable: {_reason}")
            _expected = _sapology_dir or _default_sapology_dir()
            print(f"[!] Expected SAPology directory: {_expected}")
            print(f"[!] Override with --sapology PATH, "
                  f"$SAPMAP_SAPOLOGY_PATH, or 'sapology_path' in "
                  f"settings.local.json")
            print(f"[!] Falling back to fast scan with enrichment")
            return discover_systems(targets, instance_range, timeout, threads,
                                    fast_mode=True, cancel_event=cancel_event,
                                    progress_callback=progress_callback, verbose=verbose,
                                    node_callback=node_callback,
                                    scc_callback=scc_callback,
                                    hostcontrol_callback=hostcontrol_callback,
                                    scc_probe_default_creds=scc_probe_default_creds)

    # Mark systems with critical findings
    for node in nodes:
        if node.findings:
            max_sev = max(f.severity for f in node.findings)
            if max_sev >= Severity.CRITICAL:
                node.has_critical_finding = True

    elapsed = time.time() - total_start
    print(f"[*] ========================================")
    print(f"[+]  Discovery complete in {elapsed:.1f}s")
    total_found = (len(nodes) + len(scc_nodes_local)
                   + len(host_control_nodes_local))
    print(f"[+]  Systems found: {total_found} "
          f"(SAP: {len(nodes)}, SCC: {len(scc_nodes_local)}, "
          f"HostControl: {len(host_control_nodes_local)})")
    for node in nodes:
        flag = ""
        if node.has_critical_finding:
            flag = " [CRITICAL]"
        if node.gw_vulnerable:
            flag += " [GW VULN]"
        print(f"[+]    {node.sid:8s} {node.system_type:12s} "
              f"{node.ip:15s} {node.hostname:20s} "
              f"K:{node.kernel:4s} DB:{node.db_type:4s} "
              f"Clients:{len(node.clients)}{flag}")
    for scc in scc_nodes_local:
        host = getattr(scc, "host", "") or getattr(scc, "ip", "")
        version = getattr(scc, "version", "") or "?"
        print(f"[+]    {'SCC':8s} {'CLOUD_CONN':12s} "
              f"{host:15s} {'':20s} "
              f"V:{version:4s}")
    for hc in host_control_nodes_local:
        host = getattr(hc, "host", "") or getattr(hc, "ip", "")
        version = getattr(hc, "version", "") or "?"
        print(f"[+]    {'HOSTCTL':8s} {'HOSTCONTROL':12s} "
              f"{host:15s} {'':20s} "
              f"V:{version:4s}")
    print(f"[*] ========================================")

    # Cross-link WD-to-backend edges across the discovered nodes.
    # NOTE: promote_unmatched=False — Server-header buckets are too
    # generic to deserve synthetic placeholder nodes on the map.
    # Real-SID placeholders come from the admin-table extraction
    # path (operator-triggered via "Add WD admin credentials").
    placeholders = match_wd_backends_to_nodes(nodes,
                                                 promote_unmatched=False)
    if placeholders:
        print(f"[+] Promoted {len(placeholders)} WD-discovered backend(s) "
              f"to placeholder node(s):")
        for p in placeholders:
            print(f"      • {p.sid} ({p.system_type}, kernel={p.kernel or '?'})"
                  f"  -- discovered via {p.discovered_via_wd_sid}")
        nodes.extend(placeholders)

    return nodes


def _fn_accepts_kw(fn, name: str) -> bool:
    """True when callable ``fn`` accepts a keyword parameter ``name``.

    Used to feature-detect whether the imported SAPology is new enough to
    accept the opt-in creds bundle (issue #220).  Robust across older,
    un-versioned SAPology checkouts that predate the ``creds`` kwarg —
    those simply report False and we never pass the bundle (and never
    attempt the deep-scan SNC-auth upgrade), preserving today's behaviour.
    """
    try:
        import inspect as _inspect
        return name in _inspect.signature(fn).parameters
    except Exception:
        return False


def _build_sapology_creds_bundle(snc_partnername, creds, state):
    """Assemble the opt-in creds bundle SAPMAP hands to SAPology's deep-scan
    entry points (issue #220), or ``None`` when there is nothing to pass.

    Carries the operator's SNC partner name, the picked node credential's
    user/password (so a future SAPology can run creds-bearing probes), and a
    secrets-free snapshot of the operator's active SNC posture.  The actual
    SNC-auth handshake stays on SAPMAP's side (``_try_snc_auth_classify``);
    this bundle is the contract that lets SAPology thread the SNC context
    through discovery and makes the two sibling PRs ship together.
    """
    name = (snc_partnername or "").strip()
    user = _cred_user(creds) if creds is not None else ""
    pw = (getattr(creds, "password", "") or "") if creds is not None else ""
    if not (name or (user and pw)):
        return None
    bundle = {
        "user": user,
        "password": pw,
        "snc_partnername": name,
        "snc_config": {},
    }
    # Secrets-free snapshot of the operator's active SNC posture — flags
    # only, never the SECUDIR contents, cryptolib path, PIN or password.
    try:
        import sapmap_rfc
        cfg = dict(getattr(sapmap_rfc, "_snc_config", {}) or {})
        bundle["snc_config"] = {
            "secudir_set": bool(cfg.get("secudir")),
            "sapcryptolib_set": bool(cfg.get("sapcryptolib")),
            "identity": cfg.get("identity", ""),
            "active_looted_pse": bool(
                getattr(sapmap_rfc, "_snc_active_cred", None)),
        }
    except Exception:
        pass
    return bundle


def _merge_snc_sysinfo_into_node(node, info):
    """Backfill a node from a successful SNC-auth RFC_SYSTEM_INFO probe —
    upgrade a synthetic ``UNK_`` SID to the real one the probe recovered and
    fill blank hostname / OS / DB / kernel / release (issue #220; mirrors the
    shallow enrich path's merge)."""
    real_sid = (info.get("sid") or "").strip()
    if real_sid and (not node.sid or node.sid.startswith("UNK_")):
        node.sid = real_sid
    for attr, key in (("hostname", "hostname"), ("os_type", "os_type"),
                      ("db_type", "db_type"), ("kernel", "kernel"),
                      ("sap_release", "sap_release")):
        val = (info.get(key) or "").strip()
        if val and not (getattr(node, attr, "") or ""):
            setattr(node, attr, val)


def _rec_snc_probe_meta(node, info):
    """Mirror the classifier's probe error / phase / timestamp onto
    ``node.snc_info`` for operator triage — the same keys the GUI enrich-site
    records (issue #220)."""
    if not isinstance(getattr(node, "snc_info", None), dict):
        node.snc_info = {}
    pe = info.get("snc_probe_error")
    pp = info.get("snc_probe_phase")
    pa = info.get("snc_last_probe_at")
    if pe:
        node.snc_info["last_probe_error"] = pe
    if pp:
        node.snc_info["last_probe_phase"] = pp
    if pa:
        node.snc_info["last_probe_at"] = pa


def _deep_hostcontrol_node(target_ip: str, hc_ports: dict,
                           linked_sid: str = "") -> HostControlNode:
    """Build a SAP(Host)Control entity from host-agent ports found on the
    deep-scan (SAPology) path (issue #242)."""
    hc = HostControlNode(
        host=target_ip, ip=target_ip,
        ports=dict(hc_ports), reachable=True,
        sid_primary=linked_sid or "",
        managed_sids=[linked_sid] if linked_sid else [],
        linked_sids=[linked_sid] if linked_sid else [],
        fingerprint_source="sapology_deep",
    )
    hc.findings.append(Finding(
        name="SAP Host Agent (SAPHostControl) exposed",
        severity=Severity.INFO,
        description=(
            f"SAP Host Agent reachable on {target_ip} "
            f"({', '.join(str(p) for p in sorted(hc_ports))}) via deep scan. "
            "Host-level management service (SAPHostControl / sapstartsrv) "
            "managing every SAP instance on the box. Surfaced as its own "
            "SAP(Host)Control entity so its ports are not mis-attributed to a "
            "co-located SAP system."),
    ))
    return hc


def _sapology_system_to_node(sys_obj, target_ip: str, *,
                             snc_partnername: str = "", creds=None,
                             state=None, saprouter: str = "",
                             snc_auth_enabled: bool = False,
                             sid_hint: str = "",
                             hostcontrol_sink=None,
                             timeout: float = DEFAULT_TIMEOUT):
    """Convert a SAPology SAPSystem object to a SAPMAP SAPNode.

    Issue #242 — SAP Host Agent (SAPHostControl, 1128/1129) is host-level, not
    a SAP instance.  This bridge lifts it into a dedicated SAP(Host)Control
    entity instead of letting it ride on a SAP node's instance ports:
      * host-agent ports are read from ``sys_obj.host_control_ports`` (SAPology
        >= 1.2.0) and, as a fallback, scanned out of the instance port maps
        (older SAPology that folded 1128/1129 onto the first instance);
      * those ports are stripped from the SAPNode's instances;
      * when ``hostcontrol_sink`` is given it is called with a HostControlNode;
      * a host exposing ONLY the Host Agent returns ``None`` (no SAP node) —
        the caller plots just the host-control entity.

    Issue #220 — the keyword-only ``snc_*`` / ``creds`` / ``state`` /
    ``snc_auth_enabled`` args are the deep-scan SNC context.  They default to
    the no-op values, so every existing 2-positional-arg caller keeps the
    original TCP-only SNC classification.  When ``snc_auth_enabled`` is set
    (the deep-scan caller threaded an operator SNC context AND the imported
    SAPology accepts the creds bundle), an SNC-enforced node runs the same
    creds-bearing SNC-auth probe the shallow ``enrich_system_info`` path uses
    — reach-hint gate, 300 s rate limit and the ``reachable_auth`` promotion
    all come from the shared ``_try_snc_auth_classify`` helper.
    """

    instances = []
    for inst in sys_obj.instances:
        # #248 — SAPology stamps the SAP INSTANCE_NAME into inst.info under
        # the `sc_INSTANCE_NAME` key when SAPControl was reachable.  Thread
        # it into InstanceInfo.instance_name so the per-instance role resolves
        # authoritatively (ASCS / SCS / ERS / DVEBMGS) on the deep-scan path
        # too — without this, dual-stack ABAP+JAVA central services on the
        # deep path were silently inferred to SCS (adversarial review, #2).
        _inst_info = dict(inst.info)
        _sap_name = (_inst_info.get("sc_INSTANCE_NAME")
                     or _inst_info.get("INSTANCE_NAME")
                     or "").strip()
        instances.append(InstanceInfo(
            instance_nr=inst.instance_nr,
            ip=inst.ip or target_ip,
            # Issue #246 — reclaim SAPology's per-instance host (dropped
            # before this), so a deep-scanned multi-host node routes the
            # gateway/exploit paths to the instance's real box.
            hostname=getattr(inst, "host", "") or "",
            ports=dict(inst.ports),
            services=dict(inst.services),
            info=_inst_info,
            instance_name=_sap_name,
        ))

    # Issue #242 — lift the SAP Host Agent (1128/1129) out of the SAP node.
    # Prefer SAPology's host-level field (>= 1.2.0); fall back to scanning the
    # instance port maps (older SAPology folded 1128/1129 onto the first
    # instance).  Either way, strip the ports from the SAPNode's instances.
    _HC_PORTS = (1128, 1129)
    hc_ports = {}
    for _k, _v in (getattr(sys_obj, "host_control_ports", None) or {}).items():
        try:
            hc_ports[int(_k)] = _v
        except (TypeError, ValueError):
            pass
    for _inst in instances:
        for _p in _HC_PORTS:
            if _p in _inst.ports:
                hc_ports.setdefault(_p, _inst.ports[_p])
                del _inst.ports[_p]

    # A host exposing ONLY the Host Agent (no SAP system): plot just the
    # host-control entity, no SAP node (mirrors the fast-path #91 behaviour).
    if (hc_ports
            and (sys_obj.sid or "UNKNOWN") in ("UNKNOWN", "")
            and not any(_i.ports for _i in instances)):
        if hostcontrol_sink:
            try:
                hostcontrol_sink(_deep_hostcontrol_node(target_ip, hc_ports))
            except Exception as e:
                logger.debug("hostcontrol_sink failed for %s: %s", target_ip, e)
        return None

    # Convert SAPology findings to SAPMAP findings
    findings = []
    sev_map = {0: Severity.CRITICAL, 1: Severity.HIGH, 2: Severity.MEDIUM,
               3: Severity.LOW, 4: Severity.INFO}
    gw_vulnerable = False
    for inst in sys_obj.instances:
        for f in inst.findings:
            sev = sev_map.get(int(f.severity), Severity.INFO)
            findings.append(Finding(
                name=f.name,
                severity=sev,
                description=getattr(f, 'description', ''),
                remediation=getattr(f, 'remediation', ''),
                detail=getattr(f, 'detail', ''),
            ))
            if "SAPXPG" in f.name:
                gw_vulnerable = True
                emit_finding(
                    "HIGH", sys_obj.sid or "?",
                    "Gateway accepts SAPXPG register_ep — "
                    "unauthenticated OS command execution possible",
                    cve="SAP Note 1408081 (Gateway ACL)",
                    attack_capability="exploit.10kblaze",
                )

    # Determine DB type — SAPology sets db_type and has_hana/has_maxdb/etc.
    # Normalize variants like "ADABAS D" -> "ADA"
    from sapmap_config import normalize_db_type as _norm_db
    db_type = _norm_db(sys_obj.db_type) if sys_obj.db_type else ""
    if not db_type:
        # Infer from has_* flags
        if getattr(sys_obj, 'has_hana', False):
            db_type = "HDB"
        elif getattr(sys_obj, 'has_maxdb', False):
            db_type = "ADA"
        elif getattr(sys_obj, 'has_mssql', False):
            db_type = "MSS"
        elif getattr(sys_obj, 'has_oracle', False):
            db_type = "ORA"
        elif getattr(sys_obj, 'has_db2', False):
            db_type = "DB6"

    # Clients
    clients = [{"nr": c, "category": ""} for c in (sys_obj.clients or [])]

    # Defense-in-depth (issue #90): SAPMAP may run against an older SAPology
    # that still registered "saprouter" on a bare TCP-open.  If the copied
    # verdict is SAPROUTER, re-confirm with the NI handshake against 3299 and
    # demote to a neutral type when the host doesn't speak the SAProuter
    # protocol — so a Web Dispatcher is never carried over as a fictitious
    # SAPROUTER system.
    system_type = sys_obj.system_type or "SAP"
    if system_type == "SAPROUTER":
        router_port = SAPROUTER_PORT
        for inst in sys_obj.instances:
            svc = (inst.services or {}).get("saprouter")
            if isinstance(svc, dict) and svc.get("port"):
                router_port = svc["port"]
                break
        if not _verify_saprouter(target_ip, router_port, timeout=3.0):
            print(f"[-] {target_ip}: SAPology reported SAPROUTER but port "
                  f"{router_port} gives no NI handshake — demoting to SAP "
                  f"(issue #90)")
            system_type = "SAP"

    node = SAPNode(
        sid=sys_obj.sid if sys_obj.sid != "UNKNOWN" else f"UNK_{target_ip.replace('.', '_')}",
        system_type=system_type,
        hostname=sys_obj.hostname or "",
        ip=target_ip,
        instances=instances,
        os_type=sys_obj.os_type or "",
        db_type=db_type,
        kernel=sys_obj.kernel or "",
        sap_release=getattr(sys_obj, 'sap_release', '') or "",
        clients=clients,
        findings=findings,
        has_critical_finding=any(f.severity >= Severity.CRITICAL for f in findings),
        gw_vulnerable=gw_vulnerable,
    )
    # Tag dpmon SAP* eligibility — same logic as the fast-scan path.
    try:
        from sap_dpmon_sapstar import is_dpmon_sap_star_available
        node.dpmon_sap_star_available = is_dpmon_sap_star_available(
            node.kernel, node.system_type)
    except Exception:
        node.dpmon_sap_star_available = False

    # Issue #167 / #220 — SNC posture classifier for SAPology-sourced nodes.
    # Deep-scan delegates to SAPology for the heavy fingerprinting + its own
    # RFC_SYSTEM_INFO.  The TCP-only tail labels 'none' / 'optional' /
    # 'enforced_no_creds' so the report / GUI / MCP never show '—'.
    #
    # Issue #220: when the deep-scan caller threaded an operator SNC context
    # AND the imported SAPology accepts the creds bundle (``snc_auth_enabled``),
    # the SNC-enforced branch runs the SAME creds-bearing probe the shallow
    # ``enrich_system_info`` path uses — reach-hint gate, 300 s rate limit and
    # the 'reachable_auth' promotion all come from ``_try_snc_auth_classify``.
    # Without that context we stay at the TCP-only verdict (today's behaviour).
    try:
        gw_port = None
        for inst in node.instances:
            for p, lbl in (inst.ports or {}).items():
                if isinstance(p, int) and 3300 <= p <= 3399:
                    gw_port = p
                    break
            if gw_port:
                break
        if gw_port:
            _snc_gw = 4800 + (gw_port - 3300)
            # Reuse the shared _tcp_reach helper so SAProuter tunneling
            # works for deep-scan-sourced nodes too.
            _snc_open = _tcp_reach(target_ip, _snc_gw,
                                   timeout=3.0, saprouter=saprouter)
            sid_found = bool(node.sid) and not node.sid.startswith("UNK_")
            if sid_found and not _snc_open:
                node.snc_posture = "none"
            elif sid_found and _snc_open:
                node.snc_posture = "optional"
            elif not sid_found and _snc_open:
                # Plain probe blocked, SNC gateway open → SNC-enforced.
                # Prefer the operator's per-node partner, else the one
                # SAPology stamped onto the system from the creds bundle.
                _partner = ((snc_partnername or "").strip()
                            or (getattr(sys_obj, "snc_partnername", "")
                                or "").strip())
                if snc_auth_enabled and _partner and creds is not None:
                    _info = {"sid": node.sid if sid_found else "",
                             "hostname": node.hostname or ""}
                    _posture = _try_snc_auth_classify(
                        host=target_ip,
                        inst_nr=(gw_port - 3300),
                        snc_partnername=_partner,
                        creds=creds,
                        saprouter=saprouter,
                        timeout=timeout,
                        state=state,
                        info=_info,
                        sid_hint=(sid_hint or (node.sid if sid_found else "")),
                    )
                    # '' is sticky (rate-limited / transient transport) —
                    # fall back to enforced_no_creds so the node is still
                    # labelled on a first-ever deep-scan classification.
                    node.snc_posture = _posture or "enforced_no_creds"
                    if _posture == "reachable_auth":
                        _merge_snc_sysinfo_into_node(node, _info)
                    _rec_snc_probe_meta(node, _info)
                else:
                    node.snc_posture = "enforced_no_creds"
            # else: leave empty (not SAP / dark) — matches fast-scan
    except Exception:
        # Classifier is advisory — a probe failure must NEVER break
        # the SAPology bridge.
        pass

    # Issue #242 — co-located Host Agent: emit the SAP(Host)Control entity.
    # Link it to this SAP system, EXCEPT a SAProuter (a relay, not a
    # Host-Agent-managed app instance) — still plot the agent, just unlinked,
    # mirroring the fast-path rule.  The sink merges, so on a multi-SID host
    # each system contributes its SID to the one host-keyed entity.
    if hc_ports and hostcontrol_sink:
        _link = "" if node.system_type == "SAPROUTER" else node.sid
        try:
            hostcontrol_sink(_deep_hostcontrol_node(target_ip, hc_ports, _link))
        except Exception as e:
            logger.debug("hostcontrol_sink failed for %s: %s", target_ip, e)

    # WebSocket RFC detection (issue #305) — SAPology doesn't probe wsRFC,
    # so SAPMAP enriches the deep-scan node here.  Pre-auth, read-only.
    if node.system_type != "SAPROUTER":
        try:
            check_wsrfc_endpoint(node, timeout=min(timeout, 5.0),
                                 saprouter=saprouter)
        except Exception as e:
            logger.debug("check_wsrfc_endpoint failed for %s (deep): %s",
                         node.sid, e)

    return node


def _deep_scan_with_sapology(targets, instance_range, timeout, threads,
                              cancel_event, progress_callback, nodes,
                              hostcontrol_callback=None):
    """Run full SAPology discover_systems + assess_vulnerabilities.

    Uses SAPology's own functions which handle all detection properly:
    OS type, DB type, system type (ABAP/JAVA/ABAP+JAVA), database port
    fingerprinting (HANA, MaxDB, MSSQL, Oracle, DB2), SAPControl queries,
    /sap/public/info probing, RFC_SYSTEM_INFO, client enumeration, and
    all vulnerability checks including gateway SAPXPG.
    """
    import SAPology

    instances = list(range(instance_range[0], instance_range[1] + 1))
    total_start = time.time()

    print(f"")
    print(f"[*] ============================================================")
    print(f"[*]  SAPology Deep Scan — Phase 1: Discovery & Fingerprinting")
    print(f"[*] ============================================================")
    print(f"[*] Targets:    {len(targets)} host(s)")
    print(f"[*] Instances:  {instance_range[0]:02d}-{instance_range[1]:02d} "
          f"({len(instances)} instance numbers)")
    print(f"[*] Timeout:    {timeout}s, Threads: {threads}")
    print(f"[*]")
    print(f"[*] This phase will:")
    print(f"[*]   1. Check host reachability (alive detection)")
    print(f"[*]   2. Port scan: dispatcher (32XX), gateway (33XX), SAPControl (5XX13),")
    print(f"[*]      ICM HTTP (8XXX), HANA SQL (3XX13/15), MaxDB (7210),")
    print(f"[*]      MSSQL (1433), Oracle (1521), and more")
    print(f"[*]   3. Fingerprint each service (SAPControl SOAP, DIAG, RFC_SYSTEM_INFO)")
    print(f"[*]   4. Detect OS, database type, kernel, SAP release")
    print(f"[*]   5. Enumerate SAP clients via DIAG protocol")
    print(f"[*]   6. Detect system type (ABAP, JAVA, ABAP+JAVA, BO, ...)")
    print(f"[*]")
    print(f"[*] Starting SAPology discover_systems() ...")
    print(f"")

    try:
        # Phase 1: SAPology discover_systems — full port scan, fingerprinting,
        # SAPControl queries, RFC_SYSTEM_INFO, client enumeration, OS/DB detection

        # Heartbeat thread so the user sees progress during long SAPology calls
        def _heartbeat(label, stop_evt):
            n = 0
            while not stop_evt.wait(10):
                n += 10
                if cancel_event and cancel_event.is_set():
                    break
                print(f"[*] ... {label} still running ({n}s elapsed)")
        heartbeat_stop = threading.Event()
        hb = threading.Thread(target=_heartbeat, args=("Phase 1", heartbeat_stop),
                              daemon=True)
        hb.start()

        landscape = SAPology.discover_systems(
            targets, instances, timeout=timeout, threads=threads,
            verbose=True,
            cancel_check=lambda: cancel_event.is_set() if cancel_event else False,
            client_enum=True,
        )
        heartbeat_stop.set()

        if cancel_event and cancel_event.is_set():
            return

        phase1_elapsed = time.time() - total_start

        if not landscape:
            print(f"")
            print(f"[*] No SAP systems discovered after {phase1_elapsed:.1f}s")
            return

        print(f"")
        print(f"[+] ============================================================")
        print(f"[+]  Phase 1 complete in {phase1_elapsed:.1f}s — "
              f"{len(landscape)} SAP system(s) found")
        print(f"[+] ============================================================")
        for sys_obj in landscape:
            inst_nrs = sorted(set(i.instance_nr for i in sys_obj.instances
                                  if i.instance_nr != "XX"))
            port_count = sum(len(i.ports) for i in sys_obj.instances)
            db_flags = []
            for label, attr in [("HANA", "has_hana"), ("MaxDB", "has_maxdb"),
                                ("MSSQL", "has_mssql"), ("Oracle", "has_oracle"),
                                ("DB2", "has_db2")]:
                if getattr(sys_obj, attr, False):
                    db_flags.append(label)
            print(f"[+]   {sys_obj.sid:8s} | {sys_obj.system_type or '?':12s} | "
                  f"Host: {sys_obj.hostname or '?':15s} | "
                  f"OS: {sys_obj.os_type or '?':12s} | "
                  f"DB: {sys_obj.db_type or '?':4s}"
                  f"{' (' + '/'.join(db_flags) + ')' if db_flags else '':8s} | "
                  f"Kernel: {sys_obj.kernel or '?':4s} | "
                  f"Inst: [{','.join(inst_nrs)}] | "
                  f"Ports: {port_count} | "
                  f"Clients: {len(sys_obj.clients)}")

        print(f"")
        print(f"[*] ============================================================")
        print(f"[*]  SAPology Deep Scan — Phase 2: Vulnerability Assessment")
        print(f"[*] ============================================================")
        print(f"[*] Checking {len(landscape)} system(s) for vulnerabilities:")
        print(f"[*]   - Gateway SAPXPG remote command execution")
        print(f"[*]   - Gateway monitor ACL enforcement")
        print(f"[*]   - Message Server ACL enforcement")
        print(f"[*]   - SAPControl unprotected methods")
        print(f"[*]   - Known CVEs (RECON, ICMAD, etc.)")
        print(f"[*]   - SSL/TLS weak configurations")
        print(f"[*]   - HTTP path scanning for info disclosure")
        print(f"[*]")
        print(f"[*] Starting vulnerability assessment ...")
        print(f"")

        phase2_start = time.time()
        heartbeat_stop = threading.Event()
        hb = threading.Thread(target=_heartbeat, args=("Phase 2", heartbeat_stop),
                              daemon=True)
        hb.start()
        landscape = SAPology.assess_vulnerabilities(
            landscape, gw_cmd="whoami", timeout=timeout + 2,
            verbose=True, url_scan=False,
            cancel_check=lambda: cancel_event.is_set() if cancel_event else False,
        )
        heartbeat_stop.set()

        if cancel_event and cancel_event.is_set():
            return

        phase2_elapsed = time.time() - phase2_start
        total_findings = sum(len(inst.findings) for sys_obj in landscape
                             for inst in sys_obj.instances)

        print(f"")
        print(f"[+] ============================================================")
        print(f"[+]  Phase 2 complete in {phase2_elapsed:.1f}s — "
              f"{total_findings} finding(s)")
        print(f"[+] ============================================================")

        # Convert SAPology SAPSystem objects to SAPMAP SAPNode objects
        print(f"")
        print(f"[*] Converting {len(landscape)} SAPology systems to SAPMAP nodes ...")
        for sys_obj in landscape:
            target_ip = ""
            for inst in sys_obj.instances:
                if inst.ip:
                    target_ip = inst.ip
                    break
            # Issue #242 — a host exposing ONLY the Host Agent has no instances
            # (SAPology >= 1.2.0), so there is no instance IP; fall back to the
            # system's hostname (SAPology sets it to the reverse-DNS name or the
            # target IP) so the HostControl entity gets a real, unique host key
            # instead of "" (which would collide across such hosts).
            if not target_ip:
                target_ip = getattr(sys_obj, "hostname", "") or ""
            if not target_ip:
                # No usable host identifier — can't key an entity; skip.
                continue

            node = _sapology_system_to_node(
                sys_obj, target_ip, hostcontrol_sink=hostcontrol_callback)
            if node is None:
                # Host-Agent-only host — the SAP(Host)Control entity was
                # emitted via hostcontrol_callback; there is no SAP node (#242).
                continue
            nodes.append(node)

            # Determine DB info for display
            db_labels = []
            for label, attr in [("HANA", "has_hana"), ("MaxDB", "has_maxdb"),
                                ("MSSQL", "has_mssql"), ("Oracle", "has_oracle"),
                                ("DB2", "has_db2")]:
                if getattr(sys_obj, attr, False):
                    db_labels.append(label)
            db_str = node.db_type or ""
            if db_labels:
                db_str += f" ({'/'.join(db_labels)})"

            finding_count = len(node.findings)
            crit_count = sum(1 for f in node.findings if f.severity >= Severity.CRITICAL)

            print(f"[+] => {node.sid:8s} | {node.system_type:12s} | "
                  f"Host: {node.hostname or '?':20s} | "
                  f"OS: {node.os_type or '?':15s} | "
                  f"DB: {db_str or '?':15s} | "
                  f"Kernel: {node.kernel or '?':4s} | "
                  f"Clients: {len(node.clients):2d} | "
                  f"Findings: {finding_count}"
                  f"{f' ({crit_count} critical)' if crit_count else ''}")

        if progress_callback:
            progress_callback(len(targets), len(targets), "", len(nodes))

    except Exception as e:
        logger.error(f"SAPology deep scan failed: {e}")
        print(f"[-] SAPology deep scan failed for {targets}: {e}")
        import traceback
        traceback.print_exc()


def deep_scan_single(node: SAPNode, timeout: float = DEFAULT_TIMEOUT,
                     threads: int = DEFAULT_THREADS,
                     cancel_event: threading.Event = None,
                     state=None) -> SAPNode:
    """Perform a deep scan on a single already-discovered system.

    This is called from the context menu "Deep Scan" option.
    Uses SAPology discover_systems + assess_vulnerabilities for full
    OS, DB, system type detection and vulnerability checking.
    Updates the node in-place.

    Issue #220 — when ``state`` is supplied and the node carries an SNC
    partner name + a usable credential, the SNC-posture classification goes
    through the creds-bearing SNC-auth path (gated on the imported SAPology
    accepting the opt-in creds bundle), so an SNC-enforced node this deep
    scan re-imports can reach ``reachable_auth`` instead of stalling at the
    TCP-only ``enforced_no_creds`` verdict.
    """
    host = node.ip or node.hostname
    if not host:
        print(f"[-] {node.sid}: No IP/hostname, cannot deep scan")
        return node

    print(f"")
    print(f"[*] ============================================================")
    print(f"[*]  Deep Scan: {node.sid} ({host})")
    print(f"[*] ============================================================")

    try:
        import SAPology

        # Issue #220 — opt-in SNC creds bundle for the deep-scan path.
        # Built from the node's own SNC partner + best credential and the
        # operator's active SNC posture.  Gated on the imported SAPology
        # accepting the ``creds`` kwarg (the sibling kloris/SAPology PR):
        # against an older SAPology we pass nothing and keep today's
        # TCP-only classification.
        _node_partner = (getattr(node, "snc_partnername", "") or "").strip()
        _node_cred = None
        try:
            _node_cred = node.best_credentials()
        except Exception:
            _node_cred = _pick_cred_for_node(node)
        _snc_bundle = _build_sapology_creds_bundle(
            _node_partner, _node_cred, state)
        _disc_creds = (_snc_bundle
                       if _fn_accepts_kw(SAPology.discover_systems, "creds")
                       else None)
        _assess_creds = (_snc_bundle
                         if _fn_accepts_kw(
                             SAPology.assess_vulnerabilities, "creds")
                         else None)
        _snc_auth_enabled = bool(_disc_creds)
        if _snc_bundle and not _snc_auth_enabled:
            print(f"[!] {node.sid}: imported SAPology predates the opt-in "
                  f"creds bundle (issue #220) — deep-scan SNC posture stays "
                  f"TCP-only; update SAPology to enable the SNC-auth upgrade.")

        instances = [int(i.instance_nr) for i in node.instances
                     if i.instance_nr.isdigit()]
        if not instances:
            instances = list(range(0, 100))

        print(f"[*] {node.sid}: Phase 1: SAPology Discovery & Fingerprinting")
        print(f"[*] {node.sid}: Target: {host}, Instances: {min(instances):02d}-{max(instances):02d}")
        print(f"[*] {node.sid}: Port scanning, SAPControl queries, RFC_SYSTEM_INFO,")
        print(f"[*] {node.sid}: OS/DB detection, client enumeration ...")
        print(f"")

        # Phase 1: Discovery
        # skip_alive=True because the system is already on the map —
        # cloud hosts may block ICMP and the alive sweep's TCP probes
        _disc_kwargs = dict(
            timeout=timeout, threads=threads,
            verbose=True, skip_alive=True,
            cancel_check=lambda: cancel_event.is_set() if cancel_event else False,
            client_enum=True,
        )
        if _disc_creds is not None:
            _disc_kwargs["creds"] = _disc_creds
        landscape = SAPology.discover_systems([host], instances, **_disc_kwargs)

        if not landscape:
            print(f"[*] {node.sid}: SAPology found no SAP system on {host}")
            return node

        sys_obj = landscape[0]
        print(f"")
        print(f"[+] {node.sid}: Phase 1 complete: {sys_obj.sid} found")
        print(f"[+] {node.sid}: Type: {sys_obj.system_type}, OS: {sys_obj.os_type}, "
              f"DB: {sys_obj.db_type}, Kernel: {sys_obj.kernel}")
        print(f"[+] {node.sid}: Host: {sys_obj.hostname}, Clients: {len(sys_obj.clients)}")
        print(f"")

        # Phase 2: Vulnerability assessment
        print(f"[*] {node.sid}: Phase 2: Vulnerability Assessment")
        print(f"[*] {node.sid}: Gateway SAPXPG, MS ACL, SAPControl, CVEs, SSL/TLS ...")
        print(f"")
        _assess_kwargs = dict(
            gw_cmd="whoami", timeout=timeout + 2,
            verbose=True, url_scan=False,
            cancel_check=lambda: cancel_event.is_set() if cancel_event else False,
        )
        if _assess_creds is not None:
            _assess_kwargs["creds"] = _assess_creds
        landscape = SAPology.assess_vulnerabilities(landscape, **_assess_kwargs)

        # Convert the first result and update node in-place
        sys_obj = landscape[0]
        def _hc_sink(hc):
            # Issue #242 — a deep rescan lifts the Host Agent (1128/1129) off
            # this SAP node into its own SAP(Host)Control entity.  Link it to
            # the STORED node's SID (SAPology's fresh SID may be blank/UNKNOWN
            # on a rescan), and MERGE via upsert so the rescan never clobbers an
            # enriched/pwned entity or the operator's map position.
            if node.sid and not node.sid.startswith("UNK_"):
                hc.linked_sids = [node.sid]
                hc.managed_sids = [node.sid]
                hc.sid_primary = hc.sid_primary or node.sid
            state.upsert_host_control_node(hc)

        fresh = _sapology_system_to_node(
            sys_obj, host,
            snc_partnername=_node_partner,
            creds=_node_cred,
            state=state,
            saprouter=(getattr(node, "saprouter", "") or ""),
            snc_auth_enabled=_snc_auth_enabled,
            sid_hint=node.sid,
            hostcontrol_sink=(_hc_sink if state is not None else None),
            timeout=timeout,
        )
        if fresh is None:
            # Rescanned host turned out to be Host-Agent-only (no SAP system);
            # the HostControl entity was emitted via the sink.  Leave the
            # existing node untouched.
            return node

        # Update node fields from the fresh scan.  When the node already
        # carries authoritative sysinfo from Stage 0 RFCSI (Julian's
        # anonymous RFC_SYSTEM_INFO probe), keep the existing values and
        # only backfill blanks — a sapology rescan uses SAPControl banner
        # parsing which can be less accurate than the RFCSI record.
        _authoritative = node.sysinfo_source == "rfcsi_anon"
        if _authoritative:
            node.system_type = node.system_type or fresh.system_type
            node.hostname    = node.hostname    or fresh.hostname
            node.os_type     = node.os_type     or fresh.os_type
            node.db_type     = node.db_type     or fresh.db_type
            node.kernel      = node.kernel      or fresh.kernel
            node.sap_release = node.sap_release or fresh.sap_release
        else:
            node.system_type = fresh.system_type or node.system_type
            node.hostname    = fresh.hostname    or node.hostname
            node.os_type     = fresh.os_type     or node.os_type
            node.db_type     = fresh.db_type     or node.db_type
            node.kernel      = fresh.kernel      or node.kernel
            node.sap_release = fresh.sap_release or node.sap_release
        node.instances = fresh.instances or node.instances
        # Issue #92 — the line above wholesale-replaces the instance list
        # from the deep-scan result, which would resurrect operator-
        # removed instances.  Re-apply suppression immediately (``node``
        # is the live stored node, so it still carries the set).
        if getattr(node, "prune_suppressed_instances", None):
            node.prune_suppressed_instances()
        node.clients = fresh.clients or node.clients
        node.gw_vulnerable = fresh.gw_vulnerable or node.gw_vulnerable
        # Issue #92 — the OR-merge above can re-light gw_vulnerable from a
        # fresh scan that re-found the (now-suppressed, just-pruned)
        # instance's gateway, leaving gw_vulnerable=True with no gateway
        # instance and gw_vulnerable_port=0.  Re-derive the vuln flags
        # against the pruned instance list so suppression stays durable
        # for the exploit-targeting bool too (conservative: only clears a
        # flag with no surviving locus).
        if getattr(node, "reconcile_vuln_flags", None):
            node.reconcile_vuln_flags()
        # Issue #220 — carry the deep-scan SNC posture onto the node.
        # Truthy-only so a transient '' (rate-limited / transport reset)
        # never clobbers a prior reachable_auth; a decisive verdict
        # (reachable_auth, enforced_*) always overwrites.
        if getattr(fresh, "snc_posture", ""):
            node.snc_posture = fresh.snc_posture
        _fresh_snc_info = getattr(fresh, "snc_info", None)
        if isinstance(_fresh_snc_info, dict) and _fresh_snc_info:
            if not isinstance(getattr(node, "snc_info", None), dict):
                node.snc_info = {}
            node.snc_info.update(_fresh_snc_info)
        # Merge findings (avoid duplicates by name)
        existing_names = {f.name for f in node.findings}
        for f in fresh.findings:
            if f.name not in existing_names:
                node.findings.append(f)
        node.has_critical_finding = any(
            f.severity >= Severity.CRITICAL for f in node.findings
        )
        node.sapology_data = sys_obj.to_dict() if hasattr(sys_obj, 'to_dict') else {}

        # DB detection summary
        db_labels = []
        for label, attr in [("HANA", "has_hana"), ("MaxDB", "has_maxdb"),
                            ("MSSQL", "has_mssql"), ("Oracle", "has_oracle"),
                            ("DB2", "has_db2")]:
            if getattr(sys_obj, attr, False):
                db_labels.append(label)

        print(f"[+] {node.sid}: Deep scan complete:")
        print(f"[+] {node.sid}: System type: {node.system_type}")
        print(f"[+] {node.sid}: OS:          {node.os_type}")
        print(f"[+] {node.sid}: DB:          {node.db_type}"
              f"{' (' + '/'.join(db_labels) + ')' if db_labels else ''}")
        print(f"[+] {node.sid}: Kernel:      {node.kernel}")
        print(f"[+] {node.sid}: Hostname:    {node.hostname}")
        print(f"[+] {node.sid}: Clients:     {len(node.clients)}")
        print(f"[+] {node.sid}: Findings:    {len(node.findings)}")
        if node.gw_vulnerable:
            print(f"[!] {node.sid}: Gateway SAPXPG VULNERABLE")

    except ImportError:
        print("[!] SAPology not available for deep scanning")
    except Exception as e:
        logger.error(f"Deep scan error for {node.sid}: {e}")
        print(f"[-] {node.sid}: Deep scan error: {e}")
        import traceback
        traceback.print_exc()

    return node


# ---------------------------------------------------------------------------
# SAProuter internal network scanning
# ---------------------------------------------------------------------------

def extract_targets_from_router_info(router_info: dict) -> list:
    """Extract internal IP addresses from a saprouter_info_request() result.

    The SAProuter info leak (ROUTER_ADM) exposes connected clients and the
    routing table, both of which contain internal host addresses.  This
    function parses both to produce a deduplicated list of candidate scan
    targets for scan_network_via_saprouter().

    Args:
        router_info: dict returned by sap_router_info.saprouter_info_request()

    Returns:
        Sorted list of unique IP address strings.
    """
    import ipaddress as _ipa
    import re as _re

    ips = set()

    # 1. Connected clients list — each entry has a "host" field
    for client in router_info.get("clients", []):
        addr = (client.get("host") or client.get("ip") or "").strip()
        if addr:
            try:
                _ipa.ip_address(addr)
                ips.add(addr)
            except ValueError:
                pass  # hostname, not IP — skip (use remote resolution instead)

    # 2. Raw info lines — look for /H/<ip>/ patterns from the routing table
    _h_re = _re.compile(r"/[Hh]/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/")
    for line in router_info.get("raw_info", []):
        for match in _h_re.finditer(line):
            addr = match.group(1)
            try:
                _ipa.ip_address(addr)
                ips.add(addr)
            except ValueError:
                pass

    return sorted(ips, key=lambda ip: tuple(int(x) for x in ip.split(".")))


def _sap_ports_for_instance_range(
        instance_range: tuple = (0, 10),
        include_hana: bool = False,
        include_java: bool = False,
        include_msgserver: bool = True,
) -> list:
    """Build the list of SAP ports to probe per host when scanning via SAProuter.

    Returns list of (port, service_name, instance_str) tuples.
    The instance range is intentionally smaller than the direct scan default
    (0-99) because each probe requires a round-trip to the SAProuter.

    Args:
        instance_range:   (start, end) instance numbers inclusive
        include_hana:     Also probe HANA SQL ports (3NN13 / 3NN15)
        include_java:     Also probe JAVA dispatcher (5NN00) and P4 (5NN04)
        include_msgserver: Also probe Message Server port (36NN)
    """
    inst_start, inst_end = instance_range
    ports = []
    for inst_nr in range(inst_start, inst_end + 1):
        inst_str = f"{inst_nr:02d}"
        ports.append((3200 + inst_nr, "dispatcher", inst_str))
        ports.append((3300 + inst_nr, "gateway",    inst_str))
        if include_msgserver:
            ports.append((3600 + inst_nr, "msgserver", inst_str))
        ports.append((50013 + inst_nr * 100, "sapcontrol", inst_str))
        if include_hana:
            ports.append((30000 + inst_nr * 100 + 13, "hana_sql", inst_str))
            ports.append((30000 + inst_nr * 100 + 15, "hana_sql", inst_str))
        if include_java:
            ports.append((50000 + inst_nr * 100,      "java_http", inst_str))
            ports.append((50000 + inst_nr * 100 + 4,  "java_p4",   inst_str))

    # Fixed ports (not instance-specific)
    ports.append((1128,  "saphost_http",  "XX"))
    ports.append((1129,  "saphost_https", "XX"))
    ports.append((3299,  "saprouter",     "99"))  # detect chained routers

    return ports


def scan_host_via_saprouter(
        saprouter_prefix: str,
        target_host: str,
        ports: list,
        timeout: float = 5.0,
        concurrency: int = 10,
        cancel_event: threading.Event = None,
        verbose: bool = True,
) -> dict:
    """Scan one internal host through a SAProuter.

    For each (port, service, instance_str) in *ports*, sends a single
    NI_ROUTE probe and classifies the response as open / closed /
    acl_denied / filtered / unknown_host.

    Only open ports are used for node construction.  acl_denied ports are
    retained separately so the GUI can display the SAProuter ACL map —
    a denied response proves the host exists even when nothing is open.

    Args:
        saprouter_prefix: Route prefix, e.g. "/H/1.2.3.4/S/3299/W/pass"
        target_host:      Internal IP or hostname to scan
        ports:            List of (port, service_name, instance_str) tuples
        timeout:          Per-probe socket timeout
        concurrency:      Max simultaneous probes (keep ≤10 to avoid flooding
                          the shared SAProuter)
        cancel_event:     Optional cancellation signal

    Returns dict matching fast_scan_host() output, plus:
        acl_denied_ports: list of ints — ports blocked by SAProuter ACL
        probe_counts:     dict with open/closed/acl_denied/filtered counts
    """
    from sap_saprouter import probe_port_via_saprouter
    from sap_saprouter import (PROBE_OPEN, PROBE_CLOSED,
                               PROBE_ACL_DENIED, PROBE_FILTERED,
                               PROBE_UNKNOWN_HOST)

    result = {
        "host": target_host,
        "open_ports": {},
        "acl_denied_ports": [],
        "has_sap": False,
        "probe_counts": {PROBE_OPEN: 0, PROBE_CLOSED: 0,
                         PROBE_ACL_DENIED: 0, PROBE_FILTERED: 0,
                         PROBE_UNKNOWN_HOST: 0, "error": 0},
    }

    _cancelled = lambda: cancel_event and cancel_event.is_set()

    def _probe(args):
        port, service, inst_str = args
        if _cancelled():
            return None
        r = probe_port_via_saprouter(saprouter_prefix, target_host, port, timeout)
        return (port, service, inst_str, r["status"], r.get("message", ""))

    total_count = len(ports)
    done_count = 0
    tick_every = max(10, total_count // 8)  # ~8 status lines per host
    t_start = time.time()

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(_probe, p) for p in ports]
        for f in as_completed(futures):
            if _cancelled():
                break
            res = f.result()
            done_count += 1
            if res is None:
                continue
            port, service, inst_str, status, msg = res
            result["probe_counts"][status] = result["probe_counts"].get(status, 0) + 1

            if status == PROBE_OPEN:
                result["open_ports"][port] = {"service": service,
                                              "instance_nr": inst_str}
                if verbose:
                    print(f"[+]   {target_host}:{port:<6} OPEN       "
                          f"({service}, inst {inst_str})")
            elif status == PROBE_ACL_DENIED:
                result["acl_denied_ports"].append(port)
                if verbose:
                    print(f"[~]   {target_host}:{port:<6} ACL-denied "
                          f"({service}, inst {inst_str})")

            if verbose and (done_count % tick_every == 0
                            or done_count == total_count):
                pc = result["probe_counts"]
                el = time.time() - t_start
                print(f"[*]   {target_host}: {done_count}/{total_count} probed "
                      f"— open={pc.get(PROBE_OPEN,0)} "
                      f"acl={pc.get(PROBE_ACL_DENIED,0)} "
                      f"filtered={pc.get(PROBE_FILTERED,0)} "
                      f"closed={pc.get(PROBE_CLOSED,0)}  [{el:.1f}s]")

    result["has_sap"] = bool(result["open_ports"])
    return result


def scan_network_via_saprouter(
        saprouter_prefix: str,
        targets: list,
        instance_range: tuple = (0, 10),
        timeout: float = 5.0,
        concurrency: int = 10,
        mode: str = "sap",
        cancel_event: threading.Event = None,
        progress_callback=None,
        node_callback=None,
        hostcontrol_callback=None,
        verbose: bool = True,
) -> list:
    """Scan an internal network through a SAProuter and build SAPNode objects.

    This is the SAProuter equivalent of discover_systems().  It probes
    internal hosts via probe_port_via_saprouter() — without a live-host
    sweep (impossible through a router) — then enriches discovered SAP
    systems with RFC_SYSTEM_INFO and client enumeration, all routed
    through the same SAProuter tunnel.

    Args:
        saprouter_prefix: Route prefix up to (not including) the target,
                          e.g. "/H/10.0.0.1/S/3299/W/secret"
        targets:          List of internal IP strings (use parse_targets() or
                          extract_targets_from_router_info() to build this)
        instance_range:   (start, end) SAP instance numbers to probe
        timeout:          Per-probe socket timeout in seconds
        concurrency:      Simultaneous probes per host (≤10 recommended)
        mode:             "sap"  — dispatcher + gateway + msgserver + sapcontrol
                          "full" — also HANA SQL and JAVA ports
        cancel_event:     Cancellation signal
        progress_callback: callable(done, total) for progress updates
        node_callback:    callable(SAPNode) invoked as each node is discovered
        verbose:          Extra logging

    Returns:
        List of SAPNode objects with node.saprouter set so all subsequent
        operations (RFC, exploitation, SecStore) route through the tunnel.
    """
    include_hana = (mode == "full")
    include_java = (mode == "full")
    ports = _sap_ports_for_instance_range(
        instance_range, include_hana=include_hana, include_java=include_java
    )

    total = len(targets)
    svc_set = sorted({svc for _, svc, _ in ports})
    svc_summary = ", ".join(svc_set) if len(svc_set) <= 8 else f"{len(svc_set)} service types"
    print(f"[*] ========================================")
    print(f"[*]  SAProuter Internal Scan")
    print(f"[*]  Router: {saprouter_prefix}")
    print(f"[*]  {total} target(s), {len(ports)} ports/host, "
          f"instances {instance_range[0]:02d}-{instance_range[1]:02d}, "
          f"mode={mode}")
    print(f"[*]  Services: {svc_summary}")
    print(f"[*]  Timeout={timeout}s, concurrency={concurrency}, "
          f"verbose={verbose}")
    print(f"[*] ========================================")

    nodes = []
    scan_results_with_sap = []
    total_start = time.time()

    for idx, host in enumerate(targets):
        if cancel_event and cancel_event.is_set():
            print("[!] Router scan cancelled")
            break

        if progress_callback:
            progress_callback(idx, total)

        print(f"[*] {host}: Probing {len(ports)} ports via SAProuter "
              f"({idx + 1}/{total}) ...")
        t0 = time.time()
        host_result = scan_host_via_saprouter(
            saprouter_prefix, host, ports, timeout,
            concurrency, cancel_event,
            verbose=verbose,
        )
        elapsed = time.time() - t0
        counts = host_result["probe_counts"]

        if host_result["has_sap"]:
            n_open = len(host_result["open_ports"])
            n_acl  = len(host_result["acl_denied_ports"])
            print(f"[+] {host}: {n_open} open SAP port(s), "
                  f"{n_acl} ACL-denied"
                  f"{', ' + str(counts.get('filtered', 0)) + ' filtered' if counts.get('filtered') else ''}"
                  f"  [{elapsed:.1f}s]")
            scan_results_with_sap.append(host_result)

        elif host_result["acl_denied_ports"]:
            # ACL denied responses prove the SAProuter knows this host —
            # report it even though no ports are open.
            n_acl = len(host_result["acl_denied_ports"])
            print(f"[~] {host}: No open ports but {n_acl} port(s) ACL-denied "
                  f"(host known to SAProuter)  [{elapsed:.1f}s]")
            scan_results_with_sap.append(host_result)

        else:
            open_c    = counts.get(PROBE_OPEN if False else "open", 0)
            filtered_c = counts.get("filtered", 0)
            if verbose:
                print(f"[*] {host}: No SAP found — "
                      f"filtered={filtered_c}  [{elapsed:.1f}s]")

    if progress_callback:
        progress_callback(total, total)

    if not scan_results_with_sap:
        print(f"[*] No SAP systems found via SAProuter scan")
        return nodes

    # Enrich each discovered host with RFC_SYSTEM_INFO + client enumeration,
    # all routed through the same SAProuter prefix.
    print(f"")
    print(f"[*] === PHASE 2: Enrichment (via SAProuter) ===")
    print(f"[*] Enriching {len(scan_results_with_sap)} host(s) with "
          f"RFC_SYSTEM_INFO + client enum ...")

    for idx, host_result in enumerate(scan_results_with_sap):
        if cancel_event and cancel_event.is_set():
            break

        host = host_result["host"]
        print(f"[*] {host}: --- Host {idx + 1}/{len(scan_results_with_sap)} ---")

        if not host_result["open_ports"]:
            # ACL-denied only — build minimal node so map shows the host
            acl_ports = host_result["acl_denied_ports"]
            node = SAPNode(
                sid=f"ACL_{host.replace('.', '_')}",
                system_type="SAP?",
                ip=host,
                hostname="",
            )
            node.saprouter = saprouter_prefix
            # Store ACL info as a finding
            from sapmap_models import Finding, Severity
            node.findings.append(Finding(
                name="SAP ports ACL-denied by SAProuter",
                attack_techniques=_attack_for("recon.saprouter_info"),
                description=(
                    f"SAProuter blocks access to {len(acl_ports)} SAP port(s) "
                    f"on this host: {', '.join(str(p) for p in sorted(acl_ports)[:20])}. "
                    f"The host is known to the SAProuter routing table."
                ),
                severity=Severity.INFO,
                remediation=(
                    "Confirm with the SAP basis team that this ACL behaviour "
                    "is intended.  If the host is meant to be reachable from "
                    "this side of the SAProuter, edit `saprouttab` to add an "
                    "explicit allow-line for the required (source, target, "
                    "port) tuple.  If not, this finding is informational — "
                    "leave the ACL in place."
                ),
                detail=f"Denied ports: {', '.join(str(p) for p in sorted(acl_ports))}",
            ))
            nodes.append(node)
            if node_callback:
                node_callback(node)
            continue

        host_nodes = _build_nodes_from_fast_scan(
            host_result, timeout=timeout, verbose=verbose,
            saprouter=saprouter_prefix,
        )

        # Attach ACL-denied port info as an observation on each node.
        # A partial allow (some ports reachable, some denied) is the intended
        # design for internal / SPOC SAProuters that give users least-privilege
        # access to a specific SAP landscape — it is not a weakness by itself,
        # so this stays strictly informational and the remediation must never
        # recommend widening router access (issue #56).
        acl_ports = host_result.get("acl_denied_ports", [])
        open_ports = host_result.get("open_ports", [])
        for node in host_nodes:
            if acl_ports:
                from sapmap_models import Finding, Severity
                n_open = len(open_ports)
                n_acl  = len(acl_ports)
                open_list = ", ".join(str(p) for p in sorted(open_ports)[:20])
                acl_list  = ", ".join(str(p) for p in sorted(acl_ports)[:20])
                node.findings.append(Finding(
                    name="SAProuter ACL scoped to specific ports",
                    attack_techniques=_attack_for("recon.saprouter_info"),
                    description=(
                        f"saprouttab permits {n_open} port(s) and denies "
                        f"{n_acl} port(s) for this host. "
                        f"Allowed: {open_list}. Denied: {acl_list}. "
                        f"A partial allow is the expected design for "
                        f"internal / single-point-of-contact SAProuters "
                        f"(least-privilege access to a specific landscape); "
                        f"this observation is informational."
                    ),
                    severity=Severity.INFO,
                    remediation=(
                        "Partial allow is expected for SPOC / internal "
                        "SAProuters.  Check that each allowed port is "
                        "actually needed and that sensitive services are "
                        "not reachable unless required — in particular "
                        "gateway (33xx), message server (36xx / 39xx), "
                        "sapstartsrv (5xx13 / 5xx14) and any HTTP admin "
                        "endpoints.  Also confirm the saprouttab ends with "
                        "an explicit deny-by-default line (`D * * *`) and "
                        "that permit lines carry a password where one is "
                        "expected.  Do NOT widen the ACL to \"open the host "
                        "fully\" — that is a security regression."
                    ),
                    detail=(
                        f"Allowed ports: {', '.join(str(p) for p in sorted(open_ports))}. "
                        f"Denied ports: {', '.join(str(p) for p in sorted(acl_ports))}."
                    ),
                ))

        nodes.extend(host_nodes)
        for node in host_nodes:
            if node_callback:
                node_callback(node)

        # SAP(Host)Control (issue #91) through the tunnel: the direct
        # host-agent SOAP probe can't traverse the SAProuter, so the
        # builder relies on the SIDs just discovered on this host to
        # corroborate the open 1128/1129 and plot the entity.
        hc_node = _maybe_build_hostcontrol_node(
            host_result,
            co_located_sids=_hostcontrol_colocated_sids(host_nodes),
            timeout=min(timeout, 2.5),
            saprouter=saprouter_prefix,
        )
        if hc_node:
            if hostcontrol_callback:
                try:
                    hostcontrol_callback(hc_node)
                except Exception as e:
                    logger.debug("hostcontrol_callback failed for %s: %s",
                                 hc_node.host, e)

        # WebSocket RFC detection (issue #305) over the SAProuter tunnel.
        # The probe tunnels the HTTP+TLS Upgrade through NI_RAW_IO, so it
        # works wherever ICM HTTP/HTTPS ports are allowed by saprouttab.
        for node in host_nodes:
            try:
                check_wsrfc_endpoint(node, timeout=min(timeout, 5.0),
                                     saprouter=saprouter_prefix,
                                     verbose=verbose)
            except Exception as e:
                logger.debug("check_wsrfc_endpoint failed for %s (saprouter): %s",
                             node.sid, e)

        for node in host_nodes:
            inst_list = ", ".join(node.instance_nrs()) or "?"
            print(f"[+] {node.sid}: => {node.system_type} | "
                  f"Host: {node.hostname or '?'} | "
                  f"OS: {node.os_type or '?'} | "
                  f"Kernel: {node.kernel or '?'} | "
                  f"Instances: [{inst_list}] | "
                  f"Clients: {len(node.clients)} | "
                  f"SAProuter: ✓")
        print()

    elapsed = time.time() - total_start
    print(f"[*] ========================================")
    print(f"[+]  SAProuter scan complete in {elapsed:.1f}s")
    print(f"[+]  SAP systems found: {len(nodes)}")
    print(f"[*] ========================================")

    return nodes
