"""Issue #381 PR1 — TLS 1.3 + post-quantum (ML-KEM hybrid) posture probe.

Pins the pure, network-free parts of the probe engine:
  * build_client_hello — a well-formed TLS 1.3 ClientHello with an EMPTY
    key_share (the HelloRetryRequest oracle) + hybrids advertised first
  * parse_server_response — ServerHello / HelloRetryRequest / alert parsing
    from synthetic bytes (codepoint -> name, 1.3 vs 1.2, alert-vs-error)
  * group_name / is_pq_hybrid — codepoint resolution + PQ detection
  * parse_cert_der — curve + signature-algorithm OID extraction
  * _classify — posture bucketing
  * probe_tls_pq — the no-host guard (never raises)
  * SAPNode.tls_posture — int-keyed round-trip through to_dict/from_dict
"""
from __future__ import annotations

import struct

import pytest

from sapmap_models import SAPNode
import sap_tls_pq_probe as tp


# ---------------------------------------------------------------------------
# Synthetic ServerHello / HelloRetryRequest / alert builders
# ---------------------------------------------------------------------------

def _server_hello(selected_group, *, hrr=False, selected_version=0x0304,
                  with_keyshare=True, keyshare_has_kx=False,
                  legacy_version=0x0303):
    random = tp._HRR_RANDOM if hrr else bytes(32)
    exts = b""
    if selected_version is not None:
        exts += struct.pack(">HHH", 0x002B, 2, selected_version)  # supported_versions
    if with_keyshare:
        if keyshare_has_kx:                                       # real ServerHello
            ks = struct.pack(">H", selected_group) + struct.pack(">H", 4) + b"\x01\x02\x03\x04"
        else:                                                     # HRR: bare group
            ks = struct.pack(">H", selected_group)
        exts += struct.pack(">HH", 0x0033, len(ks)) + ks
    body = (struct.pack(">H", legacy_version) + random
            + struct.pack(">B", 0)                 # session_id_len 0
            + struct.pack(">H", 0x1301)            # cipher_suite
            + struct.pack(">B", 0)                 # compression
            + struct.pack(">H", len(exts)) + exts)
    hs = struct.pack(">B", 0x02) + struct.pack(">I", len(body))[1:] + body
    return struct.pack(">BHH", 0x16, 0x0303, len(hs)) + hs


def _alert(level=2, desc=40):
    return struct.pack(">BHH", 0x15, 0x0303, 2) + struct.pack(">BB", level, desc)


# ---------------------------------------------------------------------------
# build_client_hello
# ---------------------------------------------------------------------------

def test_client_hello_is_wellformed_with_empty_keyshare():
    ch = tp.build_client_hello("s4hanadev")
    assert ch[0] == 0x16                       # TLS handshake record
    assert ch[5] == 0x01                       # ClientHello
    # the empty key_share (0x0033 ext with 2-byte length 0) must be present
    assert struct.pack(">HH", 0x0033, 2) + struct.pack(">H", 0) in ch
    # supported_versions advertising only TLS 1.3
    assert struct.pack(">HHBH", 0x002B, 3, 2, 0x0304) in ch
    # hybrids advertised, X25519MLKEM768 first in supported_groups
    assert struct.pack(">H", 0x11EC) in ch


def test_client_hello_omits_sni_for_ip_literal():
    # SNI must be a hostname, never an IP literal: the hostname appears in the
    # ClientHello, the IP literal does not.
    ch_ip = tp.build_client_hello("10.0.0.9")
    ch_host = tp.build_client_hello("host.example")
    assert b"host.example" in ch_host
    assert b"10.0.0.9" not in ch_ip


# ---------------------------------------------------------------------------
# group_name / is_pq_hybrid
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("code,name,pq", [
    (0x11EC, "X25519MLKEM768", True),
    (0x11EB, "SecP256r1MLKEM768", True),
    (0x11ED, "SecP384r1MLKEM1024", True),
    (0x001D, "x25519", False),
    (0x0017, "secp256r1", False),
    (0x0018, "secp384r1", False),
    (0x9999, "0x9999", False),
])
def test_group_name_and_pq(code, name, pq):
    assert tp.group_name(code) == name
    assert tp.is_pq_hybrid(name) is pq


# ---------------------------------------------------------------------------
# parse_server_response
# ---------------------------------------------------------------------------

def test_parse_hrr_pq_group():
    out = tp.parse_server_response(_server_hello(0x11EC, hrr=True))
    assert out["is_serverhello"] and out["hrr"]
    assert out["negotiated_group"] == 0x11EC
    assert out["selected_version"] == 0x0304
    assert out["tls_version"] == "TLSv1.3"
    assert out["alert"] is None


def test_parse_hrr_classical_group():
    out = tp.parse_server_response(_server_hello(0x0017, hrr=True))
    assert out["negotiated_group"] == 0x0017
    assert tp.group_name(out["negotiated_group"]) == "secp256r1"


def test_parse_direct_serverhello_keyshare_entry():
    # a non-HRR ServerHello carries KeyShareEntry{group, kx_len, kx}
    out = tp.parse_server_response(
        _server_hello(0x001D, hrr=False, keyshare_has_kx=True))
    assert out["is_serverhello"] and not out["hrr"]
    assert out["negotiated_group"] == 0x001D


def test_parse_tls12_serverhello_downgrade():
    out = tp.parse_server_response(
        _server_hello(0x0017, selected_version=0x0303, with_keyshare=False))
    assert out["selected_version"] == 0x0303
    assert out["tls_version"] == "TLSv1.2"


def test_parse_alert_is_not_error():
    out = tp.parse_server_response(_alert(desc=40))   # handshake_failure
    assert out["alert"] == 40
    assert out["negotiated_group"] == -1
    assert not out["is_serverhello"]


@pytest.mark.parametrize("legacy_code,expected", [
    (0x0301, "TLSv1"), (0x0302, "TLSv1.1"), (0x0300, "SSLv3"), (0x0303, "TLSv1.2"),
])
def test_parse_legacy_serverhello_from_legacy_version(legacy_code, expected):
    # A pre-1.3 ServerHello carries no supported_versions ext; the negotiated
    # version comes from the ServerHello legacy_version field.  This is what
    # lets _classify fire CLASS_LEGACY for a genuine TLS 1.0/1.1 endpoint.
    sh = _server_hello(0x0017, selected_version=None, with_keyshare=False,
                       legacy_version=legacy_code)
    out = tp.parse_server_response(sh)
    assert out["is_serverhello"] and out["tls_version"] == expected


def test_legacy_version_classifies_as_legacy():
    assert tp._classify({"reachable": True, "tls_version": "TLSv1"}) == tp.CLASS_LEGACY
    assert tp._classify({"reachable": True, "tls_version": "TLSv1.1"}) == tp.CLASS_LEGACY


def test_parse_empty_and_garbage_are_safe():
    for bad in (b"", b"\x16\x03", b"\x16\x03\x03\x00\x02\xff\xff",
                b"\x00" * 50):
        out = tp.parse_server_response(bad)
        assert out["negotiated_group"] == -1
        assert out["is_serverhello"] in (True, False)


# ---------------------------------------------------------------------------
# parse_cert_der — stdlib OID fallback (a synthetic DER is not a real cert,
# so cryptography.load_der raises and we fall through to the OID scan)
# ---------------------------------------------------------------------------

def test_parse_cert_der_oid_fallback():
    curve_tlv = b"\x06\x08" + bytes.fromhex("2a8648ce3d030107")   # secp256r1
    sig_tlv = b"\x06\x08" + bytes.fromhex("2a8648ce3d040302")     # ecdsa-SHA256
    der = b"\x30\x82\x01\x00" + curve_tlv + b"\x00\x00" + sig_tlv
    out = tp.parse_cert_der(der)
    assert out["cert_curve"] == "secp256r1"
    assert out["cert_sig_alg"] == "ecdsa-with-SHA256"
    assert len(out["cert_sha256"]) == 64


def test_parse_cert_der_empty():
    out = tp.parse_cert_der(b"")
    assert out == {"cert_curve": "", "cert_sig_alg": "", "cert_sha256": ""}


@pytest.mark.parametrize("curve,weak", [
    ("secp256r1", True), ("prime256v1", True), ("SECP256R1", True),
    ("secp384r1", False), ("secp521r1", False), ("", False),
])
def test_cert_curve_is_weak_gates_on_curve_not_signature(curve, weak):
    # A P-256 leaf key signed by an RSA CA (e.g. google.com) is still weak —
    # the gate is the leaf curve, not the CA's signature algorithm.
    assert tp.cert_curve_is_weak(curve) is weak


# ---------------------------------------------------------------------------
# _classify
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("posture,expected", [
    ({"reachable": True, "pq_hybrid": True, "tls_version": "TLSv1.3"},
     tp.CLASS_PQ_HYBRID),
    ({"reachable": True, "pq_hybrid": False, "tls13_capable": True,
      "tls_version": "TLSv1.3"}, tp.CLASS_CLASSICAL),
    ({"reachable": True, "pq_hybrid": False, "tls13_capable": False,
      "tls_version": "TLSv1.2"}, tp.CLASS_TLS12_ONLY),
    ({"reachable": True, "tls_version": "TLSv1.1"}, tp.CLASS_LEGACY),
    ({"reachable": False}, tp.CLASS_UNREACHABLE),
])
def test_classify(posture, expected):
    assert tp._classify(posture) == expected


# ---------------------------------------------------------------------------
# probe_tls_pq — never raises; no-host guard
# ---------------------------------------------------------------------------

def test_probe_no_host_is_safe():
    out = tp.probe_tls_pq("", 44300)
    assert out["reachable"] is False
    assert out["error"] == "no host"
    assert out["classification"] == tp.CLASS_UNREACHABLE


def test_probe_result_is_json_serialisable_shape():
    out = tp.probe_tls_pq("", 0)
    import json
    json.dumps(out)   # must not raise
    for k in ("reachable", "tls_version", "negotiated_group", "group_name",
              "pq_hybrid", "cert_curve", "cert_sig_alg", "classification"):
        assert k in out


# ---------------------------------------------------------------------------
# SAPNode.tls_posture round-trip (int key on the Python side, str in JSON)
# ---------------------------------------------------------------------------

def test_tls_posture_roundtrip_int_keys():
    n = SAPNode(sid="S4H")
    n.tls_posture = {44300: {"group_name": "X25519MLKEM768", "pq_hybrid": True},
                     8000: {"group_name": "secp256r1", "pq_hybrid": False}}
    d = n.to_dict()
    assert set(d["tls_posture"].keys()) == {"44300", "8000"}   # JSON-safe str keys
    n2 = SAPNode.from_dict(d)
    assert set(n2.tls_posture.keys()) == {44300, 8000}         # int keys restored
    assert n2.tls_posture[44300]["pq_hybrid"] is True


def test_tls_posture_absent_key_defaults_empty():
    d = SAPNode(sid="S4H").to_dict()
    del d["tls_posture"]
    assert SAPNode.from_dict(d).tls_posture == {}


# ---------------------------------------------------------------------------
# probe_tls_pq two-connection orchestration (the floor-not-ceiling fixes).
# Connection (a) is the HRR oracle; connection (b) is the ordinary handshake.
# ---------------------------------------------------------------------------

class _FakeSock:
    def sendall(self, *a):
        pass

    def close(self):
        pass

    def settimeout(self, *a):
        pass


def _patch_conns(monkeypatch, *, a_resp, b_cert):
    monkeypatch.setattr(tp, "_open_raw_socket", lambda *a, **k: _FakeSock())
    monkeypatch.setattr(tp, "_read_handshake_response", lambda *a, **k: a_resp)
    monkeypatch.setattr(tp, "_cert_handshake", lambda *a, **k: b_cert)


def test_probe_b_handshake_tls13_is_authoritative(monkeypatch):
    # (a) dropped by a middlebox/WebDispatcher, but the ordinary handshake (b)
    # negotiates TLS 1.3 → tls13_capable MUST be true, NOT a false "no 1.3".
    _patch_conns(monkeypatch, a_resp=b"",
                 b_cert={"handshake_version": "TLSv1.3",
                         "cipher": "TLS_AES_256_GCM_SHA384",
                         "cert_curve": "", "cert_sig_alg": "", "cert_sha256": "ab"})
    out = tp.probe_tls_pq("hardened-icm", 44300)
    assert out["reachable"] is True
    assert out["tls13_capable"] is True
    assert out["tls13_proven_absent"] is False
    assert out["tls_version"] == "TLSv1.3"
    assert out["classification"] == tp.CLASS_CLASSICAL


def test_probe_conclusive_tls12_is_proven_absent(monkeypatch):
    # (a) answered with a 1.2 ServerHello (no supported_versions) → we PROVED
    # the endpoint declined our TLS-1.3-only hello.
    sh12 = _server_hello(0x0017, selected_version=None, with_keyshare=False,
                         legacy_version=0x0303)
    _patch_conns(monkeypatch, a_resp=sh12,
                 b_cert={"handshake_version": "TLSv1.2",
                         "cipher": "ECDHE-RSA-AES256-GCM-SHA384", "cert_sha256": "ab"})
    out = tp.probe_tls_pq("srv", 44300)
    assert out["serverhello"] is True
    assert out["tls13_capable"] is False
    assert out["tls13_proven_absent"] is True
    assert out["tls_version"] == "TLSv1.2"
    assert out["classification"] == tp.CLASS_TLS12_ONLY


def test_probe_impaired_a_tls12_b_is_unconfirmed(monkeypatch):
    # (a) gave no usable answer and (b) floored to 1.2 → we canNOT prove the
    # endpoint lacks 1.3: tls13_proven_absent stays False (floor-not-ceiling).
    _patch_conns(monkeypatch, a_resp=b"",
                 b_cert={"handshake_version": "TLSv1.2",
                         "cipher": "ECDHE-RSA-AES256-GCM-SHA384", "cert_sha256": "ab"})
    out = tp.probe_tls_pq("srv", 44300)
    assert out["reachable"] is True
    assert out["serverhello"] is False
    assert out["tls13_capable"] is False
    assert out["tls13_proven_absent"] is False
    assert out["tls_version"] == "TLSv1.2"
    assert out["classification"] == tp.CLASS_TLS12_ONLY


def test_cert_handshake_bounded_by_total_deadline(monkeypatch):
    # A slow-drip target that always WantReads must NOT hang: the handshake is
    # bounded by a total monotonic deadline, after which it gives up safely.
    import ssl as _ssl

    class _FakeTLS:
        def setblocking(self, *a):
            pass

        def do_handshake(self):
            raise _ssl.SSLWantReadError()

        def version(self):
            return ""

        def cipher(self):
            return None

        def getpeercert(self, binary_form=False):
            return b""

        def close(self):
            pass

        def fileno(self):
            return -1

    fake = _FakeTLS()

    class _Ctx:
        check_hostname = True
        verify_mode = None

        def wrap_socket(self, sock, server_hostname=None, do_handshake_on_connect=True):
            return fake

    monkeypatch.setattr(tp, "_open_raw_socket", lambda *a, **k: fake)
    monkeypatch.setattr(tp.ssl, "create_default_context", lambda: _Ctx())
    monkeypatch.setattr(tp.select, "select", lambda r, w, x, t: ([], [], []))
    clock = iter([0.0, 100.0])          # deadline=1.0; next monotonic jumps past it
    monkeypatch.setattr(tp.time, "monotonic", lambda: next(clock, 200.0))
    out = tp._cert_handshake("h", 443, 1.0, "", False)   # must return, not hang
    assert out["handshake_version"] == ""
