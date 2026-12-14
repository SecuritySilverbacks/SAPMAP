"""Transport-seam tests for authenticated wsRFC (issue #305 PR 2).

Mocks the backend so no real socket / TLS handshake runs.  Pins:

  * ``_wsrfc_params_for(node)`` parses full URL / bare path / scanner
    verdict / unconfigured cases correctly.
  * ``_parse_wsrfc_endpoint`` raw-arg form takes the same rules.
  * ``_get_connection`` DROPS SAProuter + SNC params and FORCES the
    pure backend when wsRFC is live (both mutually-exclusive invariants
    SAP's own community blog + saprfclib docs call out).
  * ``_get_connection`` leaves SNC + SAProuter untouched when wsRFC
    isn't configured — no regression on existing SNC-only / SAProuter
    flows.
  * ``_scrub_secrets`` masks ``ws_proxy_pass``.
  * ``rfc_check_credentials`` accepts the wsRFC kwargs and threads
    them through.
  * ``rfc_system_info_over_wsrfc`` returns the structured dict shape
    on both success and failure.
  * ``SAPNode.wsrfc_tls_verify`` round-trips + defaults True on old
    .sapmap files.
  * ``sap_rfc_pure`` coerces ``ws_tls_verify`` string→bool defensively
    (so ``"false"`` from a JSON POST doesn't stay truthy).

Follows memory `flaky_test_patterns_clock_and_tls`: no real sockets,
no real TLS, mock every I/O path.
"""
from __future__ import annotations
import os, sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modules  # noqa: F401

import sapmap_rfc
from sapmap_models import SAPNode, Credentials, InstanceInfo


# ---------------------------------------------------------------------------
# _wsrfc_params_for
# ---------------------------------------------------------------------------

def test_wsrfc_params_full_url_override():
    n = SAPNode(sid="SJJ", ip="10.0.0.1")
    n.wsrfc_override = "wss://proxy.example:12345/alt/rfc"
    n.wsrfc_tls_verify = False
    p = sapmap_rfc._wsrfc_params_for(n)
    # PR 5f of #305 — ``_ws_scheme`` is now returned too (operator log
    # honesty).  Pin the saprfclib-kwarg subset here; the dedicated PR 5f
    # test file (``test_wsrfc_operator_ux_pr5f.py``) covers the scheme
    # resolution rules.
    assert {k: v for k, v in p.items() if not k.startswith("_")} == {
        "wshost": "proxy.example",
        "wsport": 12345,
        "ws_path": "/alt/rfc",
        "ws_tls_verify": False,
    }


def test_wsrfc_params_bare_path_combines_with_scanner_info():
    n = SAPNode(sid="S4H", ip="10.0.0.2")
    n.wsrfc_override = "/proxy/rfc"
    n.wsrfc_info = {"host": "10.0.0.2", "port": 8000}
    p = sapmap_rfc._wsrfc_params_for(n)
    assert p["ws_path"] == "/proxy/rfc"
    assert p["wshost"] == "10.0.0.2"
    assert p["wsport"] == 8000
    assert p["ws_tls_verify"] is True   # default fail-closed


def test_wsrfc_params_scanner_verdict_only():
    n = SAPNode(sid="S4H", ip="10.0.0.2")
    n.wsrfc_available = True
    n.wsrfc_opt_in = True  # PR 5g — opt-in required for wsRFC route
    n.wsrfc_info = {
        "endpoint_url": "wss://10.0.0.2:8000/sap/bc/rfc",
        "host": "10.0.0.2", "port": 8000, "path": "/sap/bc/rfc",
    }
    p = sapmap_rfc._wsrfc_params_for(n)
    assert p["wshost"] == "10.0.0.2"
    assert p["wsport"] == 8000
    assert p["ws_path"] == "/sap/bc/rfc"


def test_wsrfc_params_unconfigured_empty():
    n = SAPNode(sid="NONE", ip="10.0.0.9")
    assert sapmap_rfc._wsrfc_params_for(n) == {}


def test_wsrfc_params_available_without_info_empty():
    """``wsrfc_available = True`` but ``wsrfc_info`` missing endpoint
    details shouldn't crash — we return ``{}`` so the caller falls
    back to CPIC."""
    n = SAPNode(sid="SJJ", ip="10.0.0.1")
    n.wsrfc_available = True
    n.wsrfc_info = {}  # scanner never populated host/port
    assert sapmap_rfc._wsrfc_params_for(n) == {}


# ---------------------------------------------------------------------------
# _parse_wsrfc_endpoint
# ---------------------------------------------------------------------------

def test_parse_wsrfc_endpoint_full_url():
    p = sapmap_rfc._parse_wsrfc_endpoint("wss://h:443/rfc", tls_verify=False)
    assert p == {"wshost": "h", "wsport": 443,
                 "ws_path": "/rfc", "ws_tls_verify": False}


def test_parse_wsrfc_endpoint_bare_path_uses_defaults():
    p = sapmap_rfc._parse_wsrfc_endpoint(
        "/alt/rfc", tls_verify=True,
        default_host="host.example", default_port=8443)
    assert p == {"wshost": "host.example", "wsport": 8443,
                 "ws_path": "/alt/rfc", "ws_tls_verify": True}


def test_parse_wsrfc_endpoint_bare_path_adds_leading_slash():
    p = sapmap_rfc._parse_wsrfc_endpoint(
        "rfc", default_host="h", default_port=443)
    assert p["ws_path"] == "/rfc"


def test_parse_wsrfc_endpoint_empty_returns_empty():
    assert sapmap_rfc._parse_wsrfc_endpoint("") == {}
    assert sapmap_rfc._parse_wsrfc_endpoint("   ") == {}


def test_parse_wsrfc_endpoint_bare_path_no_default_host_empty():
    """A bare path with no caller default host → can't build URL → {}."""
    assert sapmap_rfc._parse_wsrfc_endpoint("/rfc") == {}


def test_parse_wsrfc_endpoint_malformed_url_returns_empty():
    assert sapmap_rfc._parse_wsrfc_endpoint("wss://") == {}


# ---------------------------------------------------------------------------
# _get_connection — the main seam
# ---------------------------------------------------------------------------

class _FakeConn:
    def __init__(self, **params):
        self.params = params
    def __enter__(self):  return self
    def __exit__(self, *a): return False


def _mock_backends(monkeypatch, pure_capture=None, sdk_capture=None):
    """Replace _get_rfc_backend / _get_pure_rfc_backend with capturing stubs.

    Uses the module-object form of monkeypatch.setattr — the string form
    would re-import ``sapmap_rfc`` by name at patch time, which binds to
    a DIFFERENT module instance than this test file imports if an earlier
    test (``test_rfc_auto_fallback.py``) ``del sys.modules[...]`` the
    module.  Direct object refs keep us on the one true module.
    """
    def _make_class(sink):
        def _factory(sdk_path=None, **params):
            if sink is not None:
                sink["last_params"] = params
            return _FakeConn(**params)
        return _factory
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _make_class(sdk_capture))
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _make_class(pure_capture))


def test_get_connection_wsrfc_drops_saprouter_and_forces_pure(monkeypatch):
    pure, sdk = {}, {}
    _mock_backends(monkeypatch, pure_capture=pure, sdk_capture=sdk)
    n = SAPNode(sid="S4H", ip="10.0.0.1",
                 instances=[InstanceInfo(instance_nr="00", ip="10.0.0.1")])
    n.saprouter = "/H/router/S/3299/W/x"
    n.wsrfc_available = True
    n.wsrfc_opt_in = True  # PR 5g — opt-in required for wsRFC route
    n.wsrfc_info = {"host": "10.0.0.1", "port": 443, "path": "/sap/bc/rfc"}
    with sapmap_rfc._get_connection(
            n, Credentials(username="u", password="p", client="001",
                           instance_nr="00")) as conn:
        pass
    # Pure backend captured, SDK backend NEVER invoked.
    assert "last_params" in pure
    assert "last_params" not in sdk
    # saprouter dropped; wsRFC kwargs present.
    assert "saprouter" not in pure["last_params"]
    assert pure["last_params"]["wshost"] == "10.0.0.1"
    assert pure["last_params"]["wsport"] == 443
    assert pure["last_params"]["ws_path"] == "/sap/bc/rfc"


def test_get_connection_wsrfc_drops_snc_params(monkeypatch):
    pure = {}
    _mock_backends(monkeypatch, pure_capture=pure)
    # Pretend a looted SNC identity is active + partner name set
    monkeypatch.setattr(sapmap_rfc, "_snc_params_for",
                        lambda name: {"snc_sso": "0", "snc_myname": "me",
                                      "snc_partnername": name,
                                      "snc_lib": "/lib"} if name else {})
    monkeypatch.setattr(sapmap_rfc, "_snc_config",
                        {"secudir": "/tmp/secudir",
                         "sapcryptolib": "/lib", "identity": "me"})
    n = SAPNode(sid="SJJ", ip="10.0.0.5",
                 instances=[InstanceInfo(instance_nr="00", ip="10.0.0.5")])
    n.snc_partnername = "p:CN=SJJ"
    n.wsrfc_override = "wss://10.0.0.5:443/sap/bc/rfc"
    with sapmap_rfc._get_connection(
            n, Credentials(username="u", password="p", client="001",
                           instance_nr="00")) as conn:
        pass
    # All snc_* keys dropped, wsRFC in play.
    emitted = pure["last_params"]
    assert not any(k.startswith("snc_") for k in emitted)
    assert emitted["wshost"] == "10.0.0.5"


def test_get_connection_no_wsrfc_leaves_snc_and_saprouter_alone(monkeypatch):
    sdk, pure = {}, {}
    _mock_backends(monkeypatch, pure_capture=pure, sdk_capture=sdk)
    monkeypatch.setattr(sapmap_rfc, "_snc_params_for",
                        lambda name: {"snc_sso": "0", "snc_partnername": name,
                                      "snc_lib": "/lib"} if name else {})
    monkeypatch.setattr(sapmap_rfc, "_snc_config",
                        {"secudir": "/tmp/secudir",
                         "sapcryptolib": "/lib", "identity": "me"})
    n = SAPNode(sid="SJJ", ip="10.0.0.5",
                 instances=[InstanceInfo(instance_nr="00", ip="10.0.0.5")])
    n.saprouter = "/H/router/S/3299/W/x"
    n.snc_partnername = "p:CN=SJJ"
    # No wsRFC fields set.
    with sapmap_rfc._get_connection(
            n, Credentials(username="u", password="p", client="001",
                           instance_nr="00")) as conn:
        pass
    emitted = sdk["last_params"]
    # SDK backend used (not pure) + SNC + saprouter both present
    assert emitted["saprouter"] == "/H/router/S/3299/W/x"
    assert emitted["snc_partnername"] == "p:CN=SJJ"
    assert "wshost" not in emitted


# ---------------------------------------------------------------------------
# _scrub_secrets ws_proxy_pass extension
# ---------------------------------------------------------------------------

def test_scrub_secrets_masks_ws_proxy_pass():
    out = sapmap_rfc._scrub_secrets(
        "connect failed password=secretABCpass ws_proxy_pass=proxyXYZpass",
        password="secretABCpass",
        ws_proxy_pass="proxyXYZpass")
    assert "secretABCpass" not in out
    assert "proxyXYZpass" not in out
    assert "***" in out


def test_scrub_secrets_old_callers_still_work():
    """The new kwarg must not break existing callers that only pass
    password/pin."""
    out = sapmap_rfc._scrub_secrets("err foo passVALX 123", password="passVALX")
    assert "passVALX" not in out
    assert "foo" in out


# ---------------------------------------------------------------------------
# rfc_check_credentials wsRFC kwargs
# ---------------------------------------------------------------------------

def test_rfc_check_credentials_wsrfc_endpoint_routes_to_pure(monkeypatch):
    captured = {"sdk_hits": 0, "pure_hits": 0}
    class _Connect:
        def __init__(self, **kw):
            captured.update(kw)
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def ping_verbose(self): return (True, "", "")
    # Both backends return a Connect — but we assert that only the pure
    # backend's params carry wsRFC kwargs (the sdk backend is the initial
    # pick overridden by the wsRFC branch).
    def _mk(label):
        def _factory(sdk_path=None, **kw):
            captured[f"{label}_hits"] = captured.get(f"{label}_hits", 0) + 1
            captured["final_params"] = kw
            captured["final_backend"] = label
            return _Connect(**kw)
        return _factory
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: _mk("pure"))
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: _mk("sdk"))
    code, detail = sapmap_rfc.rfc_check_credentials(
        "10.0.0.1", "00", "001", "SAPMAP00", "x",
        wsrfc_endpoint="wss://10.0.0.1:443/sap/bc/rfc",
        wsrfc_tls_verify=True)
    assert code == sapmap_rfc.RFC_CHECK_SUCCESS
    # The WINNING backend for a wsRFC call is the pure one.
    assert captured.get("final_backend") == "pure"
    assert captured["wshost"] == "10.0.0.1"
    assert captured["wsport"] == 443
    assert captured["ws_path"] == "/sap/bc/rfc"
    assert captured["ws_tls_verify"] is True


def test_rfc_check_credentials_without_wsrfc_uses_normal_backend(monkeypatch):
    captured = {}
    class _Connect:
        def __init__(self, **kw): captured.update(kw)
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def ping_verbose(self): return (True, "", "")
    monkeypatch.setattr(sapmap_rfc, "_get_rfc_backend",
                        lambda: lambda sdk_path=None, **kw: _Connect(**kw))
    code, _ = sapmap_rfc.rfc_check_credentials(
        "10.0.0.1", "00", "001", "SAPMAP00", "x")
    assert code == sapmap_rfc.RFC_CHECK_SUCCESS
    assert "wshost" not in captured


# ---------------------------------------------------------------------------
# rfc_system_info_over_wsrfc
# ---------------------------------------------------------------------------

def test_rfc_system_info_over_wsrfc_structured_success(monkeypatch):
    class _Connect:
        def __init__(self, **kw): self.kw = kw
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def call(self, fn):
            assert fn == "RFC_SYSTEM_INFO"
            # saprfclib response shape — _extract_rfcsi_fields expects
            # specific keys; mimic a simple one.
            return {"RFCSI_EXPORT": {
                "RFCSYSID": "SJJ", "RFCHOST": "sjj.example",
                "RFCIPADDR": "10.0.0.5", "RFCMACH": "390",
                "RFCDBHOST": "sjj.example", "RFCDBSYS": "HDB",
                "RFCKERNRL": "777", "RFCSAPRL": "754",
                "RFCINTID": "", "RFCINTTYP": "", "RFCCHARTYP": "",
                "RFCDEST": "", "RFCTIME": "20250101000000",
                "RFCOPSYS": "Linux",
            }}
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: lambda sdk_path=None, **kw: _Connect(**kw))
    r = sapmap_rfc.rfc_system_info_over_wsrfc(
        "10.0.0.5", 443, "/sap/bc/rfc",
        client="001", user="SAPMAP00", password="x",
        tls_verify=True)
    assert r["sid"] == "SJJ"
    assert r["wsrfc"] is True
    assert r["source"] == "rfcsi_wsrfc_auth"
    assert r["error"] == ""


def test_rfc_system_info_over_wsrfc_missing_endpoint():
    r = sapmap_rfc.rfc_system_info_over_wsrfc("", 0, "")
    assert r["error"] == "wsrfc_missing_endpoint"
    assert r["source"] == ""


def test_rfc_system_info_over_wsrfc_logon_failure_classified(monkeypatch):
    class _BadConnect:
        def __init__(self, **kw): pass
        def __enter__(self):
            raise RuntimeError("Name or password is incorrect (repeat logon)")
        def __exit__(self, *a): return False
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: lambda sdk_path=None, **kw: _BadConnect(**kw))
    r = sapmap_rfc.rfc_system_info_over_wsrfc(
        "10.0.0.5", 443, "/sap/bc/rfc",
        client="001", user="BAD", password="also-bad")
    assert r["sid"] == ""
    assert r["phase"] == "logon"
    assert "also-bad" not in r["error"]   # scrubbed


def test_rfc_system_info_over_wsrfc_tls_failure_classified(monkeypatch):
    class _BadConnect:
        def __init__(self, **kw): pass
        def __enter__(self):
            raise RuntimeError("SSL: WRONG_VERSION_NUMBER TLS handshake")
        def __exit__(self, *a): return False
    monkeypatch.setattr(sapmap_rfc, "_get_pure_rfc_backend",
                        lambda: lambda sdk_path=None, **kw: _BadConnect(**kw))
    r = sapmap_rfc.rfc_system_info_over_wsrfc(
        "10.0.0.5", 443, "/sap/bc/rfc", user="u", password="p")
    assert r["phase"] == "connect"


# ---------------------------------------------------------------------------
# SAPNode.wsrfc_tls_verify round-trip + back-compat
# ---------------------------------------------------------------------------

def test_sapnode_wsrfc_tls_verify_default_true():
    assert SAPNode(sid="TST").wsrfc_tls_verify is True


def test_sapnode_wsrfc_tls_verify_round_trip():
    n = SAPNode(sid="TST")
    n.wsrfc_tls_verify = False
    n2 = SAPNode.from_dict(n.to_dict())
    assert n2.wsrfc_tls_verify is False


def test_sapnode_wsrfc_tls_verify_back_compat_defaults_true():
    """Old .sapmap state files predate the wsrfc_tls_verify key — must
    load with the fail-closed default."""
    d = SAPNode(sid="OLD").to_dict()
    d.pop("wsrfc_tls_verify", None)
    assert SAPNode.from_dict(d).wsrfc_tls_verify is True


# ---------------------------------------------------------------------------
# sap_rfc_pure ws_tls_verify string→bool coercion
# ---------------------------------------------------------------------------

def test_sap_rfc_pure_coerces_ws_tls_verify_string(monkeypatch):
    """A JSON POST body can push ``"false"`` through as a string.  Without
    coercion saprfclib would evaluate it truthy and silently enable
    verification.  This test pins the coercion so a future refactor
    can't silently drop it.
    """
    from sap_rfc_pure import RFCConnection
    captured = {}

    class _FakeSapRfclib:
        class SapRfcError(Exception): pass
        @staticmethod
        def connect(**kw):
            captured.update(kw)
            class _Conn:
                def close(self): pass
                def call(self, *a, **k): return {}
            return _Conn()

    monkeypatch.setattr("sap_rfc_pure._lib", _FakeSapRfclib)
    # Rebuild the _SAPRFCLIB_PARAMS set to match the fake
    import inspect
    monkeypatch.setattr(
        "sap_rfc_pure._SAPRFCLIB_PARAMS",
        frozenset(("ashost", "sysnr", "client", "user", "passwd",
                   "lang", "wshost", "wsport", "ws_path",
                   "ws_tls_verify", "snc_sso", "snc_qop")))
    c = RFCConnection(ashost="10.0.0.1", sysnr="00", client="001",
                      user="u", passwd="p", lang="EN",
                      wshost="10.0.0.1", wsport="8000", ws_path="/sap/bc/rfc",
                      ws_tls_verify="false")
    c.open()
    assert captured["ws_tls_verify"] is False   # coerced
    assert captured["wsport"] == 8000           # str → int


def test_sap_rfc_pure_coerces_ws_tls_verify_native_bool_preserved(monkeypatch):
    from sap_rfc_pure import RFCConnection
    captured = {}

    class _FakeSapRfclib:
        class SapRfcError(Exception): pass
        @staticmethod
        def connect(**kw):
            captured.update(kw)
            class _Conn:
                def close(self): pass
            return _Conn()

    monkeypatch.setattr("sap_rfc_pure._lib", _FakeSapRfclib)
    monkeypatch.setattr(
        "sap_rfc_pure._SAPRFCLIB_PARAMS",
        frozenset(("ashost", "sysnr", "client", "user", "passwd",
                   "lang", "wshost", "wsport", "ws_path", "ws_tls_verify")))
    c = RFCConnection(ashost="10.0.0.1", sysnr="00", client="001",
                      user="u", passwd="p", lang="EN",
                      wshost="10.0.0.1", wsport=8000, ws_path="/sap/bc/rfc",
                      ws_tls_verify=True)
    c.open()
    assert captured["ws_tls_verify"] is True


# ---------------------------------------------------------------------------
# PR 2 surfacing — scripting + MCP source-level
# ---------------------------------------------------------------------------

def test_scripting_set_wsrfc_override_accepts_tls_verify_flag():
    from sapmap_script import _map_step
    m, p, body, _ = _map_step({
        "action": "set_wsrfc_override", "target": "S4H",
        "wsrfc_override": "wss://proxy:443/alt",
        "wsrfc_tls_verify": False,
    })
    assert m == "POST" and p == "/api/node/S4H/set_wsrfc_override"
    assert body["wsrfc_override"] == "wss://proxy:443/alt"
    assert body["wsrfc_tls_verify"] is False


def test_scripting_set_wsrfc_override_omits_tls_verify_when_not_set():
    from sapmap_script import _map_step
    _, _, body, _ = _map_step({
        "action": "set_wsrfc_override", "target": "S4H",
        "wsrfc_override": "/alt/rfc",
    })
    assert "wsrfc_tls_verify" not in body


def test_mcp_configure_system_has_wsrfc_tls_verify_kwarg():
    from pathlib import Path
    src = (Path(__file__).resolve().parent.parent
           / "modules/mcp/sapmap_mcp_server.py").read_text()
    assert 'wsrfc_tls_verify: str = ""' in src
    # And the routing code emits the override route with both knobs
    assert '"wsrfc_tls_verify":' in src and 'wsrfc_tls_verify' in src
