import json
import time
from types import SimpleNamespace

import connector_auth as ca


class FakeResp:
    def __init__(self, status_code=200, json_data=None, text="", headers=None, cookies=None):
        self.status_code = status_code
        self._json = json_data
        self.text = text if text else (json.dumps(json_data) if json_data is not None else "")
        self.headers = headers or {"content-type": "application/json"}
        self.cookies = cookies or {}

    def json(self):
        if self._json is None:
            raise ValueError("not json")
        return self._json


def setup_function():
    ca.clear_token_cache()


def test_ssrf_metadata_blocking():
    assert ca.is_metadata_blocked("http://169.254.169.254/latest/meta-data") is True
    assert ca.is_metadata_blocked("http://metadata.google.internal/computeMetadata/v1/") is True
    assert ca.is_metadata_blocked("ftp://10.100.31.111/file") is True
    assert ca.is_metadata_blocked("") is True
    assert ca.is_metadata_blocked("https://10.100.31.101/api/v1/devices") is False
    assert ca.is_metadata_blocked("http://127.0.0.1:11434/v1") is False


def test_static_token_placements(monkeypatch):
    seen = []

    def fake_request(method, url, **kwargs):
        seen.append((method, url, kwargs))
        return FakeResp(200, {"ok": True})

    monkeypatch.setattr(ca.requests, "request", fake_request)

    # Bearer
    r, meta = ca.authenticated_request(
        "GET", "https://api.example.com/hosts", {"auth": {"type": "static_token", "placement": "bearer", "token": "tok123"}}
    )
    assert r.status_code == 200 and meta["auth_type"] == "static_token"
    assert seen[-1][2]["headers"]["Authorization"] == "Bearer tok123"

    # Custom Header + Prefix (ExtraHop)
    ca.authenticated_request(
        "POST",
        "https://10.100.31.101/api/v1/devices/search",
        {"auth": {"type": "static_token", "placement": "header", "header_name": "Authorization", "header_prefix": "ExtraHop apikey=", "token": "eh999"}},
        json_body={"limit": 5},
    )
    assert seen[-1][2]["headers"]["Authorization"] == "ExtraHop apikey=eh999"

    # Query Param
    ca.authenticated_request(
        "GET",
        "https://api.example.com/lookup",
        {"auth": {"type": "static_token", "placement": "query", "query_param_name": "apikey", "token": "qkey"}},
    )
    assert seen[-1][2]["params"]["apikey"] == "qkey"

    # HTTP Basic
    ca.authenticated_request(
        "GET",
        "https://api.example.com/basic",
        {"auth": {"type": "static_token", "placement": "basic", "username": "alice", "password": "secret"}},
    )
    assert seen[-1][2]["auth"] == ("alice", "secret")


def test_oauth2_client_credentials_cache_and_401_retry(monkeypatch):
    token_calls = []
    api_calls = []

    def fake_post(url, data=None, headers=None, verify=True, timeout=10):
        token_calls.append(dict(data or {}))
        tok = f"oa_tok_{len(token_calls)}"
        return FakeResp(200, {"access_token": tok, "expires_in": 3600})

    def fake_request(method, url, **kwargs):
        auth_h = (kwargs.get("headers") or {}).get("Authorization")
        api_calls.append(auth_h)
        # First call returns 401 to force rotation/retry, second succeeds
        if len(api_calls) == 1:
            return FakeResp(401, {"error": "expired"})
        return FakeResp(200, {"hosts": ["10.100.31.110"]})

    monkeypatch.setattr(ca.requests, "post", fake_post)
    monkeypatch.setattr(ca.requests, "request", fake_request)

    conn = {
        "id": "edr-oa",
        "base_url": "https://edr.example.com",
        "auth": {
            "type": "oauth2",
            "grant_type": "client_credentials",
            "token_url": "https://idp.example.com/oauth2/token",
            "client_id": "cid-1",
            "client_secret": "csec-1",
            "scope": "hosts:read",
        },
    }

    r, meta = ca.authenticated_request("GET", "https://edr.example.com/hosts", conn)
    assert r.status_code == 200
    assert meta["retried_401"] is True
    assert len(token_calls) == 2
    assert api_calls == ["Bearer oa_tok_1", "Bearer oa_tok_2"]

    # Subsequent call uses cache (no extra token request)
    r2, meta2 = ca.authenticated_request("GET", "https://edr.example.com/hosts", conn)
    assert r2.status_code == 200
    assert meta2["token_cached"] is True
    assert len(token_calls) == 2

    st = ca.get_token_status(conn)
    assert st["cached"] is True and st["expires_in_sec"] > 3500


def test_oauth2_refresh_token_rotation(monkeypatch):
    seen_rt = []

    def fake_post(url, data=None, headers=None, verify=True, timeout=10):
        seen_rt.append((data or {}).get("refresh_token"))
        idx = len(seen_rt)
        return FakeResp(200, {"access_token": f"acc_{idx}", "refresh_token": f"rt_rotated_{idx}", "expires_in": 120})

    monkeypatch.setattr(ca.requests, "post", fake_post)
    conn = {
        "id": "oa-rot",
        "auth": {
            "type": "oauth2",
            "grant_type": "refresh_token",
            "token_url": "https://idp.example.com/token",
            "client_id": "c1",
            "refresh_token": "rt_initial",
        },
    }
    res1 = ca.test_auth_flow(conn)
    assert res1["ok"] is True
    ca._TOKEN_CACHE[ca._cache_key(conn, ca.resolve_effective_auth(conn))]["expires_at"] = time.time() - 10
    tok2, _ = ca._acquire_oauth2_token(conn, ca.resolve_effective_auth(conn))
    assert tok2 == "acc_2"
    assert seen_rt == ["rt_initial", "rt_rotated_1"]


def test_session_rotating_json_header_cookie_and_double_401(monkeypatch):
    login_calls = []

    def fake_request(method, url, **kwargs):
        if "/auth/login" in url:
            login_calls.append(kwargs)
            idx = len(login_calls)
            if idx == 1:
                return FakeResp(200, {"data": {"token": "sess_json_1"}, "expires_in": 60})
            if idx == 2:
                return FakeResp(200, text="ok", headers={"X-New-Sess": "sess_hdr_2"}, json_data={})
            return FakeResp(200, text="ok", cookies={"SID": "sess_cookie_3"}, json_data={})
        # API call: return 401 when requested
        if "always401" in url:
            return FakeResp(401, {"err": "denied"})
        return FakeResp(200, {"ok": True, "headers": kwargs.get("headers"), "cookies": kwargs.get("cookies")})

    monkeypatch.setattr(ca.requests, "request", fake_request)

    # 1. JSON path + custom template + header inject
    c1 = {
        "id": "sr-1",
        "auth": {
            "type": "session_rotating",
            "login_url": "https://siem.local/auth/login",
            "login_auth_mode": "json_body",
            "username": "ops",
            "password": "pw",
            "login_body_template": '{"user":"{{username}}","pass":"{{password}}"}',
            "token_source": "json_path",
            "token_key": "data.token",
            "inject_as": "header",
            "inject_name": "X-Session-Token",
        },
    }
    r1, _ = ca.authenticated_request("GET", "https://siem.local/api/events", c1)
    assert r1.status_code == 200
    assert r1.json()["headers"]["X-Session-Token"] == "sess_json_1"
    assert login_calls[0]["json"] == {"user": "ops", "pass": "pw"}

    # 2. Header extract + Cookie inject
    c2 = {
        "id": "sr-2",
        "auth": {
            "type": "session_rotating",
            "login_url": "https://siem.local/auth/login",
            "token_source": "header",
            "token_key": "X-New-Sess",
            "inject_as": "cookie",
            "inject_name": "SESSIONID",
        },
    }
    r2, _ = ca.authenticated_request("GET", "https://siem.local/api/events", c2)
    assert r2.json()["cookies"]["SESSIONID"] == "sess_hdr_2"

    # 3. Double 401 does NOT infinite loop
    c3 = {
        "id": "sr-3",
        "auth": {
            "type": "session_rotating",
            "login_url": "https://siem.local/auth/login",
            "token_source": "cookie",
            "token_key": "SID",
        },
    }
    r3, meta3 = ca.authenticated_request("GET", "https://siem.local/always401", c3)
    assert r3.status_code == 401
    assert meta3["retried_401"] is True


def test_normalize_mask_and_test_auth():
    ex = {"type": "oauth2", "token_url": "https://idp.local/tok", "client_id": "cid", "client_secret": "supersecret123"}
    norm = ca.normalize_auth_config({"type": "oauth2", "token_url": "https://idp.local/tok", "client_id": "cid", "client_secret": "****t123"}, existing_auth=ex)
    assert norm["client_secret"] == "supersecret123"
    masked = ca.mask_auth_config(norm)
    assert masked["client_secret"] == "****t123"
    assert masked["client_secret_set"] is True

    empty_static = ca.test_auth_flow({"auth": {"type": "static_token", "placement": "bearer", "token": ""}})
    assert empty_static["ok"] is False
    ok_none = ca.test_auth_flow({"auth": {"type": "none"}})
    assert ok_none["ok"] is True


def test_legacy_auth_normalization_and_session_modes(monkeypatch):
    # Legacy aliases
    eh = ca.normalize_auth_config({}, legacy_auth_type="extrahop_apikey", legacy_api_key="eh-secret")
    assert eh["type"] == "static_token" and eh["placement"] == "header" and eh["header_prefix"] == "ExtraHop apikey="

    ak = ca.normalize_auth_config({}, legacy_auth_type="apikey", legacy_api_key="vt-key")
    assert ak["type"] == "static_token" and ak["header_name"] == "x-apikey"

    jw = ca.normalize_auth_config({}, legacy_auth_type="jwt_local")
    assert jw["type"] == "session_rotating" and jw["token_key"] == "data.token"

    # Keep secret via __KEEP__
    kept = ca.normalize_auth_config({"type": "static_token", "token": "__KEEP__"}, existing_auth={"type": "static_token", "token": "real-tok"})
    assert kept["token"] == "real-tok"

    # Session login modes: basic, form_body, header_key + fallback token path + retry_on_403
    calls = []

    def fake_req(method, url, **kwargs):
        calls.append(kwargs)
        if "/login" in url:
            return FakeResp(200, {"jwt": "jwt_fallback_val"})
        if len([c for c in calls if "headers" in c and (c["headers"] or {}).get("X-Custom")]) == 1:
            return FakeResp(403, {"error": "forbidden_expired"})
        return FakeResp(200, {"ok": True})

    monkeypatch.setattr(ca.requests, "request", fake_req)

    for mode in ("basic", "form_body", "header_key"):
        ca.clear_token_cache(f"m-{mode}")
        cfg_m = {
            "id": f"m-{mode}",
            "auth": {
                "type": "session_rotating",
                "login_url": "https://host.local/login",
                "login_auth_mode": mode,
                "username": "u",
                "password": "p",
                "token_source": "json_path",
                "token_key": "missing.key",
                "inject_as": "header",
                "inject_name": "X-Custom",
                "retry_on_403": True,
            },
        }
        r, m = ca.authenticated_request("GET", "https://host.local/data", cfg_m)
        assert r.status_code == 200
        ca.clear_token_cache(f"m-{mode}")

    # OAuth2 custom header placement + error HTTP branch
    def fake_oauth_err(url, **kw):
        return FakeResp(400, {"error": "invalid_client"})

    monkeypatch.setattr(ca.requests, "post", fake_oauth_err)
    res_err = ca.test_auth_flow({"id": "oa-err", "auth": {"type": "oauth2", "token_url": "https://idp.local/tok", "client_id": "x"}})
    assert res_err["ok"] is False and "HTTP 400" in res_err["error"]

    # SSRF block on authenticated_request
    try:
        ca.authenticated_request("GET", "http://169.254.169.254/latest", {"auth": {"type": "none"}})
        assert False, "expected RuntimeError"
    except RuntimeError:
        pass
