import json
import pytest
import app as rastro_app
import connector_auth as ca


class FakeResp:
    def __init__(self, status_code=200, json_data=None, text="", headers=None):
        self.status_code = status_code
        self._json = json_data
        self.text = text if text else (json.dumps(json_data) if json_data is not None else "")
        self.headers = headers or {"content-type": "application/json"}
        self.cookies = {}

    def json(self):
        return self._json


@pytest.fixture()
def client(tmp_path, monkeypatch):
    cfg_file = tmp_path / "config.json"
    monkeypatch.setattr(rastro_app, "CONFIG_PATH", str(cfg_file))
    monkeypatch.setattr(rastro_app, "verify_user_request", lambda: "admin")
    monkeypatch.setattr(rastro_app, "append_audit", lambda *a, **kw: None)
    monkeypatch.setattr(rastro_app, "ch_insert", lambda *a, **kw: None)

    def fake_ch_query(sql, params=None):
        if "FROM rastrosoc.audit_ledger" in sql:
            return {"data": []}
        if "GROUP BY mitre_id" in sql:
            return {"data": [{"mitre_id": "T1071", "cnt": 5, "max_level": 10, "source_ips": ["10.100.31.101"]}]}
        if "FROM rastrosoc.alerts" in sql:
            return {"data": [{"total": 25, "sensors": 2, "alerts_24h": 10, "ndr_cnt": 12, "edr_cnt": 13, "cloud_cnt": 0}]}
        return {"data": []}

    monkeypatch.setattr(rastro_app, "ch_query", fake_ch_query)
    ca.clear_token_cache()

    with rastro_app.app.test_client() as c:
        yield c


def test_ui_renders_refactored_components(client):
    r = client.get("/rastro/")
    html = r.data.decode("utf-8", "replace")
    assert r.status_code == 200
    for marker in ('id="sm-type-tabs"', 'id="sm-auth-box"', 'id="comp-overall-strip"', 'id="s-ai-model-sel"', 'id="ag-endpoint-status"'):
        assert marker in html


def test_split_seams_crud_oauth2_and_test_auth(client, monkeypatch):
    def fake_post(url, data=None, headers=None, verify=True, timeout=10):
        return FakeResp(200, {"access_token": "tok_oauth_live", "expires_in": 1800})

    def fake_request(method, url, **kwargs):
        return FakeResp(200, {"device": {"ip": "10.100.31.110"}, "auth_hdr": (kwargs.get("headers") or {}).get("Authorization")})

    monkeypatch.setattr(ca.requests, "post", fake_post)
    monkeypatch.setattr(ca.requests, "request", fake_request)

    # Create REST API seam with OAuth2
    r_add = client.post("/rastro-api/seams", json={
        "name": "CrowdStrike Falcon",
        "category": "EDR",
        "protocol": "rest_api",
        "http_method": "POST",
        "base_url": "https://api.crowdstrike.local",
        "query_path": "/devices/queries/devices/v1",
        "request_body_template": '{"filter":"local_ip:\'{indicator}\'"}',
        "auth": {
            "type": "oauth2",
            "grant_type": "client_credentials",
            "token_url": "https://api.crowdstrike.local/oauth2/token",
            "client_id": "cs-cid",
            "client_secret": "cs-secret-9999",
        },
        "enabled": True,
    })
    assert r_add.status_code == 200
    sid = r_add.get_json()["id"]

    # GET masks secret
    r_list = client.get("/rastro-api/seams").get_json()["seams"]
    mine = next(x for x in r_list if x["id"] == sid)
    assert mine["auth"]["client_secret"] == "****9999"
    assert mine["http_method"] == "POST"

    # Test auth endpoint directly
    r_ta = client.post(f"/rastro-api/seams/{sid}/test-auth")
    assert r_ta.status_code == 200 and r_ta.get_json()["ok"] is True

    # Pull test executes with Bearer token from OAuth2
    r_pull = client.post(f"/rastro-api/seams/{sid}/test", json={"indicator": "10.100.31.110"})
    pd = r_pull.get_json()
    assert pd["status"] == "ok"
    assert pd["auth_meta"]["auth_type"] == "oauth2"
    assert pd["data"]["auth_hdr"] == "Bearer tok_oauth_live"


def test_remote_mcp_with_session_rotating_auth(client, monkeypatch):
    def fake_request(method, url, **kwargs):
        if "/login" in url:
            return FakeResp(200, {"session_token": "sess_mcp_77", "expires_in": 300})
        return FakeResp(200, {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "eh_top_talkers", "description": "List talkers"}]}})

    monkeypatch.setattr(ca.requests, "request", fake_request)

    r_add = client.post("/rastro-api/mcp-servers", json={
        "name": "External ExtraHop MCP",
        "category": "NDR",
        "url": "https://mcp.extrahop.local/mcp",
        "auth": {
            "type": "session_rotating",
            "login_url": "https://mcp.extrahop.local/login",
            "username": "mcp-svc",
            "password": "svc-password",
            "token_source": "json_path",
            "token_key": "session_token",
        },
    })
    assert r_add.status_code == 200
    mid = r_add.get_json()["server"]["id"]

    r_disc = client.post(f"/rastro-api/mcp-servers/{mid}/test")
    assert r_disc.status_code == 200
    dd = r_disc.get_json()
    assert dd["ok"] is True and dd["count"] == 1 and dd["tools"][0]["name"] == "eh_top_talkers"


def test_test_ai_discovers_models_and_binds_agent_studio(client, monkeypatch):
    def fake_get(url, headers=None, timeout=10):
        assert url.endswith("/v1/models")
        return FakeResp(200, {"data": [{"id": "deepseek/deepseek-chat"}, {"id": "openai/gpt-4o-mini"}]})

    def fake_post(url, headers=None, json=None, timeout=45):
        return FakeResp(200, {
            "choices": [{"message": {"content": "Rastro AI Advisor connected."}}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 6, "total_tokens": 18},
        })

    monkeypatch.setattr("ai_models.requests.get", fake_get)
    monkeypatch.setattr(rastro_app.requests, "post", fake_post)

    r_test = client.post("/rastro-api/settings/test-ai", json={
        "slot": "default",
        "base_url": "https://openrouter.ai/api/v1",
        "api_key": "sk-or-test",
        "model": "",  # blank picks first discovered model
    })
    assert r_test.status_code == 200
    td = r_test.get_json()
    assert td["ok"] is True
    assert td["discovery_ok"] is True
    assert td["discovered_count"] == 2
    assert td["model"] == "deepseek/deepseek-chat"

    # Agents endpoint returns single-source-of-truth connected_endpoints
    r_ag = client.get("/rastro-api/agents").get_json()
    assert r_ag["connected_endpoints"]["triage"]["verified"] is True
    assert r_ag["connected_endpoints"]["triage"]["model_count"] == 2


def test_compliance_endpoint_expanded_and_filters(client):
    r_all = client.get("/rastro-api/compliance")
    assert r_all.status_code == 200
    d = r_all.get_json()
    assert d["overall"]["frameworks_count"] >= 7
    assert any(c["framework"] == "NIST PQC / CNSA 2.0" for c in d["controls"])

    r_filt = client.get("/rastro-api/compliance?framework=NIST%20PQC%20%2F%20CNSA%202.0")
    df = r_filt.get_json()
    assert all(c["framework"] == "NIST PQC / CNSA 2.0" for c in df["controls"])


def test_inline_auth_ai_discover_connectors_and_mcp_ti_seams(client, monkeypatch):
    def fake_request(method, url, **kwargs):
        if "/oauth2/token" in url or "/login" in url:
            return FakeResp(200, {"access_token": "inline_tok_1", "expires_in": 300})
        return FakeResp(200, {"ok": True})

    def fake_get(url, headers=None, timeout=10):
        return FakeResp(200, {"data": [{"id": "claude-sonnet-4"}, {"id": "gpt-4o"}]})

    monkeypatch.setattr(ca.requests, "post", lambda url, **kw: fake_request("POST", url, **kw))
    monkeypatch.setattr(ca.requests, "request", fake_request)
    monkeypatch.setattr("ai_models.requests.get", fake_get)

    # 1. Inline test-connector endpoint
    r_ic = client.post("/rastro-api/auth/test-connector", json={
        "base_url": "https://idp.example.com",
        "auth": {"type": "oauth2", "token_url": "https://idp.example.com/oauth2/token", "client_id": "a", "client_secret": "b"},
    })
    assert r_ic.status_code == 200 and r_ic.get_json()["ok"] is True

    # 2. Manual model discover endpoint + GET /rastro-api/ai/models
    r_disc = client.post("/rastro-api/ai/models/discover", json={"slot": "frontier", "base_url": "https://frontier.example.com/v1", "api_key": "k-fr"})
    assert r_disc.status_code == 200 and r_disc.get_json()["count"] == 2
    r_list = client.get("/rastro-api/ai/models").get_json()
    assert r_list["endpoints"]["frontier"]["model_count"] == 2

    # 3. MCP & TI Seams CRUD
    r_mcp_seam = client.post("/rastro-api/seams", json={
        "name": "Internal MCP Seam",
        "category": "NDR",
        "protocol": "mcp_http",
        "base_url": "https://mcp.internal.local/mcp",
        "mcp_tool_name": "get_host_timeline",
        "mcp_args_template": '{"ip": "{indicator}"}',
        "auth": {"type": "static_token", "placement": "bearer", "token": "m-tok"},
    })
    assert r_mcp_seam.status_code == 200
    r_ti_seam = client.post("/rastro-api/seams", json={"name": "Builtin TI", "category": "Threat Intel", "protocol": "ti_builtin", "enabled": True})
    assert r_ti_seam.status_code == 200

    # 4. Containment Connectors CRUD with session_rotating auth + live execution
    r_conn = client.post("/rastro-api/connectors", json={
        "id": "generic-webhook",
        "base_url": "https://soar.local/webhook",
        "enabled": True,
        "mode": "live",
        "auth": {"type": "session_rotating", "login_url": "https://soar.local/login", "username": "u", "password": "p", "token_key": "access_token"},
    })
    assert r_conn.status_code == 200
    conns = client.get("/rastro-api/connectors").get_json()["connectors"]
    gw = next(x for x in conns if x["id"] == "generic-webhook")
    assert gw["auth"]["type"] == "session_rotating"

    cfg = rastro_app.load_config()
    cfg.setdefault("policy", {})["response_execution_mode"] = "live"
    res_exec = rastro_app.execute_live_containment("block_ip", "1.2.3.4", "apr-1", "admin", cfg)
    assert "live HTTP 200 (session_rotating)" in res_exec
