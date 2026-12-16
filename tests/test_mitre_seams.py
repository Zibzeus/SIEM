import json
import mitre_seams as ms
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


def test_resolve_time_and_build_mitre_matrix():
    assert ms.resolve_time_interval("1h") == "1 HOUR"
    assert ms.resolve_time_interval("14d") == "14 DAY"
    assert ms.resolve_time_interval("30d") == "30 DAY"
    assert ms.resolve_time_interval("invalid") == ""

    def fake_ch(sql, params=None):
        if "FROM rastrosoc.alerts" in sql and "GROUP BY mitre_id" not in sql:
            return {"data": [{"c": 3}]}
        return {
            "data": [
                {"mitre_id": "T1071", "cnt": 8, "max_level": 12, "source_ips": ["10.100.31.101"], "sample_titles": ["C2"]},
                {"mitre_id": "T1059.001", "cnt": 4, "max_level": 8, "source_ips": ["10.100.31.110"], "sample_titles": ["PS"]},
                {"mitre_id": "T9999", "cnt": 2, "max_level": 5, "source_ips": ["10.100.31.110"]},
            ]
        }

    mat = ms.build_mitre_matrix(fake_ch, time_range="7d")
    assert mat["summary"]["active_tactics"] >= 2
    assert mat["summary"]["active_techniques"] == 3
    assert mat["summary"]["total_mapped_events"] == 14
    assert "10.100.31.101" in mat["summary"]["sensor_ips"]


def test_pull_from_seams_all_protocols(monkeypatch):
    ca.clear_token_cache()

    def fake_request(method, url, **kwargs):
        if "/api/v1/devices/search" in url:
            return FakeResp(200, [{"display_name": "srv-01", "ipaddr4": "10.100.31.110"}])
        if "/agents" in url:
            return FakeResp(200, {"data": {"affected_items": [{"id": "001", "name": "win22", "ip": "10.100.31.110", "status": "active", "os": {"name": "Windows"}}]}})
        if "/mcp" in url:
            return FakeResp(200, {"jsonrpc": "2.0", "id": 1, "result": {"events": [1, 2]}})
        if "/v1/search" in url:
            return FakeResp(200, {"matched": True, "ind": (kwargs.get("json") or {}).get("q")})
        return FakeResp(500, text="unexpected")

    monkeypatch.setattr(ca.requests, "request", fake_request)

    def fake_ch(sql, params=None):
        return {"data": [{"ts": "2026-12-16 10:00:00", "rule_id": "1001", "rule_level": 10}]}

    cfg = {
        "seams": [
            {"id": "ti-1", "category": "Threat Intel", "name": "TI", "protocol": "ti_builtin", "enabled": True},
            {"id": "eh-1", "category": "NDR", "name": "ExtraHop", "protocol": "extrahop_api", "base_url": "https://10.100.31.101", "api_key": "ehk", "enabled": True},
            {"id": "edr-dyn", "category": "EDR", "name": "EDR", "protocol": "endpoint_api", "base_url": "https://127.0.0.1:55000", "auth": {"type": "static_token", "placement": "bearer", "token": "jwt1"}, "enabled": True},
            {"id": "mcp-1", "category": "Identity", "name": "MCP", "protocol": "mcp_http", "base_url": "https://mcp.local/mcp", "mcp_tool_name": "lookup_user", "mcp_args_template": '{"host":"{indicator}"}', "enabled": True},
            {"id": "rest-post", "category": "CDR", "name": "REST POST", "protocol": "rest_api", "http_method": "POST", "base_url": "https://cdr.local", "query_path": "/v1/search", "request_body_template": '{"q":"{indicator}"}', "enabled": True},
            {"id": "disabled-1", "category": "NGFW", "name": "Off", "protocol": "rest_api", "base_url": "https://off.local", "enabled": False},
        ]
    }

    res = ms.pull_from_seams("10.100.31.110", cfg, fake_ch, lambda ind, c: {"results": [{"vendor": "VT"}]})
    by_id = {s["seam_id"]: s for s in res["seams"]}
    assert len(res["seams"]) == 5
    assert by_id["ti-1"]["status"] == "ok"
    assert by_id["eh-1"]["status"] == "ok" and len(by_id["eh-1"]["data"]["extrahop_devices"]) == 1
    assert by_id["edr-dyn"]["status"] == "ok" and len(by_id["edr-dyn"]["data"]["agents"]) == 1
    assert by_id["mcp-1"]["status"] == "ok"
    assert by_id["rest-post"]["status"] == "ok" and by_id["rest-post"]["data"]["ind"] == "10.100.31.110"

    unconf = ms.pull_single_seam({"id": "u1", "protocol": "rest_api", "base_url": ""}, "1.1.1.1", cfg, fake_ch, lambda *a: {})
    assert unconf["status"] == "unconfigured"

    # Legacy endpoint_api JWT + category filtering
    ms._ENDPOINT_JWT["token"] = ""
    ms._ENDPOINT_JWT["exp"] = 0.0
    import os
    os.environ["RASTRO_ENDPOINT_API_PASS"] = "ep-pw"
    ep_calls = []

    def fake_ep_post(url, **kw):
        return FakeResp(200, {"data": {"token": f"legacy_jwt_{len(ep_calls)+1}"}})

    def fake_ep_get(url, **kw):
        ep_calls.append(kw)
        if len(ep_calls) == 1:
            return FakeResp(401, text="expired")
        return FakeResp(200, {"data": {"affected_items": [{"id": "002", "name": "srv2", "ip": "10.100.31.110", "status": "active", "os": {"name": "Ubuntu"}}]}})

    import pytest
    monkeypatch_ctx = pytest.MonkeyPatch()
    monkeypatch_ctx.setattr(ms.requests, "post", fake_ep_post)
    monkeypatch_ctx.setattr(ms.requests, "get", fake_ep_get)
    try:
        ep_res = ms.pull_single_seam(
            {"id": "edr-leg", "category": "EDR", "name": "Legacy", "protocol": "endpoint_api", "base_url": "https://127.0.0.1:55000"},
            "10.100.31.110", cfg, fake_ch, lambda *a: {},
        )
        assert ep_res["status"] == "ok" and ep_res["auth_meta"].get("retried_401") is True
    finally:
        monkeypatch_ctx.undo()
        os.environ.pop("RASTRO_ENDPOINT_API_PASS", None)

    cat_only = ms.pull_from_seams("10.100.31.110", cfg, fake_ch, lambda *a: {}, categories=["NDR"])
    assert len(cat_only["seams"]) == 1 and cat_only["seams"][0]["seam_id"] == "eh-1"
