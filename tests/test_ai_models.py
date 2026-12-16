import ai_models as am


class FakeResp:
    def __init__(self, status_code=200, json_data=None, text=""):
        self.status_code = status_code
        self._json = json_data
        self.text = text

    def json(self):
        return self._json


def test_normalize_models_endpoint():
    assert am.normalize_models_endpoint("https://api.openai.com/v1") == "https://api.openai.com/v1/models"
    assert am.normalize_models_endpoint("https://openrouter.ai/api/v1/chat/completions") == "https://openrouter.ai/api/v1/models"
    assert am.normalize_models_endpoint("http://127.0.0.1:11434/v1/models") == "http://127.0.0.1:11434/v1/models"
    assert am.normalize_models_endpoint("") == ""


def test_discover_openai_and_gemini_formats(monkeypatch):
    def fake_get(url, headers=None, timeout=10):
        if "openrouter.ai" in url:
            return FakeResp(200, {
                "data": [
                    {"id": "openai/gpt-4o-mini", "owned_by": "openai", "context_length": 128000},
                    {"id": "deepseek/deepseek-chat", "owned_by": "deepseek", "context_length": 64000},
                    {"id": "openai/gpt-4o-mini"},  # duplicate skipped
                ]
            })
        return FakeResp(200, {
            "models": [
                {"name": "models/gemini-2.5-flash", "input_token_limit": 1000000},
                {"name": "models/gemini-2.5-pro", "input_token_limit": 2000000},
            ]
        })

    monkeypatch.setattr(am.requests, "get", fake_get)
    r1 = am.discover_provider_models("https://openrouter.ai/api/v1", api_key="sk-or-1")
    assert r1["ok"] is True and r1["count"] == 2
    assert [m["id"] for m in r1["models"]] == ["deepseek/deepseek-chat", "openai/gpt-4o-mini"]

    r2 = am.discover_provider_models("https://generativelanguage.googleapis.com/v1beta/openai", api_key="gkey")
    assert r2["ok"] is True and [m["id"] for m in r2["models"]] == ["gemini-2.5-flash", "gemini-2.5-pro"]


def test_discover_ollama_fallback_and_ssrf_block(monkeypatch):
    def fake_get(url, headers=None, timeout=10):
        if url.endswith("/v1/models"):
            return FakeResp(404, text="not found")
        if url.endswith("/api/tags"):
            return FakeResp(200, {"models": [{"name": "llama3.1:8b"}, {"name": "qwen2.5:14b"}]})
        return FakeResp(500, text="err")

    monkeypatch.setattr(am.requests, "get", fake_get)
    res = am.discover_provider_models("http://127.0.0.1:11434/v1")
    assert res["ok"] is True
    assert res["endpoint_url"] == "http://127.0.0.1:11434/api/tags"
    assert [m["id"] for m in res["models"]] == ["llama3.1:8b", "qwen2.5:14b"]

    blocked = am.discover_provider_models("http://169.254.169.254/latest/v1")
    assert blocked["ok"] is False and "SSRF" in blocked["error"]


def test_catalog_and_connected_endpoints_view():
    cfg = {
        "ai": {"enabled": True, "base_url": "https://openrouter.ai/api/v1", "model": "deepseek/deepseek-chat"},
        "portfolio": {
            "triage": {"model": "deepseek/deepseek-chat"},
            "investigation": {"model": "openai/gpt-4o-mini"},
            "frontier": {"base_url": "", "model": "anthropic/claude-sonnet-4"},
            "local_private": {"enabled": True, "base_url": "http://127.0.0.1:11434/v1", "model": "llama3.1:8b"},
        },
    }
    am.update_model_catalog(cfg, "default", "https://openrouter.ai/api/v1", {
        "ok": True,
        "models": [{"id": "deepseek/deepseek-chat"}, {"id": "anthropic/claude-sonnet-4"}],
    }, verified=True)
    am.update_model_catalog(cfg, "local_private", "http://127.0.0.1:11434/v1", {
        "ok": True,
        "models": [{"id": "llama3.1:8b"}],
    }, verified=True)

    view = am.build_connected_endpoints_view(cfg)
    assert view["triage"]["verified"] is True and view["triage"]["model_count"] == 2
    assert view["frontier"]["dedicated_endpoint"] is False
    assert view["frontier"]["model_count"] == 2  # inherits default verified models when sharing URL
    assert view["local_private"]["active_model"] == "llama3.1:8b" and view["local_private"]["model_count"] == 1
