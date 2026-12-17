#!/usr/bin/env python3
"""Dynamic AI Provider Model Discovery & Single-Source-of-Truth Endpoint Catalog.

Automatically discovers available models from OpenAI-compatible (`/v1/models`),
OpenRouter, DeepSeek, Gemini OpenAI-compat, vLLM/LiteLLM, or Ollama (`/api/tags`)
endpoints and binds verified endpoints + discovered models into Agent Studio.
"""
import time
import urllib.parse
from datetime import datetime, timedelta, timezone

import requests

from connector_auth import authenticated_request, is_metadata_blocked

WIB_TZ = timezone(timedelta(hours=7))

SLOT_TO_CATALOG = {
    "default": "default",
    "triage": "default",
    "investigation": "default",
    "frontier": "frontier",
    "local_private": "local_private",
}


def _wib_now_str():
    return datetime.now(timezone.utc).astimezone(WIB_TZ).strftime("%Y-%m-%d %H:%M:%S WIB")


def normalize_models_endpoint(base_url):
    """Derive `/models` discovery URL from a provider base_url or chat completions URL."""
    raw = str(base_url or "").strip().rstrip("/")
    if not raw:
        return ""
    for suffix in ("/chat/completions", "/completions", "/embeddings"):
        if raw.endswith(suffix):
            raw = raw[: -len(suffix)]
            break
    if raw.endswith("/models"):
        return raw
    return f"{raw}/models"


def _parse_models_payload(payload):
    """Extract normalized model descriptors from OpenAI / OpenRouter / Gemini / Ollama JSON."""
    items = []
    if isinstance(payload, dict):
        if isinstance(payload.get("data"), list):
            items = payload["data"]
        elif isinstance(payload.get("models"), list):
            items = payload["models"]
    elif isinstance(payload, list):
        items = payload

    out = []
    seen = set()
    for row in items:
        if isinstance(row, str):
            mid = row.strip()
            meta = {}
        elif isinstance(row, dict):
            mid = str(row.get("id") or row.get("model") or row.get("name") or "").strip()
            if mid.startswith("models/"):
                mid = mid[len("models/") :]
            meta = row
        else:
            continue
        if not mid or mid in seen:
            continue
        seen.add(mid)
        display = str(meta.get("name") or mid).strip()
        if display.startswith("models/"):
            display = display[len("models/") :]
        out.append({
            "id": mid,
            "name": display,
            "owned_by": str(meta.get("owned_by") or meta.get("provider") or "").strip(),
            "context_length": int(meta.get("context_length") or meta.get("input_token_limit") or 0),
        })
    out.sort(key=lambda m: m["id"].lower())
    return out


def discover_provider_models(base_url, api_key="", auth_cfg=None, timeout=10):
    """Query provider `/models` (or Ollama `/api/tags` fallback) and return sorted model list."""
    t0 = time.time()
    models_url = normalize_models_endpoint(base_url)
    if not models_url:
        return {"ok": False, "error": "Base URL is empty", "models": [], "count": 0}
    if is_metadata_blocked(models_url):
        return {"ok": False, "error": "Base URL blocked by metadata SSRF policy", "models": [], "count": 0}

    headers = {"Accept": "application/json"}
    tok = str(api_key or "").strip()
    if tok and not tok.startswith("****"):
        headers["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"

    err_msg = ""
    try:
        if isinstance(auth_cfg, dict) and auth_cfg.get("type") not in (None, "", "none"):
            r, _ = authenticated_request("GET", models_url, {"auth": auth_cfg}, headers=headers, timeout=timeout)
        else:
            r = requests.get(models_url, headers=headers, timeout=timeout)
        if r.status_code < 300:
            models = _parse_models_payload(r.json())
            if models:
                return {
                    "ok": True,
                    "endpoint_url": models_url,
                    "count": len(models),
                    "models": models,
                    "latency_ms": int((time.time() - t0) * 1000),
                    "discovered_at_wib": _wib_now_str(),
                }
            err_msg = "Provider returned 200 OK with empty model list"
        else:
            err_msg = f"HTTP {r.status_code}: {r.text[:220]}"
    except Exception as e:
        err_msg = str(e)

    # Ollama native fallback (`/api/tags`) if OpenAI `/v1/models` failed or returned empty
    try:
        u = urllib.parse.urlparse(models_url)
        if u.scheme and u.netloc:
            tags_url = f"{u.scheme}://{u.netloc}/api/tags"
            if ":11434" in u.netloc or "ollama" in u.netloc.lower() or "Connection" in err_msg or "404" in err_msg:
                t_val = 5 if timeout > 5 else timeout
                r2 = requests.get(tags_url, headers={"Accept": "application/json"}, timeout=t_val)  # nosec B113
                if r2.status_code < 300:
                    models = _parse_models_payload(r2.json())
                    if models:
                        return {
                            "ok": True,
                            "endpoint_url": tags_url,
                            "count": len(models),
                            "models": models,
                            "latency_ms": int((time.time() - t0) * 1000),
                            "discovered_at_wib": _wib_now_str(),
                        }
    except Exception:
        pass

    return {
        "ok": False,
        "endpoint_url": models_url,
        "error": err_msg or "Model discovery failed",
        "count": 0,
        "models": [],
        "latency_ms": int((time.time() - t0) * 1000),
    }


def update_model_catalog(cfg, slot, base_url, discovery_res, verified=False):
    """Persist discovered models for a provider slot inside `cfg['ai_model_catalog']`."""
    catalog_key = SLOT_TO_CATALOG.get(str(slot or "default").strip(), "default")
    cat = cfg.setdefault("ai_model_catalog", {})
    prev = dict(cat.get(catalog_key) or {})
    models = list((discovery_res or {}).get("models") or [])
    if not models and prev.get("base_url") == str(base_url or "").strip():
        models = list(prev.get("models") or [])
    entry = {
        "slot": catalog_key,
        "base_url": str(base_url or "").strip(),
        "verified": bool(verified or prev.get("verified") if discovery_res.get("ok") else False),
        "discovered_at_wib": (discovery_res or {}).get("discovered_at_wib") or prev.get("discovered_at_wib") or _wib_now_str(),
        "count": len(models),
        "models": models[:500],
    }
    cat[catalog_key] = entry
    return entry


def build_connected_endpoints_view(cfg):
    """Build single-source-of-truth view binding Settings endpoints/models to Agent Studio slots."""
    cfg = cfg or {}
    ai = cfg.get("ai") or {}
    port = cfg.get("portfolio") or {}
    cat = cfg.get("ai_model_catalog") or {}

    def_base = str(ai.get("base_url") or "").strip()
    def_cat = cat.get("default") or {}
    def_models = list(def_cat.get("models") or [])

    inv_cfg = port.get("investigation") or {}
    inv_base = str(inv_cfg.get("base_url") or def_base).strip()

    fr_cfg = port.get("frontier") or {}
    fr_own_base = str(fr_cfg.get("base_url") or "").strip()
    fr_base = fr_own_base or def_base
    fr_cat = cat.get("frontier") if (fr_own_base and cat.get("frontier")) else (cat.get("frontier") or def_cat)
    fr_models = list((fr_cat or {}).get("models") or (def_models if not fr_own_base else []))

    loc_cfg = port.get("local_private") or {}
    loc_base = str(loc_cfg.get("base_url") or "").strip()
    loc_cat = cat.get("local_private") or {}
    loc_models = list(loc_cat.get("models") or [])

    tr_cfg = port.get("triage") or {}
    tr_base = str(tr_cfg.get("base_url") or def_base).strip()

    def _entry(slot, label, catalog_key, base_url, active_model, slot_cat, models, extra=None):
        item = {
            "slot": slot,
            "label": label,
            "catalog_key": catalog_key,
            "base_url": base_url,
            "configured": bool(base_url),
            "verified": bool((slot_cat or {}).get("verified")) and bool(base_url),
            "verified_at_wib": (slot_cat or {}).get("discovered_at_wib") or "",
            "active_model": str(active_model or "").strip(),
            "models": models,
            "model_count": len(models),
        }
        if extra:
            item.update(extra)
        return item

    return {
        "triage": _entry(
            "triage",
            "L1 / Triage Default",
            "default",
            tr_base,
            tr_cfg.get("model") or ai.get("model") or "",
            def_cat,
            def_models,
            {"enabled": bool(ai.get("enabled"))},
        ),
        "investigation": _entry(
            "investigation",
            "L2 Investigation",
            "default",
            inv_base,
            inv_cfg.get("model") or ai.get("model") or "",
            def_cat,
            def_models,
            {"enabled": bool(ai.get("enabled"))},
        ),
        "frontier": _entry(
            "frontier",
            "L3 / SOC Manager Frontier",
            "frontier" if fr_own_base else "default",
            fr_base,
            fr_cfg.get("model") or ai.get("model") or "",
            fr_cat,
            fr_models,
            {"enabled": bool(ai.get("enabled") or fr_own_base), "dedicated_endpoint": bool(fr_own_base)},
        ),
        "local_private": _entry(
            "local_private",
            "Local Private (Ollama)",
            "local_private",
            loc_base,
            loc_cfg.get("model") or "",
            loc_cat,
            loc_models,
            {"enabled": bool(loc_cfg.get("enabled"))},
        ),
    }
