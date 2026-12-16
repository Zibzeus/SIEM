#!/usr/bin/env python3
"""Modular dynamic authentication layer for RastroSOC integrations (REST API, MCP, Containment).

Supports:
  - none: Unauthenticated public/internal calls
  - static_token: Bearer, custom header (+ optional prefix), query param, or HTTP Basic
  - oauth2: OAuth 2.0 client_credentials & refresh_token flows with proactive refresh & rotation
  - session_rotating: Short-TTL session tokens (login endpoint returning JSON/header/cookie)
    with proactive expiry refresh and automatic single retry on 401 Unauthorized.
"""
import ipaddress
import json
import re
import socket
import threading
import time
import urllib.parse

import requests
from requests.adapters import HTTPAdapter

_HTTP_LOCAL = threading.local()
_TOKEN_CACHE = {}
_TOKEN_LOCK = threading.Lock()


def _get_http_session():
    sess = getattr(_HTTP_LOCAL, "session", None)
    if sess is None:
        sess = requests.Session()
        adapter = HTTPAdapter(pool_connections=16, pool_maxsize=32)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        _HTTP_LOCAL.session = sess
    return sess

AUTH_SECRET_FIELDS = ("token", "api_key", "client_secret", "refresh_token", "password")


def mask_secret_value(val):
    s = str(val or "")
    if not s:
        return ""
    if len(s) <= 8:
        return "****"
    return "****" + s[-4:]


def _is_masked_or_keep(val):
    s = str(val or "").strip()
    return s.startswith("****") or s == "__KEEP__"


def is_metadata_blocked(url):
    """Block cloud instance metadata / link-local SSRF while permitting private LAN hosts."""
    try:
        u = urllib.parse.urlparse(str(url or "").strip())
        if u.scheme not in ("http", "https"):
            return True
        host = (u.hostname or "").strip().lower()
        if not host:
            return True
        if host in ("169.254.169.254", "metadata.google.internal", "169.254.170.2", "metadata.azure.internal"):
            return True
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_link_local:
                return True
        except ValueError:
            try:
                resolved = socket.gethostbyname(host)
                if ipaddress.ip_address(resolved).is_link_local:
                    return True
            except Exception:
                pass
        return False
    except Exception:
        return True


def _cache_key(connector_cfg, auth_cfg):
    cid = str((connector_cfg or {}).get("id") or (connector_cfg or {}).get("name") or "").strip()
    atype = str((auth_cfg or {}).get("type") or "none").strip().lower()
    endpoint = str(
        (auth_cfg or {}).get("token_url")
        or (auth_cfg or {}).get("login_url")
        or (connector_cfg or {}).get("base_url")
        or (connector_cfg or {}).get("url")
        or ""
    ).strip()
    return f"{cid}|{atype}|{endpoint}"


def clear_token_cache(connector_id=None):
    """Invalidate all cached tokens or entries matching a connector_id prefix."""
    with _TOKEN_LOCK:
        if not connector_id:
            _TOKEN_CACHE.clear()
            return
        prefix = f"{connector_id}|"
        for k in [k for k in list(_TOKEN_CACHE.keys()) if k.startswith(prefix) or k == connector_id]:
            _TOKEN_CACHE.pop(k, None)


def get_token_status(connector_cfg):
    """Inspect cached token state (without exposing raw secret) for UI/diagnostics."""
    auth_cfg = resolve_effective_auth(connector_cfg)
    key = _cache_key(connector_cfg, auth_cfg)
    now = time.time()
    with _TOKEN_LOCK:
        entry = dict(_TOKEN_CACHE.get(key) or {})
    if not entry or not entry.get("token"):
        return {"auth_type": auth_cfg.get("type", "none"), "cached": False, "expires_in_sec": 0}
    exp = float(entry.get("expires_at") or 0)
    rem = max(0, int(exp - now)) if exp else 0
    return {
        "auth_type": auth_cfg.get("type", "none"),
        "cached": rem > 0,
        "expires_in_sec": rem,
        "acquired_at": entry.get("acquired_at", 0),
        "token_preview": mask_secret_value(entry.get("token")),
    }


def _extract_json_path(obj, path_str):
    if obj is None or not path_str:
        return None
    cur = obj
    for part in str(path_str).split("."):
        part = part.strip()
        if not part:
            continue
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except Exception:
                return None
        else:
            return None
    return cur if isinstance(cur, (str, int, float)) else None


def normalize_auth_config(raw_auth, existing_auth=None, legacy_auth_type="", legacy_api_key=""):
    """Normalize structured auth config, mapping legacy fields and preserving masked secrets."""
    ex = dict(existing_auth or {}) if isinstance(existing_auth, dict) else {}
    raw = dict(raw_auth or {}) if isinstance(raw_auth, dict) else {}

    if not raw and (legacy_auth_type or legacy_api_key or ex):
        if ex:
            raw = dict(ex)
        else:
            lat = str(legacy_auth_type or "").strip().lower()
            if lat in ("oauth2", "session_rotating", "none", "static_token"):
                raw = {"type": lat}
            elif lat == "jwt_local":
                raw = {"type": "session_rotating", "token_source": "json_path", "token_key": "data.token"}
            elif lat == "extrahop_apikey":
                raw = {"type": "static_token", "placement": "header", "header_name": "Authorization", "header_prefix": "ExtraHop apikey=", "token": legacy_api_key}
            elif lat == "apikey":
                raw = {"type": "static_token", "placement": "header", "header_name": "x-apikey", "header_prefix": "", "token": legacy_api_key}
            elif legacy_api_key:
                raw = {"type": "static_token", "placement": "bearer", "token": legacy_api_key}
            else:
                raw = {"type": "none"}

    atype = str(raw.get("type") or ex.get("type") or "none").strip().lower()
    if atype in ("bearer", "apikey", "api_key", "basic"):
        legacy_mode = atype
        atype = "static_token"
        if "placement" not in raw:
            raw["placement"] = "header" if legacy_mode in ("apikey", "api_key") else ("basic" if legacy_mode == "basic" else "bearer")
            if legacy_mode in ("apikey", "api_key") and not raw.get("header_name"):
                raw["header_name"] = "x-apikey"
    elif atype == "extrahop_apikey":
        atype = "static_token"
        raw.setdefault("placement", "header")
        raw.setdefault("header_name", "Authorization")
        raw.setdefault("header_prefix", "ExtraHop apikey=")
    elif atype not in ("none", "static_token", "oauth2", "session_rotating"):
        atype = "none"

    out = {"type": atype}
    # Copy non-secret fields
    non_secret_defaults = {
        "placement": str(raw.get("placement") or ex.get("placement") or "bearer").strip().lower(),
        "header_name": str(raw.get("header_name") if "header_name" in raw else ex.get("header_name", "X-API-Key")).strip(),
        "header_prefix": str(raw.get("header_prefix") if "header_prefix" in raw else ex.get("header_prefix", "")),
        "query_param_name": str(raw.get("query_param_name") or ex.get("query_param_name") or "api_key").strip(),
        "username": str(raw.get("username") if "username" in raw else ex.get("username", "")).strip(),
        # OAuth2
        "grant_type": str(raw.get("grant_type") or ex.get("grant_type") or "client_credentials").strip().lower(),
        "token_url": str(raw.get("token_url") if "token_url" in raw else ex.get("token_url", "")).strip(),
        "client_id": str(raw.get("client_id") if "client_id" in raw else ex.get("client_id", "")).strip(),
        "scope": str(raw.get("scope") if "scope" in raw else ex.get("scope", "")).strip(),
        "audience": str(raw.get("audience") if "audience" in raw else ex.get("audience", "")).strip(),
        "token_placement": str(raw.get("token_placement") or ex.get("token_placement") or "bearer").strip().lower(),
        "refresh_buffer_sec": max(5, int(raw.get("refresh_buffer_sec") if raw.get("refresh_buffer_sec") is not None else ex.get("refresh_buffer_sec", 60))),
        # Session / Rotating
        "login_url": str(raw.get("login_url") if "login_url" in raw else ex.get("login_url", "")).strip(),
        "login_method": str(raw.get("login_method") or ex.get("login_method") or "POST").strip().upper(),
        "login_auth_mode": str(raw.get("login_auth_mode") or ex.get("login_auth_mode") or "json_body").strip().lower(),
        "login_body_template": str(raw.get("login_body_template") if "login_body_template" in raw else ex.get("login_body_template", "")),
        "token_source": str(raw.get("token_source") or ex.get("token_source") or "json_path").strip().lower(),
        "token_key": str(raw.get("token_key") if "token_key" in raw else ex.get("token_key", "data.token")).strip(),
        "inject_as": str(raw.get("inject_as") or ex.get("inject_as") or "bearer").strip().lower(),
        "inject_name": str(raw.get("inject_name") if "inject_name" in raw else ex.get("inject_name", "X-Session-Token")).strip(),
        "ttl_seconds": max(15, int(raw.get("ttl_seconds") if raw.get("ttl_seconds") is not None else ex.get("ttl_seconds", 300))),
        "verify_tls": bool(raw.get("verify_tls") if "verify_tls" in raw else ex.get("verify_tls", True)),
        "retry_on_403": bool(raw.get("retry_on_403") if "retry_on_403" in raw else ex.get("retry_on_403", False)),
    }
    out.update(non_secret_defaults)

    for sf in AUTH_SECRET_FIELDS:
        if sf in raw:
            sv = str(raw.get(sf) or "").strip()
            if _is_masked_or_keep(sv):
                out[sf] = str(ex.get(sf) or "").strip()
            else:
                out[sf] = sv
        else:
            out[sf] = str(ex.get(sf) or "").strip()

    # Sync legacy_api_key if static token not set yet
    if atype == "static_token" and not out.get("token") and legacy_api_key and not _is_masked_or_keep(legacy_api_key):
        out["token"] = str(legacy_api_key).strip()
    if atype == "static_token" and not out.get("token") and out.get("api_key"):
        out["token"] = out["api_key"]

    return out


def mask_auth_config(auth_cfg):
    """Return a copy of auth_cfg with secret fields masked and `<field>_set` booleans populated."""
    if not isinstance(auth_cfg, dict):
        return {"type": "none"}
    safe = dict(auth_cfg)
    for sf in AUTH_SECRET_FIELDS:
        val = str(safe.get(sf) or "")
        safe[f"{sf}_set"] = bool(val)
        safe[sf] = mask_secret_value(val)
    return safe


def resolve_effective_auth(connector_cfg):
    """Build normalized effective auth dict from a seam, MCP server, or containment connector."""
    cfg = connector_cfg or {}
    if isinstance(cfg.get("auth"), dict) and cfg["auth"].get("type"):
        return normalize_auth_config(cfg["auth"], legacy_api_key=cfg.get("api_key") or cfg.get("auth_token") or "")
    tok = cfg.get("api_key") or cfg.get("auth_token") or ""
    atype = cfg.get("auth_type") or ("extrahop_apikey" if cfg.get("protocol") == "extrahop_api" else ("bearer" if tok else "none"))
    return normalize_auth_config({}, legacy_auth_type=atype, legacy_api_key=tok)


def _acquire_oauth2_token(connector_cfg, auth_cfg, timeout=10, force_refresh=False):
    key = _cache_key(connector_cfg, auth_cfg)
    now = time.time()
    buf = int(auth_cfg.get("refresh_buffer_sec") or 60)
    with _TOKEN_LOCK:
        cached = _TOKEN_CACHE.get(key)
        if not force_refresh and cached and cached.get("token") and float(cached.get("expires_at") or 0) - buf > now:
            rem = max(0, int(float(cached["expires_at"]) - now))
            return cached["token"], {"token_cached": True, "refreshed": False, "expires_in_sec": rem}

    token_url = str(auth_cfg.get("token_url") or "").strip()
    if not token_url or is_metadata_blocked(token_url):
        raise RuntimeError("Valid non-metadata OAuth 2.0 token_url is required")

    grant_type = str(auth_cfg.get("grant_type") or "client_credentials").strip().lower()
    if grant_type not in ("client_credentials", "refresh_token"):
        grant_type = "client_credentials"

    form = {"grant_type": grant_type}
    if auth_cfg.get("client_id"):
        form["client_id"] = auth_cfg["client_id"]
    if auth_cfg.get("client_secret"):
        form["client_secret"] = auth_cfg["client_secret"]
    if auth_cfg.get("scope"):
        form["scope"] = auth_cfg["scope"]
    if auth_cfg.get("audience"):
        form["audience"] = auth_cfg["audience"]

    if grant_type == "refresh_token":
        with _TOKEN_LOCK:
            rotated_rt = (_TOKEN_CACHE.get(key) or {}).get("refresh_token")
        rt = rotated_rt or auth_cfg.get("refresh_token") or ""
        if not rt:
            raise RuntimeError("OAuth 2.0 refresh_token grant selected but refresh_token is empty")
        form["refresh_token"] = rt

    verify_tls = bool(auth_cfg.get("verify_tls", connector_cfg.get("verify_tls", True)))
    r = _get_http_session().post(
        token_url,
        data=form,
        headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
        verify=verify_tls,
        timeout=timeout,
    )
    if r.status_code >= 400:
        raise RuntimeError(f"OAuth2 token request failed HTTP {r.status_code}: {r.text[:240]}")
    try:
        body = r.json()
    except Exception:
        raise RuntimeError(f"OAuth2 token endpoint returned non-JSON response: {r.text[:200]}")

    access_token = str(body.get("access_token") or body.get("id_token") or "").strip()
    if not access_token:
        raise RuntimeError("OAuth2 response missing access_token")
    expires_in = max(30, int(body.get("expires_in") or 3600))
    new_refresh = str(body.get("refresh_token") or "").strip()
    expires_at = time.time() + expires_in
    with _TOKEN_LOCK:
        _TOKEN_CACHE[key] = {
            "token": access_token,
            "refresh_token": new_refresh or auth_cfg.get("refresh_token") or "",
            "expires_at": expires_at,
            "acquired_at": int(time.time()),
        }
    return access_token, {"token_cached": False, "refreshed": True, "expires_in_sec": expires_in}


def _acquire_session_rotating_token(connector_cfg, auth_cfg, timeout=10, force_refresh=False):
    key = _cache_key(connector_cfg, auth_cfg)
    now = time.time()
    ttl = max(15, int(auth_cfg.get("ttl_seconds") or 300))
    buf = min(ttl // 2, int(auth_cfg.get("refresh_buffer_sec") or 30))

    with _TOKEN_LOCK:
        cached = _TOKEN_CACHE.get(key)
        if not force_refresh and cached and cached.get("token") and float(cached.get("expires_at") or 0) - buf > now:
            rem = max(0, int(float(cached["expires_at"]) - now))
            return cached["token"], {"token_cached": True, "refreshed": False, "expires_in_sec": rem}

    login_url = str(auth_cfg.get("login_url") or "").strip()
    if not login_url:
        base = str(connector_cfg.get("base_url") or connector_cfg.get("url") or "").strip().rstrip("/")
        if base:
            login_url = f"{base}/security/user/authenticate"
    if not login_url or is_metadata_blocked(login_url):
        raise RuntimeError("Valid non-metadata session login_url is required")

    method = str(auth_cfg.get("login_method") or "POST").strip().upper()
    mode = str(auth_cfg.get("login_auth_mode") or "json_body").strip().lower()
    user = str(auth_cfg.get("username") or "").strip()
    pw = str(auth_cfg.get("password") or "").strip()
    api_key = str(auth_cfg.get("api_key") or auth_cfg.get("token") or "").strip()
    tpl = str(auth_cfg.get("login_body_template") or "").strip()
    verify_tls = bool(auth_cfg.get("verify_tls", connector_cfg.get("verify_tls", True)))

    req_kw = {"headers": {"Accept": "application/json"}, "verify": verify_tls, "timeout": timeout}
    if mode == "basic":
        req_kw["auth"] = (user, pw)
    elif mode == "header_key":
        req_kw["headers"][auth_cfg.get("header_name") or "X-API-Key"] = api_key or pw
    elif mode == "form_body":
        req_kw["data"] = {"username": user, "password": pw}
    else:
        if tpl:
            rendered = tpl.replace("{{username}}", user).replace("{{password}}", pw).replace("{{api_key}}", api_key)
            try:
                req_kw["json"] = json.loads(rendered)
            except Exception:
                req_kw["data"] = rendered
                req_kw["headers"]["Content-Type"] = "application/json"
        else:
            body_obj = {}
            if user:
                body_obj["username"] = user
            if pw:
                body_obj["password"] = pw
            if api_key and not pw:
                body_obj["api_key"] = api_key
            req_kw["json"] = body_obj

    r = _get_http_session().request(method, login_url, **req_kw)
    if r.status_code >= 400:
        raise RuntimeError(f"Session token login failed HTTP {r.status_code}: {r.text[:240]}")

    tok_src = str(auth_cfg.get("token_source") or "json_path").strip().lower()
    tok_key = str(auth_cfg.get("token_key") or "access_token").strip()
    token_val = ""
    body_json = {}
    try:
        body_json = r.json()
    except Exception:
        body_json = {}

    if tok_src == "header":
        token_val = str(r.headers.get(tok_key) or "").strip()
    elif tok_src == "cookie":
        token_val = str(r.cookies.get(tok_key) or "").strip()
    else:
        found = _extract_json_path(body_json, tok_key)
        if found is None:
            for fallback_path in ("access_token", "token", "data.token", "session_token", "jwt", "result.token"):
                found = _extract_json_path(body_json, fallback_path)
                if found is not None:
                    break
        token_val = str(found or "").strip()

    if not token_val:
        raise RuntimeError(f"Could not extract session token using {tok_src}:{tok_key}")

    resp_ttl = _extract_json_path(body_json, "expires_in") if isinstance(body_json, dict) else None
    eff_ttl = max(15, int(resp_ttl)) if resp_ttl else ttl
    expires_at = time.time() + eff_ttl
    with _TOKEN_LOCK:
        _TOKEN_CACHE[key] = {
            "token": token_val,
            "expires_at": expires_at,
            "acquired_at": int(time.time()),
        }
    return token_val, {"token_cached": False, "refreshed": True, "expires_in_sec": eff_ttl}


def _apply_auth(connector_cfg, auth_cfg, req_headers, req_params, req_cookies, timeout=10, force_refresh=False):
    atype = str(auth_cfg.get("type") or "none").strip().lower()
    meta = {"auth_type": atype, "token_cached": False, "refreshed": False, "retried_401": False, "expires_in_sec": 0}
    req_auth_tuple = None

    if atype == "none":
        return req_auth_tuple, meta

    if atype == "static_token":
        placement = str(auth_cfg.get("placement") or "bearer").strip().lower()
        tok = str(auth_cfg.get("token") or auth_cfg.get("api_key") or "").strip()
        if placement == "basic":
            req_auth_tuple = (str(auth_cfg.get("username") or ""), str(auth_cfg.get("password") or tok))
        elif placement == "query":
            if tok:
                req_params[str(auth_cfg.get("query_param_name") or "api_key")] = tok
        elif placement == "header":
            if tok:
                hname = str(auth_cfg.get("header_name") or "X-API-Key").strip()
                prefix = str(auth_cfg.get("header_prefix") or "")
                req_headers[hname] = f"{prefix}{tok}" if prefix else tok
        else:  # bearer
            if tok:
                req_headers["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
        return req_auth_tuple, meta

    if atype == "oauth2":
        tok, tmeta = _acquire_oauth2_token(connector_cfg, auth_cfg, timeout=timeout, force_refresh=force_refresh)
        meta.update(tmeta)
        placement = str(auth_cfg.get("token_placement") or "bearer").strip().lower()
        if placement == "header" and auth_cfg.get("header_name"):
            prefix = str(auth_cfg.get("header_prefix") or "")
            req_headers[str(auth_cfg["header_name"])] = f"{prefix}{tok}" if prefix else tok
        else:
            req_headers["Authorization"] = f"Bearer {tok}"
        return req_auth_tuple, meta

    if atype == "session_rotating":
        tok, tmeta = _acquire_session_rotating_token(connector_cfg, auth_cfg, timeout=timeout, force_refresh=force_refresh)
        meta.update(tmeta)
        inject_as = str(auth_cfg.get("inject_as") or "bearer").strip().lower()
        inject_name = str(auth_cfg.get("inject_name") or "X-Session-Token").strip()
        if inject_as == "cookie":
            req_cookies[inject_name] = tok
        elif inject_as == "header":
            prefix = str(auth_cfg.get("header_prefix") or "")
            req_headers[inject_name] = f"{prefix}{tok}" if prefix else tok
        else:
            req_headers["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
        return req_auth_tuple, meta

    return req_auth_tuple, meta


def authenticated_request(
    method,
    url,
    connector_cfg,
    *,
    headers=None,
    params=None,
    json_body=None,
    data=None,
    timeout=8,
    verify=None,
    retry_on_401=True,
):
    """Execute an HTTP request using connector_cfg's dynamic auth layer with automatic 401 refresh+retry."""
    if is_metadata_blocked(url):
        raise RuntimeError("Target URL is invalid or blocked (metadata/link-local SSRF policy)")

    cfg = connector_cfg or {}
    auth_cfg = resolve_effective_auth(cfg)
    eff_verify = bool(verify if verify is not None else auth_cfg.get("verify_tls", cfg.get("verify_tls", True)))

    def _run_once(force_refresh=False):
        h = dict(headers or {})
        p = dict(params or {})
        c = {}
        auth_tup, meta = _apply_auth(cfg, auth_cfg, h, p, c, timeout=min(10, timeout), force_refresh=force_refresh)
        kwargs = {
            "headers": h,
            "params": p or None,
            "cookies": c or None,
            "auth": auth_tup,
            "timeout": timeout,
            "verify": eff_verify,
        }
        if json_body is not None:
            kwargs["json"] = json_body
        if data is not None:
            kwargs["data"] = data
        resp = _get_http_session().request(str(method or "GET").upper(), url, **kwargs)
        return resp, meta

    resp, meta = _run_once(force_refresh=False)
    retry_codes = {401, 403} if auth_cfg.get("retry_on_403") else {401}
    if retry_on_401 and resp.status_code in retry_codes and meta["auth_type"] in ("oauth2", "session_rotating"):
        clear_token_cache(_cache_key(cfg, auth_cfg))
        resp, meta = _run_once(force_refresh=True)
        meta["retried_401"] = True
    return resp, meta


def test_auth_flow(connector_cfg, timeout=8):
    """Validate token/credential acquisition for a connector without altering target resources."""
    t0 = time.time()
    cfg = connector_cfg or {}
    auth_cfg = resolve_effective_auth(cfg)
    atype = auth_cfg.get("type", "none")
    try:
        if atype == "none":
            return {"ok": True, "auth_type": "none", "latency_ms": 0, "summary": "No authentication configured (open/anonymous)", "token_preview": ""}
        if atype == "static_token":
            placement = auth_cfg.get("placement", "bearer")
            has_cred = bool(auth_cfg.get("token") or auth_cfg.get("api_key") or (placement == "basic" and auth_cfg.get("username")))
            if not has_cred:
                return {"ok": False, "auth_type": "static_token", "latency_ms": 0, "error": "Static token / credential is empty"}
            return {
                "ok": True,
                "auth_type": f"static_token ({placement})",
                "latency_ms": int((time.time() - t0) * 1000),
                "token_preview": mask_secret_value(auth_cfg.get("token") or auth_cfg.get("password")),
                "summary": f"Static credential ready ({placement})",
            }
        h, p, c = {}, {}, {}
        clear_token_cache(_cache_key(cfg, auth_cfg))
        _, meta = _apply_auth(cfg, auth_cfg, h, p, c, timeout=timeout, force_refresh=True)
        st = get_token_status(cfg)
        return {
            "ok": True,
            "auth_type": atype,
            "latency_ms": int((time.time() - t0) * 1000),
            "expires_in_sec": meta.get("expires_in_sec", 0),
            "token_preview": st.get("token_preview", "****"),
            "summary": f"{atype.upper()} token acquired (expires in {meta.get('expires_in_sec', 0)}s)",
        }
    except Exception as e:
        return {"ok": False, "auth_type": atype, "latency_ms": int((time.time() - t0) * 1000), "error": str(e)}
