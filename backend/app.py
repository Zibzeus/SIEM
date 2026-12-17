#!/usr/bin/env python3
"""RastroSOC & Agentic SOC Backend: ClickHouse Search, MCP, 2-Stage Harness, HITL, FinOps & Audit."""
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import wraps

import requests
from requests.adapters import HTTPAdapter
from flask import Flask, Response, jsonify, redirect, render_template, request
from agent_studio import (
    DEFAULT_AGENTS,
    DEFAULT_POLICY_RULES,
    INDUSTRY_PRESETS,
    SKILL_TEMPLATES,
    evaluate_tenant_compliance,
    resolve_tenant_governance,
    run_custom_agent,
    run_tiered_orchestration,
)
import rag_web_engine
from correlation_engine import (
    DEFAULT_CORRELATION_RULES,
    build_wib_timeline,
    run_retrospection,
    utc_str_to_wib,
)
from edr_ioa import (
    DEFAULT_IOA_RULES,
    build_falcon_attack_graph,
    build_installer_instructions,
    get_sensor_telemetry,
    list_edr_agents,
    scan_behavioral_ioas,
    search_process_telemetry,
    _load_rust_agents_map,
)
import ai_models
import cloud_connectors
import connector_auth
import exposure_engine
import playbooks_engine
import pqc_engine
import rastro_auth
from mitre_seams import build_mitre_matrix, pull_from_seams, pull_single_seam, resolve_time_interval
from reports_engine import (
    evaluate_compliance_posture,
    md_to_html,
    render_case_html_report,
    render_executive_html_report,
    render_unified_html_report,
)
from rtr_engine import (
    DEFAULT_RTR_SCRIPTS,
    _enqueue_and_wait_rust_agent,
    build_rtr_deploy_snippet,
    close_rtr_session,
    create_rtr_session,
    execute_rtr_command,
    list_all_rtr_scripts,
    list_rtr_history,
    list_rtr_sessions,
    probe_sensor_rtr,
    record_rtr_callback,
    request_rtr_approval,
    decide_rtr_approval,
    list_rtr_approvals,
    sync_rtr_core_to_shared,
)
from soc_platform import (
    DEFAULT_CONNECTORS,
    DEFAULT_RBAC,
    DEFAULT_TENANTS,
    add_iocs,
    attach_detections_to_case,
    build_attack_graph,
    check_sensor_heartbeats,
    compute_entity_risk_scores,
    create_case_from_incident,
    delete_case,
    delete_ioc,
    detach_evidence_from_case,
    execute_live_containment,
    get_case,
    has_permission,
    list_cases,
    list_iocs,
    parse_ioc_payload,
    parse_sigma_yaml,
    preview_correlation_rule,
    resolve_user_rbac,
    run_ioc_sweep,
    send_telegram_hitl_card,
    update_case,
    upsert_case,
)
import reporting_artifacts
import soc_workflows

_WF_TABLES_READY = False


def _ensure_workflow_tables():
    global _WF_TABLES_READY
    if not _WF_TABLES_READY:
        soc_workflows.ensure_workflow_tables(ch_query)
        _WF_TABLES_READY = True

CONFIG_PATH = "/etc/rastrosoc/config.json"
SKILLS_DIR = "/opt/rastrosoc/skills"
AUDIT_LOCK = "/var/lib/rastrosoc/audit.lock"
CH_URL = "http://127.0.0.1:8123/"
INGESTOR_METRICS_URL = os.environ.get("RASTRO_INGESTOR_METRICS_URL", "http://127.0.0.1:9108/metrics")
SYSTEM_SERVICE_USERS = {"kibanaserver", "kibanaro", "logstash", "readall", "snapshotrestore", "anomalyadmin"}
PROTECTED_USERS = SYSTEM_SERVICE_USERS | {"admin"}
VALID_RBAC_ROLES = {"containment_approver", "tier1_analyst", "executive_readonly"}
_AUTH_INITIALIZED = False


def _ensure_native_auth(cfg=None):
    global _AUTH_INITIALIZED
    if not _AUTH_INITIALIZED or not os.path.exists(rastro_auth.AUTH_DB_PATH):
        rastro_auth.ensure_auth_db(cfg or load_config(), os.environ.get("RASTRO_ADMIN_PASSWORD", ""))
        _AUTH_INITIALIZED = True


def _validate_password_strength(pw):
    return rastro_auth.validate_password_strength(pw)


def _parse_tenants_list(val, role="tier1_analyst"):
    return rastro_auth._parse_tenants(val, role)

_TPL_DIR = "/opt/rastrosoc/templates" if os.path.isdir("/opt/rastrosoc/templates") else os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
app = Flask(__name__, template_folder=_TPL_DIR)

_DEDUP_CACHE = {}
_DEDUP_CACHE_LOCK = threading.Lock()

DEFAULT_CONFIG = {
    "branding": {"product_name": "RastroSOC"},
    "internal_hook_token": "",
    "mcp_api_token": "",
    "ai": {
        "enabled": False,
        "provider_type": "openai_compatible",
        "base_url": "https://api.openai.com/v1",
        "api_key": "",
        "model": "gpt-4o-mini",
        "temperature": 0.2,
        "language": "id",
        "auto_triage_enabled": True,
        "auto_triage_min_level": 5,
        "dedup_ttl_seconds": 900,
        "system_prompt": (
            "You are Rastro AI Advisor, a senior Tier-3 SOC analyst inside RastroSOC. "
            "Analyze telemetry from Network NDR (ExtraHop Reveal(x)) and Endpoint sensors, "
            "cite exact alert IDs, timestamps, and IPs/MACs, map MITRE ATT&CK techniques, and provide concrete remediation."
        ),
    },
    "portfolio": {
        "triage": {
            "base_url": "",
            "api_key": "",
            "model": "",
            "max_tokens": 320,
            "input_per_1m": 0.15,
            "cached_per_1m": 0.0375,
            "output_per_1m": 0.60,
        },
        "investigation": {
            "base_url": "",
            "api_key": "",
            "model": "",
            "max_tokens": 1200,
            "max_tool_steps": 5,
            "input_per_1m": 3.0,
            "cached_per_1m": 0.30,
            "output_per_1m": 15.0,
        },
        "local_private": {
            "enabled": False,
            "base_url": "http://127.0.0.1:11434/v1",
            "api_key": "",
            "model": "llama3.1",
            "route_sensitive_to_local": True,
        },
        "frontier": {
            "base_url": "",
            "api_key": "",
            "model": "",
            "max_tokens": 2000,
            "input_per_1m": 5.0,
            "cached_per_1m": 0.50,
            "output_per_1m": 25.0,
        },
    },
    "ai_model_catalog": {},
    "mcp_servers": [],
    "web_intel": {
        "enabled": True,
        "mode": "auto",
        "provider": "builtin",
        "api_key": "",
        "searxng_url": "",
        "allowed_domains": [],
        "blocked_domains": [],
    },
    "finops": {
        "daily_budget_usd": 5.0,
        "daily_token_limit": 500000,
        "warn_pct": 80,
        "on_budget_exceeded": "fallback_local_or_pause",
        "max_log_chars": 800,
    },
    "policy": {
        "phase_mode": "phase2_pilot",
        "safe_stop": False,
        "response_execution_mode": "live",
        "auto_approve_tier1_in_phase3": False,
        "tier2_approval_ttl_minutes": 30,
        "max_containment_per_hour": 3,
        "protected_assets": ["10.100.31.111", "10.100.31.101", "127.0.0.1", "10.100.31.1"],
        "response_webhook_url": "",
        "rules": DEFAULT_POLICY_RULES,
    },
    "threat_intel": {
        "enabled": False,
        "virustotal_api_key": "",
        "abuseipdb_api_key": "",
        "otx_api_key": "",
    },
    "notifications": {
        "enabled": False,
        "min_level": 10,
        "telegram_bot_token": "",
        "telegram_chat_id": "",
        "slack_webhook_url": "",
        "teams_webhook_url": "",
        "generic_webhook_url": "",
    },
    "seams": [
        {
            "id": "ndr-extrahop",
            "category": "NDR",
            "name": "ExtraHop Reveal(x)",
            "ip": "10.100.31.101",
            "base_url": "https://10.100.31.101",
            "protocol": "extrahop_api",
            "auth_type": "apikey",
            "api_key": "",
            "query_path": "/api/v1/devices/search",
            "enabled": True,
            "notes": "NDR sensor (CEF syslog + on-demand REST API pull)",
        },
        {
            "id": "edr-rastro",
            "category": "EDR",
            "name": "Rastro Endpoint Sensor Engine",
            "ip": "10.100.31.111",
            "base_url": "https://127.0.0.1:55000",
            "protocol": "endpoint_api",
            "auth_type": "jwt_local",
            "api_key": "",
            "query_path": "/agents",
            "enabled": True,
            "notes": "Live endpoint agent telemetry and RTR command context",
        },
        {
            "id": "edr-external",
            "category": "EDR",
            "name": "External EDR (CrowdStrike / SentinelOne)",
            "ip": "",
            "base_url": "",
            "protocol": "rest_api",
            "auth_type": "bearer",
            "api_key": "",
            "query_path": "/api/v1/hosts?ip={indicator}",
            "enabled": False,
            "notes": "Configure EDR REST API or MCP URL for on-demand endpoint pull",
        },
        {
            "id": "identity-idp",
            "category": "Identity",
            "name": "Identity Provider (AD / Entra / Okta)",
            "ip": "",
            "base_url": "",
            "protocol": "rest_api",
            "auth_type": "bearer",
            "api_key": "",
            "query_path": "/api/v1/users?q={indicator}",
            "enabled": False,
            "notes": "On-demand user & sign-in context pull",
        },
        {
            "id": "cdr-cloud",
            "category": "CDR",
            "name": "Cloud CDR (AWS / Azure / GCP)",
            "ip": "",
            "base_url": "",
            "protocol": "rest_api",
            "auth_type": "bearer",
            "api_key": "",
            "query_path": "/api/v1/findings?q={indicator}",
            "enabled": False,
            "notes": "On-demand cloud workload & IAM context pull",
        },
        {
            "id": "ti-multifeed",
            "category": "Threat Intel",
            "name": "Multi-Feed TI (VT / AbuseIPDB / OTX)",
            "ip": "on-demand",
            "base_url": "builtin",
            "protocol": "ti_builtin",
            "auth_type": "builtin",
            "api_key": "",
            "query_path": "",
            "enabled": True,
            "notes": "Queried on-demand with 24h ClickHouse cache",
        },
    ],
    "correlation_rules": DEFAULT_CORRELATION_RULES,
    "automation": {
        "auto_retrospect_enabled": True,
        "retrospect_interval_minutes": 15,
        "heartbeat_interval_minutes": 5,
        "silence_threshold_minutes": 30,
        "daily_digest_enabled": False,
        "daily_digest_hour_wib": 8,
        "telegram_interactive_hitl": True,
    },
    "response_connectors": DEFAULT_CONNECTORS,
    "tenants": DEFAULT_TENANTS,
    "rbac": DEFAULT_RBAC,
    "ioa_rules": DEFAULT_IOA_RULES,
    "agents": DEFAULT_AGENTS,
    "tenant_policies": {},
}

_ENDPOINT_JWT_CACHE = {"token": "", "exp": 0}


def deep_merge(base, over):
    out = json.loads(json.dumps(base))
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config():
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    changed = False
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r") as f:
                disk = json.load(f)
            cfg = deep_merge(cfg, disk)
        except Exception:
            pass
    if not cfg.get("internal_hook_token"):
        cfg["internal_hook_token"] = secrets.token_hex(24)
        changed = True
    if not cfg.get("mcp_api_token"):
        cfg["mcp_api_token"] = secrets.token_hex(24)
        changed = True
    if not cfg.get("rtr_callback_token"):
        cfg["rtr_callback_token"] = secrets.token_hex(24)
        changed = True
    if "rtr_scripts" not in cfg:
        cfg["rtr_scripts"] = []
        changed = True
    def_by_id = {a["id"]: a for a in DEFAULT_AGENTS}
    cur_agents = list(cfg.get("agents") or [])
    if not cur_agents:
        cfg["agents"] = json.loads(json.dumps(DEFAULT_AGENTS))
    else:
        existing_ids = {a.get("id") for a in cur_agents if isinstance(a, dict)}
        needs_upgrade = any("allowed_mcp_servers" not in a or "agent_tier" not in a for a in cur_agents if isinstance(a, dict))
        upgraded = []
        for a in cur_agents:
            if not isinstance(a, dict):
                continue
            d_match = def_by_id.get(a.get("id"))
            if d_match:
                merged_a = {**d_match, **a}
                if "allowed_mcp_servers" not in a:
                    merged_a["allowed_mcp_servers"] = list(d_match["allowed_mcp_servers"])
                if "agent_tier" not in a:
                    merged_a["agent_tier"] = d_match["agent_tier"]
                upgraded.append(merged_a)
            else:
                upgraded.append({"agent_tier": "L2", "allowed_mcp_servers": ["siem", "ndr", "edr", "itdr", "exposure"], "allow_rag": True, "allow_web_search": True, **a})
        if needs_upgrade:
            for d_ag in DEFAULT_AGENTS:
                if d_ag["id"] not in existing_ids:
                    upgraded.append(json.loads(json.dumps(d_ag)))
            changed = True
        cfg["agents"] = upgraded
    if changed:
        try:
            save_config(cfg)
        except PermissionError:
            pass
    return cfg


def save_config(cfg):
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=2)
    os.chmod(tmp, 0o640)
    os.replace(tmp, CONFIG_PATH)


def mask_secret(val):
    if not val:
        return ""
    if len(val) <= 8:
        return "****"
    return "****" + val[-4:]


def utc_now_ms():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


_CH_LOCAL = threading.local()
_FAST_CACHE = {}
_FAST_CACHE_LOCK = threading.Lock()


def _get_ch_session():
    sess = getattr(_CH_LOCAL, "session", None)
    if sess is None:
        sess = requests.Session()
        adapter = HTTPAdapter(pool_connections=16, pool_maxsize=32)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        _CH_LOCAL.session = sess
    return sess


def _cache_get(key, ttl_sec):
    now = time.time()
    with _FAST_CACHE_LOCK:
        entry = _FAST_CACHE.get(key)
        if entry and (now - entry[0]) < ttl_sec:
            return entry[1]
    return None


def _cache_set(key, val):
    now = time.time()
    with _FAST_CACHE_LOCK:
        _FAST_CACHE[key] = (now, val)
        if len(_FAST_CACHE) > 256:
            expired = [k for k, (ts, _) in _FAST_CACHE.items() if now - ts > 60]
            for k in expired:
                _FAST_CACHE.pop(k, None)
            while len(_FAST_CACHE) > 256:
                _FAST_CACHE.pop(next(iter(_FAST_CACHE)), None)
    return val


def _cache_invalidate(prefix=""):
    with _FAST_CACHE_LOCK:
        if not prefix:
            _FAST_CACHE.clear()
        else:
            for k in [k for k in _FAST_CACHE if k.startswith(prefix)]:
                _FAST_CACHE.pop(k, None)


def ch_query(sql, params=None, fmt="JSON"):
    q = f"{sql} FORMAT {fmt}" if fmt else sql
    req_params = {"query": q}
    if params:
        for k, v in params.items():
            req_params[f"param_{k}"] = str(v)
    r = _get_ch_session().post(CH_URL, params=req_params, timeout=15)
    if r.status_code != 200:
        raise RuntimeError(f"ClickHouse error {r.status_code}: {r.text[:300]}")
    if fmt == "JSON":
        return r.json()
    return r.text


def ch_insert(table, rows):
    if not rows:
        return
    payload = "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n"
    r = _get_ch_session().post(
        CH_URL,
        params={"query": f"INSERT INTO {table} FORMAT JSONEachRow"},
        data=payload.encode("utf-8"),
        timeout=15,
    )
    if r.status_code != 200:
        raise RuntimeError(f"ClickHouse insert error {r.status_code}: {r.text[:300]}")


# ------------------------------------------------------------------ Audit Ledger
def compute_audit_hash(prev_hash, ts, event_type, actor, agent_name, action, target, policy_decision, prompt_hash, evidence_refs, details_json):
    raw = "|".join([
        str(prev_hash), str(ts), str(event_type), str(actor), str(agent_name),
        str(action), str(target), str(policy_decision), str(prompt_hash),
        str(evidence_refs), str(details_json),
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def append_audit(event_type, actor, agent_name, action, target="", policy_decision="ALLOW", prompt_hash="", evidence_refs="", details=None):
    os.makedirs(os.path.dirname(AUDIT_LOCK), exist_ok=True)
    details_json = json.dumps(details or {}, ensure_ascii=False, sort_keys=True)
    ts = utc_now_ms()
    with open(AUDIT_LOCK, "w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        try:
            res = ch_query("SELECT coalesce(max(seq), 0) AS mseq, argMax(entry_hash, seq) AS lhash FROM rastrosoc.audit_ledger")
            row = (res.get("data") or [{}])[0]
            seq = int(row.get("mseq") or 0) + 1
            prev_hash = str(row.get("lhash") or ("0" * 64))
            entry_hash = compute_audit_hash(
                prev_hash, ts, event_type, actor, agent_name, action, target,
                policy_decision, prompt_hash, evidence_refs, details_json,
            )
            ch_insert("rastrosoc.audit_ledger", [{
                "ts": ts,
                "seq": seq,
                "event_type": str(event_type),
                "actor": str(actor),
                "agent_name": str(agent_name),
                "action": str(action),
                "target": str(target),
                "policy_decision": str(policy_decision),
                "prompt_hash": str(prompt_hash),
                "evidence_refs": str(evidence_refs),
                "details_json": details_json,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }])
            return entry_hash
        finally:
            fcntl.flock(lf, fcntl.LOCK_UN)


# ------------------------------------------------------------------ Native Auth & TOTP 2FA
def verify_user_request():
    _ensure_native_auth()
    cookie = request.cookies.get("rastro_session")
    if cookie:
        uname = rastro_auth.validate_session(cookie)
        if uname:
            return uname

    auth_hdr = request.headers.get("Authorization")
    if auth_hdr and auth_hdr.lower().startswith("basic "):
        import base64
        try:
            raw = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8", errors="replace")
            if ":" in raw:
                u, p = raw.split(":", 1)
                uname = rastro_auth.authenticate_basic(u.strip(), p)
                if uname:
                    return uname
        except Exception:
            pass
    return None


def verify_mcp_or_user():
    auth_hdr = request.headers.get("Authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        tok = auth_hdr[7:].strip()
        cfg = load_config()
        if tok and secrets.compare_digest(tok, cfg.get("mcp_api_token", "")):
            return "mcp-client"
    return verify_user_request()


def require_auth(is_api=True):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = verify_user_request()
            if not user:
                if is_api:
                    return jsonify({"error": "Unauthorized"}), 401
                return redirect("/rastro/login")
            request.rastro_user = user
            return fn(*args, **kwargs)
        return wrapper
    return decorator


@app.route("/rastro-api/auth/login", methods=["POST"])
@app.route("/auth/login", methods=["POST"])
def native_login_endpoint():
    cfg = load_config()
    _ensure_native_auth(cfg)
    body = request.get_json(silent=True) or {}
    uname = str(body.get("username") or "").strip()
    pw = str(body.get("password") or "")
    totp_in = str(body.get("totp_code") or "").strip()
    ip = (request.headers.get("X-Real-IP") or request.remote_addr or "unknown").split(",")[0].strip()
    rl_key = f"{ip}:{uname.lower()}"

    allowed, wait_sec = rastro_auth.check_rate_limit(rl_key)
    if not allowed:
        return jsonify({"ok": False, "error": f"Terlalu banyak percobaan login gagal. Coba lagi dalam {wait_sec} detik."}), 429

    u = rastro_auth.get_user(uname, include_secrets=True)
    if not u or not rastro_auth.verify_password(pw, u.get("pw_hash", "")):
        fails, lock_s = rastro_auth.record_login_fail(rl_key)
        append_audit("auth_login", uname or "unknown", "human", "login_failed", target=ip, policy_decision="DENY", details={"fails": fails})
        msg = f"Akun terkunci sementara {lock_s}s." if lock_s else "Username atau password salah."
        return jsonify({"ok": False, "error": msg}), 401

    if u.get("totp_enabled") and u.get("totp_secret"):
        if not totp_in:
            return jsonify({"ok": False, "mfa_required": True, "username": u["username"]}), 200
        if not rastro_auth.verify_totp(u["totp_secret"], totp_in, window=1):
            rastro_auth.record_login_fail(rl_key)
            append_audit("auth_login", u["username"], "human", "mfa_failed", target=ip, policy_decision="DENY")
            return jsonify({"ok": False, "mfa_required": True, "error": "Kode TOTP 6-digit salah atau kadaluwarsa."}), 401

    rastro_auth.clear_login_fail(rl_key)
    tok = rastro_auth.create_session(u["username"], ip=ip, ua=request.headers.get("User-Agent", ""))
    append_audit("auth_login", u["username"], "human", "login_success", target=ip, policy_decision="ALLOW", details={"totp": bool(u.get("totp_enabled"))})
    resp = jsonify({
        "ok": True,
        "username": u["username"],
        "role": u["role"],
        "tenants": u["tenants"],
        "totp_enabled": bool(u.get("totp_enabled")),
    })
    is_https = request.is_secure or (request.headers.get("X-Forwarded-Proto", "").lower() == "https")
    resp.set_cookie("rastro_session", tok, max_age=86400, httponly=True, samesite="Lax", secure=is_https, path="/")
    return resp


@app.route("/rastro-api/auth/logout", methods=["POST"])
@app.route("/api/v1/auth/logout", methods=["POST"])
def native_logout_endpoint():
    cookie = request.cookies.get("rastro_session")
    if cookie:
        rastro_auth.revoke_session(cookie)
    resp = jsonify({"ok": True})
    resp.delete_cookie("rastro_session", path="/")
    return resp


@app.route("/rastro-api/auth/me")
@require_auth(is_api=True)
def auth_me_endpoint():
    cfg = load_config()
    u = rastro_auth.get_user(request.rastro_user)
    if not u:
        return jsonify({"error": "User not found"}), 404
    return jsonify({"ok": True, "user": u, "rbac": resolve_user_rbac(request.rastro_user, cfg)})


@app.route("/rastro-api/auth/change-password", methods=["POST"])
@require_auth(is_api=True)
def auth_change_pw_endpoint():
    body = request.get_json(silent=True) or {}
    cur_pw = str(body.get("current_password") or "")
    new_pw = str(body.get("new_password") or "")
    u = rastro_auth.get_user(request.rastro_user, include_secrets=True)
    if not u or not rastro_auth.verify_password(cur_pw, u.get("pw_hash", "")):
        return jsonify({"error": "Password saat ini salah."}), 401
    ok, res = rastro_auth.update_user(request.rastro_user, password=new_pw)
    if not ok:
        return jsonify({"error": res}), 400
    append_audit("user_mgmt", request.rastro_user, "human", "change_own_password", target=request.rastro_user, policy_decision="ALLOW")
    return jsonify({"ok": True})


@app.route("/rastro-api/auth/2fa/setup", methods=["POST"])
@require_auth(is_api=True)
def auth_2fa_setup():
    sec = rastro_auth.generate_totp_secret()
    rastro_auth.set_totp_pending(request.rastro_user, sec)
    uri = rastro_auth.build_otpauth_uri(request.rastro_user, sec, issuer="RastroSOC")
    qr_svg = rastro_auth.render_qr_svg(uri)
    return jsonify({"ok": True, "secret": sec, "otpauth_uri": uri, "qr_svg": qr_svg})


@app.route("/rastro-api/auth/2fa/enable", methods=["POST"])
@require_auth(is_api=True)
def auth_2fa_enable():
    body = request.get_json(silent=True) or {}
    code = str(body.get("code") or "").strip()
    ok, msg = rastro_auth.enable_totp(request.rastro_user, code)
    if not ok:
        return jsonify({"error": msg}), 400
    append_audit("user_mgmt", request.rastro_user, "human", "mfa_enable", target=request.rastro_user, policy_decision="ALLOW")
    return jsonify({"ok": True, "totp_enabled": True})


@app.route("/rastro-api/auth/2fa/disable", methods=["POST"])
@require_auth(is_api=True)
def auth_2fa_disable():
    body = request.get_json(silent=True) or {}
    pw = str(body.get("password") or "")
    code = str(body.get("code") or "").strip()
    u = rastro_auth.get_user(request.rastro_user, include_secrets=True)
    if not u:
        return jsonify({"error": "User not found"}), 404
    verified = (pw and rastro_auth.verify_password(pw, u.get("pw_hash", ""))) or (code and rastro_auth.verify_totp(u.get("totp_secret", ""), code))
    if not verified:
        return jsonify({"error": "Masukkan password akun atau kode TOTP yang valid untuk menonaktifkan 2FA."}), 401
    rastro_auth.disable_totp(request.rastro_user)
    append_audit("user_mgmt", request.rastro_user, "human", "mfa_disable", target=request.rastro_user, policy_decision="ALLOW")
    return jsonify({"ok": True, "totp_enabled": False})


# ------------------------------------------------------------------ Search
def build_where_clause(q, time_range):
    clauses = []
    params = {}
    idx = 0

    def add_param(val):
        nonlocal idx
        idx += 1
        key = f"p{idx}"
        params[key] = val
        return f"{{p{idx}:String}}"

    interval = resolve_time_interval(time_range)
    if interval:
        clauses.append(f"a.ts >= now('UTC') - INTERVAL {interval}")

    q = (q or "").strip()
    if q:
        try:
            tokens = shlex.split(q)
        except Exception:
            tokens = q.split()

        for tok in tokens:
            if ":" in tok and not tok.startswith(":"):
                k, v = tok.split(":", 1)
                k = k.lower().strip()
                v = v.strip()
                if not v:
                    continue
                if k == "ip":
                    p = add_param(v)
                    clauses.append(f"(src_ip = {p} OR dst_ip = {p} OR positionCaseInsensitive(full_log, {p}) > 0)")
                elif k == "src":
                    p = add_param(v)
                    clauses.append(f"src_ip = {p}")
                elif k == "dst":
                    p = add_param(v)
                    clauses.append(f"dst_ip = {p}")
                elif k == "mac":
                    p = add_param(v.lower())
                    clauses.append(f"(lower(src_mac) = {p} OR lower(dst_mac) = {p})")
                elif k == "sev":
                    sv = v.lower()
                    if sv in ("crit", "critical"):
                        clauses.append("rule_level >= 12")
                    elif sv == "high":
                        clauses.append("rule_level >= 8 AND rule_level < 12")
                    elif sv in ("med", "medium"):
                        clauses.append("rule_level >= 5 AND rule_level < 8")
                    elif sv == "low":
                        clauses.append("rule_level < 5")
                elif k in ("level", "lvl"):
                    m = re.match(r"^(>=|<=|>|<|=)?(\d+)$", v)
                    if m:
                        op = m.group(1) or "="
                        clauses.append(f"rule_level {op} {int(m.group(2))}")
                elif k == "risk":
                    m = re.match(r"^(>=|<=|>|<|=)?(\d+)$", v)
                    if m:
                        op = m.group(1) or ">="
                        clauses.append(f"det_risk_score {op} {int(m.group(2))}")
                elif k == "rule":
                    p = add_param(v)
                    clauses.append(f"rule_id = {p}")
                elif k in ("source", "sensor"):
                    lv = v.lower()
                    if re.match(r"^\d+\.\d+", v):
                        p = add_param(v)
                        clauses.append(f"(source_ip = {p} OR location = {p} OR startsWith(source_ip, {p}))")
                    elif lv in ("ndr", "extrahop"):
                        clauses.append("lower(source) IN ('ndr', 'extrahop')")
                    elif lv in ("endpoint", "edr", "wazuh"):
                        clauses.append("lower(source) IN ('endpoint', 'edr', 'wazuh')")
                    else:
                        p = add_param(lv)
                        clauses.append(f"(lower(source) = {p} OR source_ip = {p})")
                elif k in ("cat", "category"):
                    p = add_param(v)
                    clauses.append(f"positionCaseInsensitive(det_category, {p}) > 0")
                elif k == "agent":
                    p = add_param(v)
                    clauses.append(f"(agent_id = {p} OR positionCaseInsensitive(agent_name, {p}) > 0)")
                elif k == "mitre":
                    p = add_param(v.upper())
                    clauses.append(f"has(mitre_ids, {p})")
                else:
                    p = add_param(tok)
                    clauses.append(
                        f"(positionCaseInsensitive(det_title, {p}) > 0 OR positionCaseInsensitive(rule_description, {p}) > 0 OR positionCaseInsensitive(full_log, {p}) > 0)"
                    )
            else:
                p = add_param(tok)
                clauses.append(
                    f"(positionCaseInsensitive(det_title, {p}) > 0 "
                    f"OR positionCaseInsensitive(rule_description, {p}) > 0 "
                    f"OR positionCaseInsensitive(det_category, {p}) > 0 "
                    f"OR positionCaseInsensitive(src_ip, {p}) > 0 "
                    f"OR positionCaseInsensitive(dst_ip, {p}) > 0 "
                    f"OR positionCaseInsensitive(src_mac, {p}) > 0 "
                    f"OR positionCaseInsensitive(dst_mac, {p}) > 0 "
                    f"OR positionCaseInsensitive(full_log, {p}) > 0)"
                )

    where_sql = " WHERE " + " AND ".join(clauses) if clauses else ""
    return where_sql, params


def exec_search(q, time_range="24h", limit=50, offset=0):
    where_sql, params = build_where_clause(q, time_range)
    rows_res = ch_query(
        f"""
        SELECT
            toString(a.ts) AS ts, alert_id, rule_id, rule_level, rule_description,
            rule_groups, mitre_ids, agent_id, agent_name, decoder_name, location,
            source, source_ip, src_ip, dst_ip, src_mac, dst_mac, det_id, det_title,
            det_category, det_risk_score, det_cef_severity, det_url, det_description,
            full_log
        FROM rastrosoc.alerts AS a
        {where_sql}
        ORDER BY a.ts DESC
        LIMIT {limit} OFFSET {offset}
        """,
        params,
    )
    query_ms = round(float((rows_res.get("statistics") or {}).get("elapsed", 0)) * 1000.0, 2)
    hits = rows_res.get("data") or []

    alert_ids = [h["alert_id"] for h in hits if h.get("alert_id")]
    adv_map = {}
    if alert_ids:
        id_list = ",".join("'" + aid.replace("'", "") + "'" for aid in alert_ids[:200])
        try:
            adv_res = ch_query(
                f"SELECT alert_id, verdict, confidence, summary, mitre_tactic, mitre_technique, recommended_actions, model_used, toString(adv.ts) AS ts "
                f"FROM rastrosoc.ai_advisories AS adv WHERE alert_id IN ({id_list}) ORDER BY adv.ts DESC"
            )
            for a in adv_res.get("data") or []:
                if a["alert_id"] not in adv_map:
                    adv_map[a["alert_id"]] = a
        except Exception:
            pass
    for h in hits:
        h["ts_wib"] = utc_str_to_wib(h.get("ts"))
        adv = adv_map.get(h.get("alert_id"))
        if adv:
            adv["ts_wib"] = utc_str_to_wib(adv.get("ts"))
        h["ai_advisory"] = adv

    stats_res = ch_query(
        f"""
        SELECT
            count() AS total,
            countIf(rule_level >= 12) AS critical,
            countIf(rule_level >= 8 AND rule_level < 12) AS high,
            countIf(rule_level >= 5 AND rule_level < 8) AS medium,
            countIf(rule_level < 5) AS low,
            countIf(lower(source) IN ('ndr', 'extrahop')) AS extrahop
        FROM rastrosoc.alerts AS a
        {where_sql}
        """,
        params,
    )
    totals = (stats_res.get("data") or [{}])[0]

    timeline = build_wib_timeline(ch_query, where_sql, params, time_range)
    top_src_res = ch_query(
        f"SELECT src_ip, count() AS cnt FROM rastrosoc.alerts AS a {where_sql} "
        f"GROUP BY src_ip HAVING src_ip != '' ORDER BY cnt DESC LIMIT 6",
        params,
    )
    top_source_ips_res = ch_query(
        f"SELECT source_ip, source, count() AS cnt FROM rastrosoc.alerts AS a {where_sql} "
        f"GROUP BY source_ip, source HAVING source_ip != '' ORDER BY cnt DESC LIMIT 8",
        params,
    )
    top_titles_res = ch_query(
        f"SELECT if(det_title != '', det_title, rule_description) AS title, count() AS cnt "
        f"FROM rastrosoc.alerts AS a {where_sql} GROUP BY title ORDER BY cnt DESC LIMIT 6",
        params,
    )

    return {
        "query": q,
        "range": time_range,
        "query_ms": query_ms,
        "total": int(totals.get("total", 0)),
        "extrahop_total": int(totals.get("extrahop", 0)),
        "severity_counts": {
            "critical": int(totals.get("critical", 0)),
            "high": int(totals.get("high", 0)),
            "medium": int(totals.get("medium", 0)),
            "low": int(totals.get("low", 0)),
        },
        "timeline": timeline,
        "timezone": "Asia/Jakarta (WIB, UTC+7)",
        "top_src_ips": top_src_res.get("data") or [],
        "top_source_ips": top_source_ips_res.get("data") or [],
        "top_titles": top_titles_res.get("data") or [],
        "hits": hits,
    }


# ------------------------------------------------------------------ Threat Intel
def is_public_ip(val):
    try:
        ip = ipaddress.ip_address(val.strip())
        return not (ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved)
    except Exception:
        return False


def lookup_threat_intel(indicator, cfg):
    ind = (indicator or "").strip()
    if not ind:
        return {"indicator": ind, "skipped": True, "reason": "Empty indicator", "results": []}

    ind_type = "ip"
    try:
        ipaddress.ip_address(ind)
        if not is_public_ip(ind):
            return {"indicator": ind, "type": "private_ip", "skipped": True, "reason": "Private/internal IP address (external threat intel skipped)", "results": []}
    except Exception:
        ind_type = "domain"

    try:
        res = ch_query(
            "SELECT provider, malicious, score, summary, toString(ts) AS cached_at "
            "FROM rastrosoc.ti_cache FINAL WHERE indicator = {ind:String}",
            {"ind": ind},
        )
        if res.get("data"):
            return {"indicator": ind, "type": ind_type, "cached": True, "results": res["data"]}
    except Exception:
        pass

    ti_cfg = cfg.get("threat_intel") or {}
    results, cache_rows = [], []
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    vt_key = (ti_cfg.get("virustotal_api_key") or "").strip()
    if vt_key:
        try:
            path = f"ip_addresses/{ind}" if ind_type == "ip" else f"domains/{ind}"
            r = requests.get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": vt_key}, timeout=8)
            if r.status_code == 200:
                stats = (((r.json().get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {})
                mal = int(stats.get("malicious", 0))
                item = {"provider": "virustotal", "malicious": 1 if mal > 0 else 0, "score": mal, "summary": f"malicious={mal}, suspicious={stats.get('suspicious', 0)}"}
                results.append(item)
                cache_rows.append({**item, "ts": now_str, "indicator": ind, "indicator_type": ind_type, "raw_json": r.text[:2000]})
        except Exception as e:
            results.append({"provider": "virustotal", "malicious": 0, "score": -1, "summary": f"Error: {e}"})

    ab_key = (ti_cfg.get("abuseipdb_api_key") or "").strip()
    if ab_key and ind_type == "ip":
        try:
            r = requests.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ind, "maxAgeInDays": 90}, headers={"Key": ab_key, "Accept": "application/json"}, timeout=8)
            if r.status_code == 200:
                d = r.json().get("data") or {}
                conf = int(d.get("abuseConfidenceScore", 0))
                item = {"provider": "abuseipdb", "malicious": 1 if conf >= 50 else 0, "score": conf, "summary": f"confidence={conf}%, reports={d.get('totalReports', 0)}, isp={d.get('isp', '')}"}
                results.append(item)
                cache_rows.append({**item, "ts": now_str, "indicator": ind, "indicator_type": ind_type, "raw_json": r.text[:2000]})
        except Exception as e:
            results.append({"provider": "abuseipdb", "malicious": 0, "score": -1, "summary": f"Error: {e}"})

    otx_key = (ti_cfg.get("otx_api_key") or "").strip()
    if otx_key:
        try:
            sec = "IPv4" if ind_type == "ip" else "domain"
            r = requests.get(f"https://otx.alienvault.com/api/v1/indicators/{sec}/{ind}/general", headers={"X-OTX-API-KEY": otx_key}, timeout=8)
            if r.status_code == 200:
                d = r.json()
                pulses = int((d.get("pulse_info") or {}).get("count", 0))
                item = {"provider": "otx", "malicious": 1 if pulses > 0 else 0, "score": pulses, "summary": f"pulses={pulses}, country={d.get('country_name', '')}"}
                results.append(item)
                cache_rows.append({**item, "ts": now_str, "indicator": ind, "indicator_type": ind_type, "raw_json": r.text[:2000]})
        except Exception as e:
            results.append({"provider": "otx", "malicious": 0, "score": -1, "summary": f"Error: {e}"})

    if cache_rows:
        try:
            ch_insert("rastrosoc.ti_cache", cache_rows)
        except Exception:
            pass
    if not results:
        return {"indicator": ind, "type": ind_type, "skipped": True, "reason": "No Threat Intel API keys configured in Settings", "results": []}
    return {"indicator": ind, "type": ind_type, "cached": False, "results": results}


# ------------------------------------------------------------------ Skills
def list_skill_files():
    out = []
    if os.path.isdir(SKILLS_DIR):
        for fn in sorted(os.listdir(SKILLS_DIR)):
            if fn.endswith(".md"):
                p = os.path.join(SKILLS_DIR, fn)
                with open(p, "r", encoding="utf-8") as f:
                    content = f.read()
                out.append({"name": fn[:-3], "filename": fn, "content": content})
    return out


def read_skill_content(name):
    safe = re.sub(r"[^a-zA-Z0-9_-]", "", name or "")
    p = os.path.join(SKILLS_DIR, f"{safe}.md")
    if os.path.isfile(p):
        with open(p, "r", encoding="utf-8") as f:
            return f.read()
    return ""


# ------------------------------------------------------------------ FinOps & Model Portfolio
def check_budget_status(cfg):
    fcfg = cfg.get("finops") or {}
    daily_usd = float(fcfg.get("daily_budget_usd") or 5.0)
    daily_tok = int(fcfg.get("daily_token_limit") or 500000)
    warn_pct = float(fcfg.get("warn_pct") or 80)
    res = ch_query(
        "SELECT coalesce(sum(total_tokens), 0) AS toks, coalesce(sum(estimated_cost_usd), 0.0) AS cost "
        "FROM rastrosoc.token_usage WHERE ts >= toStartOfDay(now('UTC'))"
    )
    row = (res.get("data") or [{}])[0]
    toks = int(row.get("toks") or 0)
    cost = float(row.get("cost") or 0.0)
    pct_usd = (cost / daily_usd * 100.0) if daily_usd > 0 else 0.0
    pct_tok = (toks / daily_tok * 100.0) if daily_tok > 0 else 0.0
    pct = round(max(pct_usd, pct_tok), 2)
    return {
        "today_tokens": toks,
        "today_cost_usd": round(cost, 6),
        "daily_budget_usd": daily_usd,
        "daily_token_limit": daily_tok,
        "budget_pct": pct,
        "warn_active": pct >= warn_pct,
        "breaker_active": pct >= 100.0,
    }


def optimize_alert_packet(alert_row, max_log_chars=800):
    pkt = dict(alert_row)
    for k in ("full_log", "det_description"):
        val = str(pkt.get(k) or "")
        val = re.sub(r"[A-Za-z0-9+/=]{96,}", "[REDACTED_BLOB]", val)
        if len(val) > max_log_chars:
            val = val[:max_log_chars] + "...[truncated]"
        pkt[k] = val
    pkt.pop("raw_json", None)
    return pkt


def resolve_model_slot(slot_name, cfg, has_sensitive=False, is_auto=False, model_override="", base_url_override=""):
    ai = cfg.get("ai") or {}
    port = cfg.get("portfolio") or {}
    local = port.get("local_private") or {}
    fcfg = cfg.get("finops") or {}

    if has_sensitive and local.get("enabled") and local.get("route_sensitive_to_local"):
        return {
            "tier": "local_private",
            "base_url": base_url_override or local.get("base_url", ""),
            "api_key": local.get("api_key", ""),
            "model": model_override or local.get("model", "llama3.1"),
            "max_tokens": 800,
            "input_per_1m": 0.0,
            "cached_per_1m": 0.0,
            "output_per_1m": 0.0,
        }

    if is_auto:
        b = check_budget_status(cfg)
        if b["breaker_active"]:
            mode = fcfg.get("on_budget_exceeded", "fallback_local_or_pause")
            if mode == "fallback_local_or_pause" and local.get("enabled"):
                return {
                    "tier": "local_fallback",
                    "base_url": local.get("base_url", ""),
                    "api_key": local.get("api_key", ""),
                    "model": local.get("model", "llama3.1"),
                    "max_tokens": 500,
                    "input_per_1m": 0.0,
                    "cached_per_1m": 0.0,
                    "output_per_1m": 0.0,
                }
            if mode != "warn_only":
                raise RuntimeError("Daily AI FinOps budget reached 100% — unattended AI paused by circuit breaker")

    slot = dict(port.get(slot_name) or {})
    if slot_name == "local_private":
        return {
            "tier": "local_private",
            "base_url": (base_url_override or slot.get("base_url") or "").strip(),
            "api_key": (slot.get("api_key") or "").strip(),
            "model": (model_override or slot.get("model") or "llama3.1").strip(),
            "max_tokens": int(slot.get("max_tokens") or 800),
            "input_per_1m": 0.0,
            "cached_per_1m": 0.0,
            "output_per_1m": 0.0,
        }
    inv_fallback = dict(port.get("investigation") or {})
    resolved_base = (base_url_override or slot.get("base_url") or inv_fallback.get("base_url") or ai.get("base_url") or "").strip()
    resolved_key = (slot.get("api_key") or inv_fallback.get("api_key") or ai.get("api_key") or "").strip()
    resolved_model = (model_override or slot.get("model") or inv_fallback.get("model") or ai.get("model") or "gpt-4o-mini").strip()
    return {
        "tier": slot_name,
        "base_url": resolved_base,
        "api_key": resolved_key,
        "model": resolved_model,
        "max_tokens": int(slot.get("max_tokens") or (2000 if slot_name == "frontier" else 800)),
        "input_per_1m": float(slot.get("input_per_1m") or (5.0 if slot_name == "frontier" else 0.15)),
        "cached_per_1m": float(slot.get("cached_per_1m") or (0.50 if slot_name == "frontier" else 0.0375)),
        "output_per_1m": float(slot.get("output_per_1m") or (25.0 if slot_name == "frontier" else 0.60)),
    }


def record_token_usage(agent_name, tier, model, prompt_toks, cached_toks, comp_toks, cost_usd, latency_ms, cache_hit=0, alert_id="", user="system"):
    try:
        ch_insert("rastrosoc.token_usage", [{
            "ts": utc_now_ms(),
            "request_id": str(uuid.uuid4())[:12],
            "agent_name": agent_name,
            "tier": tier,
            "model": model,
            "prompt_tokens": max(0, int(prompt_toks)),
            "cached_tokens": max(0, int(cached_toks)),
            "completion_tokens": max(0, int(comp_toks)),
            "total_tokens": max(0, int(prompt_toks) + int(comp_toks)),
            "estimated_cost_usd": round(float(cost_usd), 8),
            "latency_ms": max(0, int(latency_ms)),
            "cache_hit": int(cache_hit),
            "alert_id": str(alert_id or ""),
            "user": str(user or "system"),
        }])
    except Exception:
        pass


def call_llm_metered(slot_name, agent_name, messages, cfg, json_mode=False, alert_id="", actor="system", has_sensitive=False, is_auto=False, model_override="", base_url_override=""):
    slot = resolve_model_slot(slot_name, cfg, has_sensitive=has_sensitive, is_auto=is_auto, model_override=model_override, base_url_override=base_url_override)
    base_url = slot["base_url"].rstrip("/")
    if not base_url:
        raise RuntimeError("AI endpoint base_url is not configured")

    url = base_url if base_url.endswith("/chat/completions") else f"{base_url}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if slot["api_key"]:
        headers["Authorization"] = f"Bearer {slot['api_key']}"

    payload = {
        "model": slot["model"],
        "messages": messages,
        "temperature": float((cfg.get("ai") or {}).get("temperature", 0.2)),
        "max_tokens": slot["max_tokens"],
    }
    if json_mode:
        payload["response_format"] = {"type": "json_object"}

    t0 = time.time()
    r = requests.post(url, headers=headers, json=payload, timeout=45)
    latency_ms = int((time.time() - t0) * 1000)
    if r.status_code >= 400 and json_mode:
        payload.pop("response_format", None)
        t0 = time.time()
        r = requests.post(url, headers=headers, json=payload, timeout=45)
        latency_ms = int((time.time() - t0) * 1000)
    if r.status_code >= 400:
        raise RuntimeError(f"AI HTTP {r.status_code}: {r.text[:300]}")

    body = r.json()
    content = (((body.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
    usage = body.get("usage") or {}
    pt = int(usage.get("prompt_tokens") or max(1, sum(len(m.get("content", "")) for m in messages) // 4))
    ct = int(usage.get("completion_tokens") or max(1, len(content) // 4))
    cached = int(((usage.get("prompt_tokens_details") or {}).get("cached_tokens")) or 0)
    uncached = max(0, pt - cached)
    cost = (uncached * slot["input_per_1m"] + cached * slot["cached_per_1m"] + ct * slot["output_per_1m"]) / 1_000_000.0

    record_token_usage(agent_name, slot["tier"], slot["model"], pt, cached, ct, cost, latency_ms, cache_hit=0, alert_id=alert_id, user=actor)
    return content, latency_ms, slot["model"], {"prompt_tokens": pt, "cached_tokens": cached, "completion_tokens": ct, "total_tokens": pt + ct, "cost_usd": round(cost, 6)}


def parse_ai_json(content):
    cleaned = content.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        return json.loads(cleaned)
    except Exception:
        m = re.search(r"\{.*\}", cleaned, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except Exception:
                pass
    return {"verdict": "Suspicious", "confidence": 60, "escalate": True, "summary": content[:1200], "mitre_tactic": "", "mitre_technique": "", "recommended_actions": ["Review alert details"]}


# ------------------------------------------------------------------ Policy Gate & Harness
def target_matches_protected(target, protected_list):
    t = (target or "").strip()
    if not t:
        return False
    for p in protected_list or []:
        p = str(p).strip()
        if not p:
            continue
        if t == p:
            return True
        if "/" in p:
            try:
                if ipaddress.ip_address(t) in ipaddress.ip_network(p, strict=False):
                    return True
            except Exception:
                pass
    return False


def evaluate_policy_gate(action_type, action_tier, target, cfg, tenant_id="rastro-hq", agent_tier="", actor_role=""):
    pcfg = resolve_tenant_governance(tenant_id, cfg)["policy"]
    if pcfg.get("safe_stop") and action_tier >= 1:
        return "BLOCKED_SAFE_STOP", f"Safe-Stop kill switch is active ({tenant_id})"
    if action_tier >= 2 and target_matches_protected(target, pcfg.get("protected_assets")):
        return "BLOCKED_BY_POLICY", f"Target '{target}' is in Protected Assets list ({tenant_id})"

    # Evaluate custom editable Policy Gate rules first
    rules = list((cfg.get("policy") or {}).get("rules") or DEFAULT_POLICY_RULES)
    rule = next((r for r in rules if r.get("enabled", True) and str(r.get("action_type") or "") == str(action_type or "")), None)
    if rule:
        allowed_tiers = [str(x).upper() for x in (rule.get("allowed_agent_tiers") or []) if str(x).strip()]
        if agent_tier and allowed_tiers and "*" not in allowed_tiers and str(agent_tier).upper() not in allowed_tiers:
            return "BLOCKED_BY_POLICY", f"Rule {rule.get('id')} forbids agent tier '{agent_tier}' on '{action_type}'"
        dec = str(rule.get("decision") or "REQUIRE_HITL").upper()
        if dec == "DENY":
            return "BLOCKED_BY_POLICY", f"Action '{action_type}' denied by Policy Gate rule {rule.get('id')}"
        if dec == "AUTO_ALLOW" and pcfg.get("phase_mode") != "phase1_assist":
            return "ALLOW_AUTO", f"Auto-allowed by Policy Gate rule {rule.get('id')} ({tenant_id})"
        if dec == "REQUIRE_DUAL_HITL":
            return "ALLOW_WITH_DUAL_APPROVAL", f"Dual human approval required by rule {rule.get('id')} ({tenant_id})"
        if action_tier == 0:
            return "ALLOW_AUTO", f"Read-only action allowed by rule {rule.get('id')}"

    if action_tier >= 2:
        max_hr = int(pcfg.get("max_containment_per_hour") or 3)
        res = ch_query(
            "SELECT count() AS c FROM rastrosoc.approval_queue FINAL "
            "WHERE status = 'APPROVED' AND action_tier >= 2 AND decided_at >= now('UTC') - INTERVAL 1 HOUR"
        )
        cnt = int((res.get("data") or [{}])[0].get("c") or 0)
        if cnt >= max_hr:
            return "BLOCKED_BLAST_RADIUS", f"Hourly containment cap reached ({cnt}/{max_hr})"
    if action_tier == 1 and pcfg.get("phase_mode") == "phase3_production" and pcfg.get("auto_approve_tier1"):
        return "ALLOW_AUTO", f"Phase 3 auto-approved Tier 1 action ({tenant_id})"
    return "ALLOW_WITH_APPROVAL", f"Tier {action_tier} action requires Human-in-the-Loop approval ({tenant_id})"


def index_advisory_opensearch(adv):
    # Legacy OpenSearch indexer replaced by ClickHouse rastrosoc.ai_advisories.
    return None


def gather_host_context(alert_row, cfg):
    src = (alert_row.get("src_ip") or "").strip()
    ctx = {"host_24h_count": 0, "recent_host_events": [], "threat_intel": [], "seam_pull_trace": []}
    if src:
        try:
            r1 = ch_query(
                "SELECT count() AS c FROM rastrosoc.alerts WHERE src_ip = {ip:String} AND ts >= now('UTC') - INTERVAL 24 HOUR",
                {"ip": src},
            )
            ctx["host_24h_count"] = int((r1.get("data") or [{}])[0].get("c") or 0)
            r2 = ch_query(
                "SELECT toString(a.ts) AS ts, rule_id, rule_level, source, source_ip, if(det_title!='', det_title, rule_description) AS title "
                "FROM rastrosoc.alerts AS a WHERE src_ip = {ip:String} ORDER BY a.ts DESC LIMIT 5",
                {"ip": src},
            )
            ctx["recent_host_events"] = r2.get("data") or []
        except Exception:
            pass
    target_ind = src or (alert_row.get("dst_ip") or "").strip() or (alert_row.get("source_ip") or "").strip()
    if target_ind:
        try:
            pulled = pull_from_seams(target_ind, cfg, ch_query, lookup_threat_intel)
            ctx["seam_pull_trace"] = pulled.get("seams") or []
            for s in ctx["seam_pull_trace"]:
                if s.get("category") == "Threat Intel" and isinstance(s.get("data"), dict) and s["data"].get("results"):
                    ctx["threat_intel"].append(s["data"])
        except Exception:
            pass
    if not ctx["threat_intel"]:
        for ip_cand in (alert_row.get("src_ip"), alert_row.get("dst_ip")):
            if ip_cand and is_public_ip(ip_cand):
                ctx["threat_intel"].append(lookup_threat_intel(ip_cand, cfg))
    return ctx


def run_agentic_pipeline(alert_row, cfg, actor="analyst", force_investigate=False, is_auto=False):
    ai = cfg.get("ai") or {}
    fcfg = cfg.get("finops") or {}
    pcfg = cfg.get("policy") or {}
    max_chars = int(fcfg.get("max_log_chars") or 800)
    pkt = optimize_alert_packet(alert_row, max_log_chars=max_chars)
    skill_txt = read_skill_content("extrahop-triage") + "\n" + read_skill_content("dns-c2-investigation")

    lang_note = (
        "Respond in Indonesian (Bahasa Indonesia). Express all event times in WIB (Asia/Jakarta, UTC+7)."
        if ai.get("language", "id") == "id"
        else "Respond in English. Express all event times in WIB (Asia/Jakarta, UTC+7)."
    )
    prompt_hash = hashlib.sha256(json.dumps(pkt, sort_keys=True).encode()).hexdigest()[:16]

    stage_used = "triage"
    model_used = "deterministic-pilot"
    total_latency = 0
    total_usage = {"prompt_tokens": 0, "cached_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cost_usd": 0.0}
    host_ctx = gather_host_context(alert_row, cfg)
    for r in host_ctx.get("recent_host_events") or []:
        r["ts_wib"] = utc_str_to_wib(r.get("ts"))

    if ai.get("enabled"):
        sys_prefix = (ai.get("system_prompt") or DEFAULT_CONFIG["ai"]["system_prompt"]) + "\n\n" + skill_txt
        triage_user = (
            f"Stage 1 Triage. Return ONLY JSON: verdict (True Positive | Suspicious | Likely Benign), "
            f"confidence (0-100 int), escalate (bool: true if risk>=60 or level>=8 or uncertain), "
            f"summary (2 concise sentences), mitre_tactic, mitre_technique, recommended_actions (array).\n{lang_note}\n\n"
            f"Alert Packet:\n{json.dumps(pkt, ensure_ascii=False)}\n24h Host Count: {host_ctx['host_24h_count']}"
        )
        content, lat1, mod1, u1 = call_llm_metered(
            "triage", "triage_agent",
            [{"role": "system", "content": sys_prefix}, {"role": "user", "content": triage_user}],
            cfg, json_mode=True, alert_id=pkt.get("alert_id", ""), actor=actor, is_auto=is_auto,
        )
        parsed = parse_ai_json(content)
        model_used = mod1
        total_latency += lat1
        for k in total_usage:
            total_usage[k] += u1.get(k, 0)

        should_esc = bool(force_investigate or parsed.get("escalate") or int(pkt.get("rule_level") or 0) >= 8 or int(pkt.get("det_risk_score") or 0) >= 60)
        if should_esc:
            stage_used = "investigation"
            inv_skill = sys_prefix + "\n" + read_skill_content("lateral-movement-hunt")
            inv_user = (
                f"Stage 2 Deep Investigation. Return ONLY JSON: verdict (True Positive | Suspicious | Likely Benign), "
                f"confidence (0-100), summary (3-4 sentences citing alert_id, timestamps, IPs/MACs), "
                f"mitre_tactic, mitre_technique, recommended_actions (array), "
                f"proposed_action (object: action_tier 1 or 2, action_type e.g. open_ticket|block_ip|isolate_host, target).\n{lang_note}\n\n"
                f"Triage Finding: {json.dumps(parsed, ensure_ascii=False)}\n"
                f"Alert Packet: {json.dumps(pkt, ensure_ascii=False)}\n"
                f"ClickHouse Host Context & TI: {json.dumps(host_ctx, ensure_ascii=False)[:2500]}"
            )
            c2, lat2, mod2, u2 = call_llm_metered(
                "investigation", "investigation_agent",
                [{"role": "system", "content": inv_skill}, {"role": "user", "content": inv_user}],
                cfg, json_mode=True, alert_id=pkt.get("alert_id", ""), actor=actor, is_auto=is_auto,
            )
            parsed = parse_ai_json(c2)
            model_used = mod2
            total_latency += lat2
            for k in total_usage:
                total_usage[k] += u2.get(k, 0)
    else:
        lvl = int(pkt.get("rule_level") or 0)
        risk = int(pkt.get("det_risk_score") or 0)
        verdict = "True Positive" if (lvl >= 10 or risk >= 80) else ("Suspicious" if (lvl >= 5 or risk >= 30) else "Likely Benign")
        conf = min(95, max(55, risk if risk else lvl * 8))
        stage_used = "investigation" if (force_investigate or lvl >= 8 or risk >= 60) else "triage"
        parsed = {
            "verdict": verdict,
            "confidence": conf,
            "summary": f"[Pilot Deterministic Triage] Alert '{pkt.get('det_title') or pkt.get('rule_description')}' (Level {lvl}, Risk {risk}) dari {pkt.get('src_ip') or pkt.get('src_mac') or '-'} ke {pkt.get('dst_ip') or pkt.get('dst_mac') or '-'}. Terlihat {host_ctx['host_24h_count']} event dalam 24 jam terakhir.",
            "mitre_tactic": "Command and Control" if "ids" in str(pkt.get("det_category", "")) else "",
            "mitre_technique": ",".join(pkt.get("mitre_ids") or []),
            "recommended_actions": [
                f"Verifikasi aktivitas host {pkt.get('src_ip') or pkt.get('src_mac') or 'terkait'} pada 24 jam terakhir",
                "Cek detail deteksi di NDR / ExtraHop atau ajukan eskalasi jika tidak sah",
            ],
        }

    actions = parsed.get("recommended_actions") or []
    if isinstance(actions, str):
        actions = [actions]

    adv = {
        "ts": utc_now_ms(),
        "alert_id": str(pkt.get("alert_id") or ""),
        "detection_id": str(pkt.get("det_id") or ""),
        "rule_id": str(pkt.get("rule_id") or ""),
        "rule_level": int(pkt.get("rule_level") or 0),
        "title": str(pkt.get("det_title") or pkt.get("rule_description") or ""),
        "src_ip": str(pkt.get("src_ip") or ""),
        "dst_ip": str(pkt.get("dst_ip") or ""),
        "verdict": str(parsed.get("verdict") or "Suspicious"),
        "confidence": max(0, min(100, int(parsed.get("confidence") or 60))),
        "summary": str(parsed.get("summary") or ""),
        "mitre_tactic": str(parsed.get("mitre_tactic") or ""),
        "mitre_technique": str(parsed.get("mitre_technique") or ""),
        "recommended_actions": [str(a) for a in actions[:6]],
        "threat_intel_json": json.dumps(host_ctx["threat_intel"], ensure_ascii=False),
        "model_used": model_used,
        "latency_ms": total_latency,
        "status": "completed",
    }
    ch_insert("rastrosoc.ai_advisories", [adv])
    index_advisory_opensearch(adv)

    # Phase 2/3 Proposed Action -> Policy Gate -> HITL Approval Queue
    approval = None
    if pcfg.get("phase_mode") != "phase1_assist":
        prop = parsed.get("proposed_action") or {}
        lvl = adv["rule_level"]
        risk = int(pkt.get("det_risk_score") or 0)
        target = str(prop.get("target") or pkt.get("src_ip") or pkt.get("dst_ip") or pkt.get("src_mac") or "unknown")
        if lvl >= 10 or risk >= 80 or int(prop.get("action_tier") or 0) >= 2:
            a_tier = 2
            a_type = str(prop.get("action_type") or "block_ip")
        else:
            a_tier = 1
            a_type = str(prop.get("action_type") or "open_ticket")

        p_decision, p_reason = evaluate_policy_gate(a_type, a_tier, target, cfg)
        now_dt = datetime.now(timezone.utc)
        ttl_min = int(pcfg.get("tier2_approval_ttl_minutes") or 30)
        exp_dt = now_dt + timedelta(minutes=ttl_min if a_tier >= 2 else 1440)

        init_status = "PENDING"
        exec_res = ""
        decided_by = ""
        decided_at = now_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        if p_decision.startswith("BLOCKED"):
            init_status = "BLOCKED_BY_POLICY"
            exec_res = p_reason
            decided_by = "policy-gate"
        elif p_decision == "ALLOW_AUTO":
            init_status = "AUTO_APPROVED"
            exec_res = f"{pcfg.get('response_execution_mode', 'live')}: auto-executed"
            decided_by = "policy-gate"

        app_id = "apr-" + uuid.uuid4().hex[:10]
        approval = {
            "id": app_id,
            "created_at": now_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "expires_at": exp_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "alert_id": adv["alert_id"],
            "detection_id": adv["detection_id"],
            "title": adv["title"],
            "src_ip": adv["src_ip"],
            "dst_ip": adv["dst_ip"],
            "action_tier": a_tier,
            "action_type": a_type,
            "target": target,
            "proposed_params": json.dumps({"rule_id": adv["rule_id"], "policy_reason": p_reason}),
            "ai_verdict": adv["verdict"],
            "ai_confidence": adv["confidence"],
            "ai_summary": adv["summary"],
            "cited_evidence": f"alert_id={adv['alert_id']} ts={pkt.get('ts','')} host_24h={host_ctx['host_24h_count']}",
            "status": init_status,
            "decided_by": decided_by,
            "decided_at": decided_at,
            "decision_note": p_reason if init_status != "PENDING" else "",
            "human_verdict": "",
            "execution_result": exec_res,
        }
        ch_insert("rastrosoc.approval_queue", [approval])
        if init_status == "PENDING":
            send_telegram_hitl_card(approval, cfg)
        append_audit(
            "harness_proposal", actor, f"{stage_used}_agent", a_type, target=target,
            policy_decision=p_decision, prompt_hash=prompt_hash,
            evidence_refs=approval["cited_evidence"],
            details={"approval_id": app_id, "status": init_status, "usage": total_usage},
        )
    else:
        append_audit(
            "analyst_assist", actor, f"{stage_used}_agent", "analyze_alert",
            target=adv["alert_id"], policy_decision="ALLOW_TIER0_READ",
            prompt_hash=prompt_hash, evidence_refs=adv["alert_id"],
            details={"verdict": adv["verdict"], "usage": total_usage},
        )

    return {"advisory": adv, "approval": approval, "stage": stage_used, "usage": total_usage, "seam_pull_trace": host_ctx.get("seam_pull_trace", [])}


def dispatch_notifications(alert_row, adv, cfg, approval=None):
    ncfg = cfg.get("notifications") or {}
    if not ncfg.get("enabled"):
        return []
    sent = []
    title = alert_row.get("det_title") or alert_row.get("rule_description") or "RastroSOC Alert"
    lvl = alert_row.get("rule_level", 0)
    src = alert_row.get("src_ip") or alert_row.get("src_mac") or "-"
    dst = alert_row.get("dst_ip") or alert_row.get("dst_mac") or "-"
    text = f"[RastroSOC] Level {lvl} | {title}\nRule: {alert_row.get('rule_id')} | Source: {src} -> {dst}\n"
    if adv:
        text += f"AI Verdict: {adv.get('verdict')} ({adv.get('confidence')}%)\nSummary: {adv.get('summary')}\n"
    if approval and approval.get("status") == "PENDING":
        text += f"HITL Action Pending ({approval.get('action_type')} on {approval.get('target')}): https://10.100.31.111/rastro/#approvals\n"

    tg_token = (ncfg.get("telegram_bot_token") or "").strip()
    tg_chat = (ncfg.get("telegram_chat_id") or "").strip()
    if tg_token and tg_chat:
        try:
            r = requests.post(f"https://api.telegram.org/bot{tg_token}/sendMessage", json={"chat_id": tg_chat, "text": text[:3900]}, timeout=8)
            sent.append({"channel": "telegram", "ok": r.status_code == 200, "status": r.status_code})
        except Exception as e:
            sent.append({"channel": "telegram", "ok": False, "error": str(e)})
    for key, ch in (("slack_webhook_url", "slack"), ("teams_webhook_url", "teams"), ("generic_webhook_url", "webhook")):
        url = (ncfg.get(key) or "").strip()
        if url:
            try:
                body = {"alert": alert_row, "ai_advisory": adv, "approval": approval, "text": text} if ch == "webhook" else {"text": text}
                r = requests.post(url, json=body, timeout=8)
                sent.append({"channel": ch, "ok": r.status_code < 300, "status": r.status_code})
            except Exception as e:
                sent.append({"channel": ch, "ok": False, "error": str(e)})
    return sent


# ------------------------------------------------------------------ Pages & Health
@app.route("/rastro/login")
def login_page():
    return render_template("login.html")


@app.route("/rastro/")
@require_auth(is_api=False)
def index():
    return render_template("index.html", user=request.rastro_user)


@app.route("/rastro-api/health")
def health():
    cached_counts = _cache_get("health:counts", 3.0)
    ch_ok = False
    if cached_counts is not None:
        alerts_count, pending_approvals, open_cases, ch_ok = cached_counts
    else:
        alerts_count = 0
        pending_approvals = 0
        open_cases = 0
        try:
            alerts_count = int((ch_query("SELECT count() AS c FROM rastrosoc.alerts").get("data") or [{}])[0].get("c", 0))
            pending_approvals = int((ch_query("SELECT count() AS c FROM rastrosoc.approval_queue FINAL WHERE status = 'PENDING' AND expires_at > now('UTC')").get("data") or [{}])[0].get("c", 0))
            open_cases = int((ch_query("SELECT count() AS c FROM rastrosoc.cases FINAL WHERE status IN ('OPEN','INVESTIGATING','CONTAINED')").get("data") or [{}])[0].get("c", 0))
            ch_ok = True
            _cache_set("health:counts", (alerts_count, pending_approvals, open_cases, True))
        except Exception:
            open_cases = 0

    storage_comp = _cache_get("health:storage_comp", 30.0)
    if storage_comp is None and ch_ok:
        try:
            sr = (ch_query(
                "SELECT sum(data_uncompressed_bytes) AS raw_b, sum(data_compressed_bytes) AS disk_b "
                "FROM system.parts WHERE database = 'rastrosoc' AND table = 'alerts' AND active = 1"
            ).get("data") or [{}])[0]
            raw_b = float(sr.get("raw_b") or 0.0)
            disk_b = float(sr.get("disk_b") or 0.0)
            storage_comp = {
                "raw_mb": round(raw_b / (1024 * 1024), 2),
                "disk_mb": round(disk_b / (1024 * 1024), 2),
                "ratio": round(raw_b / max(disk_b, 1.0), 2) if raw_b else 0.0,
            }
            _cache_set("health:storage_comp", storage_comp)
        except Exception:
            storage_comp = {}

    cfg = load_config()
    budget = _cache_get("health:budget", 4.0)
    if budget is None:
        budget = check_budget_status(cfg) if ch_ok else {}
        _cache_set("health:budget", budget)

    cur_user = verify_user_request()
    ing_metrics = _cache_get("health:ing_metrics", 3.0)
    if ing_metrics is None:
        ing_metrics = {}
        try:
            mr = _get_ch_session().get(INGESTOR_METRICS_URL, timeout=0.4)
            if mr.status_code == 200:
                ing_metrics = mr.json()
        except Exception:
            pass
        _cache_set("health:ing_metrics", ing_metrics)

    return jsonify({
        "ok": True,
        "clickhouse": ch_ok,
        "auth_mode": "native_sqlite_bcrypt",
        "alerts_count": alerts_count,
        "pending_approvals": pending_approvals,
        "open_cases": open_cases,
        "storage_compression": storage_comp or {},
        "ai_enabled": bool((cfg.get("ai") or {}).get("enabled")),
        "ai_model": (cfg.get("ai") or {}).get("model", ""),
        "phase_mode": (cfg.get("policy") or {}).get("phase_mode", "phase2_pilot"),
        "safe_stop": bool((cfg.get("policy") or {}).get("safe_stop")),
        "budget": budget,
        "ingestor_metrics": ing_metrics,
        "rbac": resolve_user_rbac(cur_user, cfg) if cur_user else None,
        "tenants": [{"id": t["id"], "name": t["name"]} for t in (cfg.get("tenants") or DEFAULT_TENANTS)],
    })


# ------------------------------------------------------------------ Search & TI
@app.route("/rastro-api/search")
@require_auth(is_api=True)
def search_alerts():
    q = request.args.get("q", "")
    time_range = request.args.get("range", "24h")
    limit = max(1, min(200, int(request.args.get("limit", 50))))
    offset = max(0, int(request.args.get("offset", 0)))
    return jsonify(exec_search(q, time_range, limit, offset))


@app.route("/rastro-api/advisories")
@require_auth(is_api=True)
def list_advisories():
    limit = max(1, min(100, int(request.args.get("limit", 40))))
    res = ch_query(
        f"SELECT toString(adv.ts) AS ts, alert_id, detection_id, rule_id, rule_level, title, src_ip, dst_ip, "
        f"verdict, confidence, summary, mitre_tactic, mitre_technique, recommended_actions, model_used, latency_ms, status "
        f"FROM rastrosoc.ai_advisories AS adv ORDER BY adv.ts DESC LIMIT {limit}"
    )
    rows = res.get("data") or []
    for r in rows:
        r["ts_wib"] = utc_str_to_wib(r.get("ts"))
    return jsonify({"advisories": rows})


@app.route("/rastro-api/ti/lookup")
@require_auth(is_api=True)
def ti_lookup():
    ind = request.args.get("indicator", "").strip()
    cfg = load_config()
    return jsonify(lookup_threat_intel(ind, cfg))


# ------------------------------------------------------------------ Harness, AI & Skills
@app.route("/rastro-api/ai/analyze-alert", methods=["POST"])
@app.route("/rastro-api/harness/run-alert", methods=["POST"])
@require_auth(is_api=True)
def harness_run_alert():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    alert_id = str(body.get("alert_id") or "").strip()
    if not alert_id:
        return jsonify({"error": "alert_id is required"}), 400
    res = ch_query(
        "SELECT toString(a.ts) AS ts, alert_id, rule_id, rule_level, rule_description, rule_groups, mitre_ids, "
        "agent_name, source, source_ip, src_ip, dst_ip, src_mac, dst_mac, det_id, det_title, det_category, "
        "det_risk_score, det_cef_severity, det_url, det_description, full_log "
        "FROM rastrosoc.alerts AS a WHERE alert_id = {aid:String} LIMIT 1",
        {"aid": alert_id},
    )
    rows = res.get("data") or []
    if not rows:
        return jsonify({"error": "Alert not found in ClickHouse"}), 404
    try:
        out = run_agentic_pipeline(rows[0], cfg, actor=request.rastro_user, force_investigate=bool(body.get("force_investigate", True)), is_auto=False)
        return jsonify({"ok": True, **out})
    except Exception as e:
        return jsonify({"error": str(e)}), 502


@app.route("/rastro-api/ai/chat", methods=["POST"])
@require_auth(is_api=True)
def ai_chat():
    cfg = load_config()
    ai = cfg.get("ai") or {}
    body = request.get_json(silent=True) or {}
    user_msg = (body.get("message") or "").strip()
    skill_name = (body.get("skill") or "extrahop-triage").strip()
    tenant_id = str(body.get("tenant_id") or "rastro-hq").strip()
    web_mode = str(body.get("web_fallback_mode") or (cfg.get("web_intel") or {}).get("mode") or "auto").strip().lower()
    if not user_msg:
        return jsonify({"error": "message is required"}), 400

    ip_match = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", user_msg)
    where_sql, params = build_where_clause(ip_match[0] if ip_match else "", "24h")
    stats = ch_query(
        f"SELECT count() AS total, countIf(rule_level>=12) AS crit, countIf(rule_level>=8 AND rule_level<12) AS high, "
        f"countIf(lower(source) IN ('ndr', 'extrahop')) AS extrahop FROM rastrosoc.alerts AS a {where_sql}",
        params,
    ).get("data", [{}])[0]
    recent = ch_query(
        f"SELECT toString(a.ts) AS ts, alert_id, rule_id, rule_level, source, source_ip, src_ip, dst_ip, dst_mac, det_title, det_risk_score, rule_description "
        f"FROM rastrosoc.alerts AS a {where_sql} ORDER BY a.ts DESC LIMIT 12",
        params,
    ).get("data", [])

    rag_res = {"hits": [], "best_score": 0.0, "total_docs_searched": 0}
    try:
        rag_res = rag_web_engine.search_rag_chunks(ch_query, user_msg, tenant_id=tenant_id, top_k=4)
    except Exception:
        pass
    rag_hits = rag_res.get("hits") or []

    web_results = []
    web_reason = "skipped"
    do_web, web_reason = rag_web_engine.should_trigger_web_fallback(user_msg, rag_res, mode=web_mode)
    if do_web and (cfg.get("web_intel") or {}).get("enabled", True):
        dec_w, _ = evaluate_policy_gate("web_search_intel", 0, user_msg[:60], cfg, tenant_id=tenant_id, actor_role=resolve_user_rbac(request.rastro_user, cfg)["role"])
        if not dec_w.startswith("BLOCKED"):
            wres = rag_web_engine.web_search_intel(user_msg, cfg=cfg, max_results=5)
            web_results = wres.get("results") or []

    if not ai.get("enabled"):
        lines = [
            f"AI Endpoint not configured in Settings — showing live **ClickHouse (24h)**, **RAG Knowledge Base**, and **Live Internet Fallback** (`{web_reason}`):",
            f"- **Telemetry (24h):** `{stats.get('total', 0)}` alerts (`{stats.get('crit', 0)}` critical, `{stats.get('high', 0)}` high, `{stats.get('extrahop', 0)}` NDR).",
        ]
        if rag_hits:
            lines.append("- **RAG Documents Matched:** " + "; ".join(f"{h['doc_title']} ({h['score']})" for h in rag_hits))
        if web_results:
            lines.append("- **Live Internet Threat Intel:**\n" + "\n".join(f"  - [{w['source']}] [{w['title']}]({w['url']}): {w['snippet'][:180]}" for w in web_results[:4]))
        lines.append("\nConfigure an AI Endpoint in **Settings -> AI Model Portfolio** for full LLM synthesis.")
        reply_txt = "\n".join(lines)
        return jsonify({
            "reply": reply_txt,
            "reply_html": md_to_html(reply_txt),
            "ai_configured": False,
            "context_count": len(recent),
            "rag_hits": rag_hits,
            "web_results": web_results,
            "web_triggered_reason": web_reason,
            "usage": {"total_tokens": 0, "cost_usd": 0},
        })

    for r in recent:
        r["ts_wib"] = utc_str_to_wib(r.get("ts"))

    lang_note = (
        "Respond in Indonesian (Bahasa Indonesia). Express all event times in WIB (Asia/Jakarta, UTC+7) and cite RAG doc titles / Web URLs if used."
        if ai.get("language", "id") == "id"
        else "Respond in English. Express all event times in WIB (Asia/Jakarta, UTC+7) and cite RAG doc titles / Web URLs if used."
    )
    skill_txt = read_skill_content(skill_name)
    sys_msg = (ai.get("system_prompt") or DEFAULT_CONFIG["ai"]["system_prompt"]) + "\n" + skill_txt + "\n" + lang_note
    user_payload = f"Question: {user_msg}\n\n24h Stats: {json.dumps(stats)}\nRecent Matching Alerts:\n{json.dumps(recent, ensure_ascii=False)[:3500]}"
    if rag_hits:
        user_payload += "\n\nInternal RAG Knowledge Base Documents:\n" + json.dumps(rag_hits, ensure_ascii=False)[:2200]
    if web_results:
        user_payload += f"\n\nLive Internet Search Fallback ({web_reason}):\n" + json.dumps(web_results, ensure_ascii=False)[:2200]
    try:
        reply, latency_ms, model_used, usage = call_llm_metered(
            "investigation", "copilot_chat",
            [
                {"role": "system", "content": sys_msg},
                {"role": "user", "content": user_payload},
            ],
            cfg, json_mode=False, actor=request.rastro_user,
        )
        append_audit("copilot_chat", request.rastro_user, "copilot_chat", "chat_query", target=skill_name, policy_decision="ALLOW_TIER0_READ", details={"usage": usage, "rag": len(rag_hits), "web": len(web_results)})
        return jsonify({
            "reply": reply,
            "reply_html": md_to_html(reply),
            "latency_ms": latency_ms,
            "model": model_used,
            "ai_configured": True,
            "context_count": len(recent),
            "rag_hits": rag_hits,
            "web_results": web_results,
            "web_triggered_reason": web_reason,
            "usage": usage,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 502


@app.route("/rastro-api/ai/executive-report", methods=["POST"])
@require_auth(is_api=True)
def executive_report():
    cfg = load_config()
    ai = cfg.get("ai") or {}
    body = request.get_json(silent=True) or {}
    time_range = body.get("range", "24h")
    where_sql, params = build_where_clause("", time_range)

    stats = ch_query(
        f"SELECT count() AS total, countIf(rule_level>=12) AS crit, countIf(rule_level>=8 AND rule_level<12) AS high, "
        f"countIf(rule_level>=5 AND rule_level<8) AS med, countIf(lower(source) IN ('ndr', 'extrahop')) AS extrahop "
        f"FROM rastrosoc.alerts AS a {where_sql}",
        params,
    ).get("data", [{}])[0]
    top_det = ch_query(
        f"SELECT if(det_title!='', det_title, rule_description) AS title, max(rule_level) AS max_lvl, count() AS cnt "
        f"FROM rastrosoc.alerts AS a {where_sql} GROUP BY title ORDER BY cnt DESC LIMIT 10",
        params,
    ).get("data", [])
    top_src = ch_query(
        f"SELECT src_ip, count() AS cnt FROM rastrosoc.alerts AS a {where_sql} GROUP BY src_ip HAVING src_ip!='' ORDER BY cnt DESC LIMIT 8",
        params,
    ).get("data", [])

    if ai.get("enabled"):
        lang_note = (
            "Write in Indonesian (Bahasa Indonesia). Reference all event timestamps in WIB (Asia/Jakarta, UTC+7)."
            if ai.get("language", "id") == "id"
            else "Write in English. Reference all event timestamps in WIB (Asia/Jakarta, UTC+7)."
        )
        skill_txt = read_skill_content("executive-briefing")
        try:
            report_md, latency_ms, model_used, usage = call_llm_metered(
                "triage", "exec_report_agent",
                [
                    {"role": "system", "content": f"You are Rastro AI Advisor writing an Executive SOC Briefing.\n{skill_txt}\n{lang_note}"},
                    {"role": "user", "content": f"Window: {time_range}\nStats: {json.dumps(stats)}\nTop Detections: {json.dumps(top_det)}\nTop Source IPs: {json.dumps(top_src)}"},
                ],
                cfg, json_mode=False, actor=request.rastro_user,
            )
            return jsonify({"report": report_md, "report_html": md_to_html(report_md), "ai_generated": True, "latency_ms": latency_ms, "model": model_used, "stats": stats, "usage": usage})
        except Exception:
            pass

    lines = [
        f"# RastroSOC — Executive Security Briefing ({time_range})",
        f"- **Total Alerts:** {stats.get('total', 0)} (Critical: {stats.get('crit', 0)}, High: {stats.get('high', 0)}, Medium: {stats.get('med', 0)})",
        f"- **ExtraHop NDR Detections:** {stats.get('extrahop', 0)}",
        "",
        "## Top Detections / Rules",
    ]
    for r in top_det:
        lines.append(f"- `{r['cnt']}x` (Max Level {r['max_lvl']}): {r['title']}")
    lines.append("\n## Top Source IPs")
    for s in top_src:
        lines.append(f"- `{s['src_ip']}` ({s['cnt']} events)")
    rep_md = "\n".join(lines)
    return jsonify({"report": rep_md, "report_html": md_to_html(rep_md), "ai_generated": False, "stats": stats})


@app.route("/rastro-api/skills", methods=["GET", "POST"])
@require_auth(is_api=True)
def get_skills():
    if request.method == "GET":
        return jsonify({"skills": list_skill_files(), "templates": SKILL_TEMPLATES})
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    raw_name = str(body.get("name") or "").strip().lower().replace(".md", "")
    safe = re.sub(r"[^a-z0-9_-]+", "-", raw_name).strip("-")
    if not safe:
        return jsonify({"error": "Valid skill name is required"}), 400
    tpl_key = str(body.get("template") or "").strip()
    content = str(body.get("content") or "").strip() or SKILL_TEMPLATES.get(tpl_key) or SKILL_TEMPLATES["triage"]
    os.makedirs(SKILLS_DIR, exist_ok=True)
    p = os.path.join(SKILLS_DIR, f"{safe}.md")
    with open(p, "w", encoding="utf-8") as f:
        f.write(content)
    append_audit("skill_create", request.rastro_user, "human", "create_skill", target=safe, policy_decision="ALLOW")
    return jsonify({"ok": True, "name": safe, "content": content})


@app.route("/rastro-api/skills/<name>", methods=["GET", "POST", "DELETE"])
@require_auth(is_api=True)
def skill_detail(name):
    safe = re.sub(r"[^a-zA-Z0-9_-]", "", name or "")
    if not safe:
        return jsonify({"error": "Invalid skill name"}), 400
    p = os.path.join(SKILLS_DIR, f"{safe}.md")
    if request.method == "GET":
        if not os.path.isfile(p):
            return jsonify({"error": "Not found"}), 404
        return jsonify({"name": safe, "content": read_skill_content(safe)})
    if request.method == "DELETE":
        if not os.path.isfile(p):
            return jsonify({"error": "Not found"}), 404
        os.remove(p)
        append_audit("skill_delete", request.rastro_user, "human", "delete_skill", target=safe, policy_decision="ALLOW")
        return jsonify({"ok": True, "deleted": safe})
    content = (request.get_json(silent=True) or {}).get("content", "")
    os.makedirs(SKILLS_DIR, exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(content)
    append_audit("skill_update", request.rastro_user, "human", "update_skill", target=safe, policy_decision="ALLOW")
    return jsonify({"ok": True, "name": safe})


# ------------------------------------------------------------------ FinOps, HITL, Shadow Eval, Governance
@app.route("/rastro-api/finops/summary")
@require_auth(is_api=True)
def finops_summary():
    cfg = load_config()
    days = max(1, min(30, int(request.args.get("days", 7))))
    budget = check_budget_status(cfg)
    totals = ch_query(
        f"SELECT count() AS calls, countIf(cache_hit=1) AS cache_hits, "
        f"coalesce(sum(prompt_tokens),0) AS prompt_tokens, coalesce(sum(cached_tokens),0) AS cached_tokens, "
        f"coalesce(sum(completion_tokens),0) AS completion_tokens, coalesce(sum(total_tokens),0) AS total_tokens, "
        f"coalesce(sum(estimated_cost_usd),0.0) AS cost_usd "
        f"FROM rastrosoc.token_usage WHERE ts >= now('UTC') - INTERVAL {days} DAY"
    ).get("data", [{}])[0]
    by_agent = ch_query(
        f"SELECT agent_name, count() AS calls, sum(total_tokens) AS tokens, round(sum(estimated_cost_usd),6) AS cost_usd "
        f"FROM rastrosoc.token_usage WHERE ts >= now('UTC') - INTERVAL {days} DAY GROUP BY agent_name ORDER BY tokens DESC"
    ).get("data", [])
    by_model = ch_query(
        f"SELECT model, count() AS calls, sum(total_tokens) AS tokens, round(sum(estimated_cost_usd),6) AS cost_usd "
        f"FROM rastrosoc.token_usage WHERE ts >= now('UTC') - INTERVAL {days} DAY GROUP BY model ORDER BY tokens DESC"
    ).get("data", [])
    daily = ch_query(
        f"SELECT toString(toDate(tu.ts)) AS day, sum(total_tokens) AS tokens, round(sum(estimated_cost_usd),6) AS cost_usd, count() AS calls "
        f"FROM rastrosoc.token_usage AS tu WHERE tu.ts >= now('UTC') - INTERVAL {days} DAY GROUP BY day ORDER BY day ASC"
    ).get("data", [])
    return jsonify({"budget": budget, "totals": totals, "by_agent": by_agent, "by_model": by_model, "daily": daily})


@app.route("/rastro-api/approvals")
@require_auth(is_api=True)
def list_approvals():
    # Mark expired pending items
    try:
        exp_rows = ch_query(
            "SELECT id, toString(created_at) AS created_at, toString(expires_at) AS expires_at, alert_id, detection_id, title, src_ip, dst_ip, "
            "action_tier, action_type, target, proposed_params, ai_verdict, ai_confidence, ai_summary, cited_evidence "
            "FROM rastrosoc.approval_queue FINAL WHERE status = 'PENDING' AND expires_at <= now('UTC')"
        ).get("data", [])
        if exp_rows:
            now_s = utc_now_ms()
            upd = [{**r, "status": "EXPIRED", "decided_by": "ttl-expiry", "decided_at": now_s, "decision_note": "Approval window expired", "human_verdict": "", "execution_result": ""} for r in exp_rows]
            ch_insert("rastrosoc.approval_queue", upd)
    except Exception:
        pass

    res = ch_query(
        "SELECT id, toString(aq.created_at) AS created_at, toString(aq.expires_at) AS expires_at, alert_id, detection_id, title, src_ip, dst_ip, "
        "action_tier, action_type, target, proposed_params, ai_verdict, ai_confidence, ai_summary, cited_evidence, "
        "status, decided_by, toString(aq.decided_at) AS decided_at, decision_note, human_verdict, execution_result "
        "FROM rastrosoc.approval_queue AS aq FINAL ORDER BY aq.created_at DESC LIMIT 80"
    )
    items = res.get("data") or []
    for x in items:
        x["created_at_wib"] = utc_str_to_wib(x.get("created_at"))
        x["expires_at_wib"] = utc_str_to_wib(x.get("expires_at"))
        x["decided_at_wib"] = utc_str_to_wib(x.get("decided_at"))
    pending_cnt = sum(1 for x in items if x.get("status") == "PENDING")
    return jsonify({"approvals": items, "pending_count": pending_cnt})


@app.route("/rastro-api/approvals/<aid>/decide", methods=["POST"])
@require_auth(is_api=True)
def decide_approval(aid):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "approve_containment"):
        return jsonify({"error": "RBAC forbidden: requires containment_approver role"}), 403
    pcfg = cfg.get("policy") or {}
    body = request.get_json(silent=True) or {}
    decision = str(body.get("decision") or "").lower().strip()
    human_verdict = str(body.get("human_verdict") or ("True Positive" if decision == "approve" else "False Positive")).strip()
    note = str(body.get("note") or "").strip()
    if decision not in ("approve", "reject"):
        return jsonify({"error": "decision must be 'approve' or 'reject'"}), 400

    res = ch_query(
        "SELECT id, toString(aq.created_at) AS created_at, toString(aq.expires_at) AS expires_at, alert_id, detection_id, title, src_ip, dst_ip, "
        "action_tier, action_type, target, proposed_params, ai_verdict, ai_confidence, ai_summary, cited_evidence, status "
        "FROM rastrosoc.approval_queue AS aq FINAL WHERE id = {id:String} LIMIT 1",
        {"id": aid},
    )
    rows = res.get("data") or []
    if not rows:
        return jsonify({"error": "Approval item not found"}), 404
    cur = rows[0]

    now_s = utc_now_ms()
    new_status = "APPROVED" if decision == "approve" else "REJECTED"
    exec_result = "Rejected by human analyst"
    p_decision = "HUMAN_REJECTED"

    if decision == "approve":
        pg_dec, pg_reason = evaluate_policy_gate(cur["action_type"], int(cur["action_tier"]), cur["target"], cfg)
        if pg_dec.startswith("BLOCKED"):
            return jsonify({"error": f"Blocked by Policy Gate: {pg_reason}"}), 403
        p_decision = "HUMAN_APPROVED"
        if cur["action_type"] == "exposure_remediation":
            try:
                p_obj = json.loads(cur.get("proposed_params") or "{}")
            except Exception:
                p_obj = {}
            rem_cmd = str(p_obj.get("command") or "").strip()
            mode = pcfg.get("response_execution_mode", "live")
            if mode == "live" and rem_cmd and cur["target"]:
                sess = create_rtr_session(cfg, ch_insert, cur["target"], request.rastro_user)
                rtr_res = execute_rtr_command(cfg, ch_query, ch_insert, evaluate_policy_gate, append_audit, sess["session_id"], cur["target"], f"run {rem_cmd}", request.rastro_user, resolve_user_rbac(request.rastro_user, cfg), bypass_two_person=True)
                exec_result = f"RTR execution exit={rtr_res.get('exit_code')}: {(rtr_res.get('stdout') or rtr_res.get('stderr') or '')[:220]}"
            else:
                exec_result = f"[{mode}] Approved exposure remediation for {cur['target']}: {rem_cmd[:180]}"
        else:
            exec_result = execute_live_containment(cur["action_type"], cur["target"], aid, request.rastro_user, cfg)
        wh_url = (pcfg.get("response_webhook_url") or "").strip()
        mode = pcfg.get("response_execution_mode", "live")
        if mode == "live" and wh_url:
            try:
                r = requests.post(wh_url, json={"approval_id": aid, "action_type": cur["action_type"], "target": cur["target"], "approved_by": request.rastro_user}, timeout=8)
                exec_result += f" | legacy_wh: HTTP {r.status_code}"
            except Exception as e:
                exec_result += f" | legacy_wh err: {e}"

    updated = {
        **cur,
        "status": new_status,
        "decided_by": request.rastro_user,
        "decided_at": now_s,
        "decision_note": note,
        "human_verdict": human_verdict,
        "execution_result": exec_result,
    }
    ch_insert("rastrosoc.approval_queue", [updated])

    # Score Shadow Evaluation
    ai_pos = cur["ai_verdict"] in ("True Positive", "Suspicious")
    hum_pos = human_verdict == "True Positive"
    agreed = 1 if (ai_pos == hum_pos) else 0
    ch_insert("rastrosoc.eval_shadow", [{
        "ts": now_s,
        "alert_id": cur["alert_id"],
        "approval_id": aid,
        "title": cur["title"],
        "ai_verdict": cur["ai_verdict"],
        "ai_confidence": int(cur["ai_confidence"]),
        "human_verdict": human_verdict,
        "agreed": agreed,
        "agent_stage": "investigation" if int(cur["action_tier"]) >= 2 else "triage",
        "model_used": (cfg.get("ai") or {}).get("model", "deterministic"),
        "notes": note,
    }])

    append_audit(
        "hitl_decision", request.rastro_user, "human", f"{decision}:{cur['action_type']}",
        target=cur["target"], policy_decision=p_decision, evidence_refs=cur["alert_id"],
        details={"approval_id": aid, "human_verdict": human_verdict, "agreed": agreed, "execution_result": exec_result},
    )
    return jsonify({"ok": True, "approval": updated, "agreed": agreed})


@app.route("/rastro-api/eval/summary")
@require_auth(is_api=True)
def eval_summary():
    agg = ch_query(
        "SELECT count() AS total_scored, countIf(agreed=1) AS agreed_cnt, "
        "countIf(ai_verdict='Likely Benign' AND human_verdict='True Positive') AS false_negatives, "
        "countIf(human_verdict='True Positive') AS human_tp "
        "FROM rastrosoc.eval_shadow"
    ).get("data", [{}])[0]
    total = int(agg.get("total_scored") or 0)
    agreed = int(agg.get("agreed_cnt") or 0)
    recent = ch_query(
        "SELECT toString(es.ts) AS ts, alert_id, approval_id, title, ai_verdict, ai_confidence, human_verdict, agreed, agent_stage, model_used, notes "
        "FROM rastrosoc.eval_shadow AS es ORDER BY es.ts DESC LIMIT 30"
    ).get("data", [])
    for r in recent:
        r["ts_wib"] = utc_str_to_wib(r.get("ts"))
    return jsonify({
        "total_scored": total,
        "agreed_count": agreed,
        "agreement_pct": round((agreed / total * 100.0), 1) if total > 0 else 0.0,
        "false_negatives": int(agg.get("false_negatives") or 0),
        "human_true_positives": int(agg.get("human_tp") or 0),
        "recent": recent,
    })


@app.route("/rastro-api/audit")
@require_auth(is_api=True)
def get_audit():
    res = ch_query(
        "SELECT seq, toString(al.ts) AS ts, event_type, actor, agent_name, action, target, policy_decision, prompt_hash, evidence_refs, details_json, prev_hash, entry_hash "
        "FROM rastrosoc.audit_ledger AS al ORDER BY seq DESC LIMIT 80"
    )
    entries = res.get("data") or []
    for e in entries:
        e["ts_wib"] = utc_str_to_wib(e.get("ts"))
    return jsonify({"entries": entries})


def _verify_audit_chain():
    rows = ch_query(
        "SELECT seq, toString(al.ts) AS ts, event_type, actor, agent_name, action, target, policy_decision, prompt_hash, evidence_refs, details_json, prev_hash, entry_hash "
        "FROM rastrosoc.audit_ledger AS al ORDER BY seq ASC"
    ).get("data", [])
    broken = []
    expected_prev = "0" * 64
    for r in rows:
        if r["prev_hash"] != expected_prev:
            broken.append({"seq": r["seq"], "reason": "prev_hash mismatch"})
        calc = compute_audit_hash(
            r["prev_hash"], r["ts"], r["event_type"], r["actor"], r["agent_name"],
            r["action"], r["target"], r["policy_decision"], r["prompt_hash"],
            r["evidence_refs"], r["details_json"],
        )
        if calc != r["entry_hash"]:
            broken.append({"seq": r["seq"], "reason": "entry_hash tamper detected"})
        expected_prev = r["entry_hash"]
    return {"valid": len(broken) == 0, "checked": len(rows), "broken": broken}


@app.route("/rastro-api/audit/verify")
@require_auth(is_api=True)
def verify_audit():
    return jsonify(_verify_audit_chain())


@app.route("/rastro-api/policy/safe-stop", methods=["POST"])
@require_auth(is_api=True)
def toggle_safe_stop():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    val = bool(body.get("safe_stop"))
    reason = str(body.get("reason") or "Manual toggle from Governance UI")
    cfg["policy"]["safe_stop"] = val
    save_config(cfg)
    _cache_invalidate("health:")
    append_audit("safe_stop_toggle", request.rastro_user, "human", f"safe_stop={val}", target="global", policy_decision="SAFE_STOP_ON" if val else "SAFE_STOP_OFF", details={"reason": reason})
    return jsonify({"ok": True, "safe_stop": val})


@app.route("/rastro-api/harness/hunt", methods=["POST"])
@require_auth(is_api=True)
def run_threat_hunt():
    cfg = load_config()
    ai = cfg.get("ai") or {}
    body = request.get_json(silent=True) or {}
    window = body.get("range", "24h")
    where_sql, params = build_where_clause("", window)

    offenders = ch_query(
        f"SELECT src_ip, count() AS events, uniqExact(rule_id) AS unique_rules, max(rule_level) AS max_lvl, max(det_risk_score) AS max_risk "
        f"FROM rastrosoc.alerts AS a {where_sql} GROUP BY src_ip HAVING src_ip != '' ORDER BY max_risk DESC, events DESC LIMIT 10",
        params,
    ).get("data", [])
    macs = ch_query(
        f"SELECT dst_mac, count() AS events, uniqExact(src_ip) AS unique_src_ips FROM rastrosoc.alerts AS a {where_sql} "
        f"GROUP BY dst_mac HAVING dst_mac != '' ORDER BY events DESC LIMIT 10",
        params,
    ).get("data", [])
    mitre_dist = ch_query(
        f"SELECT arrayJoin(mitre_ids) AS mitre_id, count() AS cnt FROM rastrosoc.alerts AS a {where_sql} GROUP BY mitre_id ORDER BY cnt DESC LIMIT 10",
        params,
    ).get("data", [])

    report = None
    usage = {"total_tokens": 0, "cost_usd": 0.0}
    if ai.get("enabled"):
        skill_txt = read_skill_content("lateral-movement-hunt")
        try:
            report, _, _, usage = call_llm_metered(
                "investigation", "hunting_agent",
                [
                    {"role": "system", "content": f"You are Rastro Threat Hunting Agent.\n{skill_txt}"},
                    {"role": "user", "content": f"Analyze these {window} hunting aggregates and highlight anomalies, multi-rule hosts, and recommended hunts:\nOffenders: {json.dumps(offenders)}\nL2 MACs: {json.dumps(macs)}\nMITRE: {json.dumps(mitre_dist)}"},
                ],
                cfg, json_mode=False, actor=request.rastro_user,
            )
        except Exception as e:
            report = f"AI Hunt fallback ({e})"

    if not report:
        report = (
            f"Deterministic Threat Hunt ({window}):\n"
            f"- Top Offender IPs analyzed: {len(offenders)}\n"
            f"- L2 MAC targets seen: {len(macs)}\n"
            f"- Active MITRE Techniques: {', '.join(m['mitre_id'] + '(' + str(m['cnt']) + ')' for m in mitre_dist) or 'None'}"
        )

    append_audit("threat_hunt", request.rastro_user, "hunting_agent", "run_hunt", target=window, policy_decision="ALLOW_TIER0_READ", details={"offenders": len(offenders), "usage": usage})
    return jsonify({"ok": True, "range": window, "offenders": offenders, "macs": macs, "mitre": mitre_dist, "report": report, "usage": usage})


# ------------------------------------------------------------------ Internal Alert Hook
@app.route("/rastro-api/internal/alert-hook", methods=["POST"])
def internal_alert_hook():
    cfg = load_config()
    tok = request.headers.get("X-Rastro-Hook-Token", "")
    expected_tok = str(cfg.get("internal_hook_token") or "")
    if not tok or not expected_tok or not secrets.compare_digest(tok, expected_tok):
        return jsonify({"error": "Forbidden"}), 403

    alert = request.get_json(silent=True) or {}
    rule = alert.get("rule") or {}
    data = alert.get("data") or {}
    det = data.get("detection") or {}

    rule_id = str(rule.get("id") or "")
    rule_level = int(rule.get("level") or 0)
    src_ip = str(det.get("src_ip") or data.get("srcip") or "")
    dst_ip = str(det.get("dst_ip") or data.get("dstip") or "")
    title = str(det.get("title") or rule.get("description") or "")

    dedup_ttl = int((cfg.get("ai") or {}).get("dedup_ttl_seconds") or 900)
    dedup_key = f"{rule_id}:{det.get('id') or title}:{src_ip}:{dst_ip}"
    now = time.time()
    with _DEDUP_CACHE_LOCK:
        if _DEDUP_CACHE.get(dedup_key, 0) > now:
            deduped = True
        else:
            deduped = False
            _DEDUP_CACHE[dedup_key] = now + dedup_ttl
            if len(_DEDUP_CACHE) > 2048:
                for dk in [k for k, exp in _DEDUP_CACHE.items() if exp <= now]:
                    _DEDUP_CACHE.pop(dk, None)
                while len(_DEDUP_CACHE) > 2048:
                    _DEDUP_CACHE.pop(next(iter(_DEDUP_CACHE)), None)
    if deduped:
        record_token_usage("dedup_cache", "cache", "dedup", 0, 0, 0, 0.0, 0, cache_hit=1, alert_id=str(alert.get("id") or ""), user="auto_harness")
        return jsonify({"ok": True, "deduped": True})

    alert_row = {
        "ts": str(alert.get("timestamp") or utc_now_ms()),
        "alert_id": str(alert.get("id") or ""),
        "rule_id": rule_id,
        "rule_level": rule_level,
        "rule_description": str(rule.get("description") or ""),
        "mitre_ids": (rule.get("mitre") or {}).get("id") or [],
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_mac": str(det.get("src_mac") or ""),
        "dst_mac": str(det.get("dst_mac") or ""),
        "det_id": str(det.get("id") or ""),
        "det_title": title,
        "det_category": str(det.get("category") or ""),
        "det_risk_score": det.get("risk_score") or 0,
        "det_url": str(det.get("url") or ""),
        "det_description": str(det.get("description") or ""),
        "full_log": str(alert.get("full_log") or ""),
    }

    out = None
    ai_cfg = cfg.get("ai") or {}
    if ai_cfg.get("auto_triage_enabled") and rule_level >= int(ai_cfg.get("auto_triage_min_level", 5)):
        try:
            out = run_agentic_pipeline(alert_row, cfg, actor="auto_harness", force_investigate=False, is_auto=True)
        except Exception:
            out = None

    notif_res = []
    ncfg = cfg.get("notifications") or {}
    if ncfg.get("enabled") and rule_level >= int(ncfg.get("min_level", 10)):
        notif_res = dispatch_notifications(alert_row, (out or {}).get("advisory"), cfg, approval=(out or {}).get("approval"))

    return jsonify({"ok": True, "triaged": out is not None, "notifications": notif_res})


# ------------------------------------------------------------------ Seam Registry (Pull) & MITRE Matrix
@app.route("/rastro-api/mitre/matrix")
@require_auth(is_api=True)
def mitre_matrix_endpoint():
    time_range = request.args.get("range", "30d")
    ckey = f"mitre:{time_range}"
    cached = _cache_get(ckey, 6.0)
    if cached is not None:
        return jsonify(cached)
    res = build_mitre_matrix(ch_query, time_range=time_range)
    _cache_set(ckey, res)
    return jsonify(res)


@app.route("/rastro-api/seams", methods=["GET", "POST"])
@require_auth(is_api=True)
def seams_endpoint():
    cfg = load_config()
    seams = cfg.get("seams") or []
    if request.method == "GET":
        out = []
        for s in seams:
            c = dict(s)
            val = c.get("api_key", "")
            c["api_key_set"] = bool(val)
            c["api_key"] = mask_secret(val)
            eff_auth = connector_auth.resolve_effective_auth(s)
            c["auth"] = connector_auth.mask_auth_config(eff_auth)
            c["token_status"] = connector_auth.get_token_status(s)
            out.append(c)
        return jsonify({"seams": out})

    body = request.get_json(silent=True) or {}
    sid = re.sub(r"[^a-zA-Z0-9_-]", "", str(body.get("id") or "").strip())
    if not sid:
        sid = re.sub(r"[^a-z0-9]+", "-", str(body.get("name") or "seam").lower()).strip("-")[:24] + "-" + uuid.uuid4().hex[:4]

    existing = next((s for s in seams if s.get("id") == sid), None)
    new_key = str(body.get("api_key") or "").strip()
    if (new_key.startswith("****") or new_key == "__KEEP__") and existing:
        new_key = existing.get("api_key", "")

    proto = str(body.get("protocol") or (existing or {}).get("protocol") or "rest_api").strip()
    raw_auth = body.get("auth") if isinstance(body.get("auth"), dict) else None
    ex_auth = (existing or {}).get("auth") if isinstance((existing or {}).get("auth"), dict) else None
    leg_atype = str(body.get("auth_type") or (existing or {}).get("auth_type") or ("extrahop_apikey" if proto == "extrahop_api" else "bearer"))
    eff_auth = connector_auth.normalize_auth_config(
        raw_auth, existing_auth=ex_auth, legacy_auth_type=leg_atype, legacy_api_key=new_key
    )
    if eff_auth.get("type") == "static_token" and eff_auth.get("token"):
        new_key = eff_auth["token"]

    rec = {
        "id": sid,
        "category": str(body.get("category") or (existing or {}).get("category") or "EDR"),
        "name": str(body.get("name") or (existing or {}).get("name") or sid),
        "ip": str(body.get("ip") if "ip" in body else (existing or {}).get("ip", "")).strip(),
        "base_url": str(body.get("base_url") if "base_url" in body else (existing or {}).get("base_url", "")).strip(),
        "protocol": proto,
        "auth_type": str(eff_auth.get("type") or leg_atype),
        "auth": eff_auth,
        "api_key": new_key,
        "http_method": str(body.get("http_method") or (existing or {}).get("http_method") or "GET").strip().upper(),
        "query_path": str(body.get("query_path") if "query_path" in body else (existing or {}).get("query_path", "/api/v1/hosts?ip={indicator}")).strip(),
        "request_body_template": str(body.get("request_body_template") if "request_body_template" in body else (existing or {}).get("request_body_template", "")),
        "mcp_tool_name": str(body.get("mcp_tool_name") if "mcp_tool_name" in body else (existing or {}).get("mcp_tool_name", "get_host_timeline")).strip(),
        "mcp_args_template": str(body.get("mcp_args_template") if "mcp_args_template" in body else (existing or {}).get("mcp_args_template", '{"ip": "{indicator}"}')),
        "verify_tls": bool(body.get("verify_tls") if "verify_tls" in body else (existing or {}).get("verify_tls", True)),
        "enabled": bool(body.get("enabled") if "enabled" in body else (existing or {}).get("enabled", True)),
        "notes": str(body.get("notes") if "notes" in body else (existing or {}).get("notes", "")).strip(),
    }
    connector_auth.clear_token_cache(sid)
    if existing:
        cfg["seams"] = [rec if s.get("id") == sid else s for s in seams]
    else:
        cfg["seams"] = seams + [rec]
    save_config(cfg)
    append_audit("seam_registry", request.rastro_user, "human", "upsert_seam", target=sid, policy_decision="ALLOW", details={"category": rec["category"], "protocol": rec["protocol"], "auth_type": rec["auth"]["type"], "ip": rec["ip"], "enabled": rec["enabled"]})
    return jsonify({"ok": True, "id": sid, "auth_type": rec["auth"]["type"]})


@app.route("/rastro-api/seams/<sid>/test-auth", methods=["POST"])
@require_auth(is_api=True)
def test_seam_auth(sid):
    cfg = load_config()
    seam = next((s for s in (cfg.get("seams") or []) if s.get("id") == sid), None)
    if not seam:
        return jsonify({"error": "Seam not found"}), 404
    return jsonify(connector_auth.test_auth_flow(seam))


@app.route("/rastro-api/auth/test-connector", methods=["POST"])
@require_auth(is_api=True)
def test_connector_auth_inline():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    cid = str(body.get("id") or "").strip()
    existing = next((s for s in (cfg.get("seams") or []) if s.get("id") == cid), None)
    if not existing:
        existing = next((s for s in (cfg.get("mcp_servers") or []) if s.get("id") == cid), None)
    if not existing:
        existing = next((c for c in (cfg.get("response_connectors") or []) if c.get("id") == cid), None)
    raw_auth = body.get("auth") if isinstance(body.get("auth"), dict) else None
    ex_auth = (existing or {}).get("auth") if isinstance((existing or {}).get("auth"), dict) else None
    leg_tok = str(body.get("api_key") or body.get("auth_token") or "")
    if (leg_tok.startswith("****") or leg_tok == "__KEEP__") and existing:
        leg_tok = existing.get("api_key") or existing.get("auth_token") or ""
    eff_auth = connector_auth.normalize_auth_config(
        raw_auth, existing_auth=ex_auth, legacy_auth_type=body.get("auth_type", ""), legacy_api_key=leg_tok
    )
    tmp_cfg = {**body, "id": cid or "inline-test", "auth": eff_auth}
    return jsonify(connector_auth.test_auth_flow(tmp_cfg))


@app.route("/rastro-api/seams/<sid>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_seam(sid):
    cfg = load_config()
    before = len(cfg.get("seams") or [])
    cfg["seams"] = [s for s in (cfg.get("seams") or []) if s.get("id") != sid]
    save_config(cfg)
    append_audit("seam_registry", request.rastro_user, "human", "delete_seam", target=sid, policy_decision="ALLOW")
    return jsonify({"ok": True, "deleted": before - len(cfg["seams"])})


@app.route("/rastro-api/seams/<sid>/test", methods=["POST"])
@require_auth(is_api=True)
def test_seam(sid):
    cfg = load_config()
    seam = next((s for s in (cfg.get("seams") or []) if s.get("id") == sid), None)
    if not seam:
        return jsonify({"error": "Seam not found"}), 404
    ind = str((request.get_json(silent=True) or {}).get("indicator") or "").strip()
    if not ind:
        ind = _latest_alert_ip()
    if not ind:
        return jsonify({"error": "indicator is required (no telemetry IPs in ClickHouse yet)"}), 400
    res = pull_single_seam(seam, ind, cfg, ch_query, lookup_threat_intel)
    return jsonify(res)


@app.route("/rastro-api/seams/pull", methods=["POST"])
@require_auth(is_api=True)
def pull_seams_endpoint():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    ind = str(body.get("indicator") or "").strip()
    cats = body.get("categories")
    if not ind:
        return jsonify({"error": "indicator (IP, hostname, or user) is required"}), 400
    out = pull_from_seams(ind, cfg, ch_query, lookup_threat_intel, categories=cats)
    append_audit("seam_pull", request.rastro_user, "triage_hunt_agent", "pull_seams", target=ind, policy_decision="ALLOW_TIER0_READ", details={"seams_queried": len(out["seams"]), "total_ms": out["total_ms"]})
    return jsonify(out)


# ------------------------------------------------------------------ Correlations & Retrospection Engine
@app.route("/rastro-api/correlations/rules", methods=["GET", "POST"])
@require_auth(is_api=True)
def correlation_rules_endpoint():
    cfg = load_config()
    rules = list(cfg.get("correlation_rules") or DEFAULT_CORRELATION_RULES)
    if request.method == "GET":
        return jsonify({"rules": rules, "realtime_rules": ["101060", "101061", "101062", "101063", "101064", "101065", "101066", "101067", "101068"]})

    body = request.get_json(silent=True) or {}
    rid = re.sub(r"[^a-zA-Z0-9_-]", "", str(body.get("id") or "").strip())
    if not rid:
        rid = "corr-" + re.sub(r"[^a-z0-9]+", "-", str(body.get("name") or "custom").lower()).strip("-")[:24] + "-" + uuid.uuid4().hex[:4]

    existing = next((r for r in rules if r.get("id") == rid), None)

    def _as_list(val):
        if isinstance(val, list):
            return [str(x).strip() for x in val if str(x).strip()]
        if isinstance(val, str):
            return [x.strip() for x in val.split(",") if x.strip()]
        return []

    rec = {
        "id": rid,
        "name": str(body.get("name") or (existing or {}).get("name") or rid).strip(),
        "description": str(body.get("description") if "description" in body else (existing or {}).get("description", "")).strip(),
        "enabled": bool(body.get("enabled") if "enabled" in body else (existing or {}).get("enabled", True)),
        "rule_type": str(body.get("rule_type") or (existing or {}).get("rule_type") or "threshold").strip().lower(),
        "severity": str(body.get("severity") or (existing or {}).get("severity") or "high").strip().lower(),
        "window_minutes": max(1, int(body.get("window_minutes") if "window_minutes" in body else (existing or {}).get("window_minutes", 60))),
        "min_events": max(2, int(body.get("min_events") if "min_events" in body else (existing or {}).get("min_events", 2))),
        "min_distinct_tactics": max(1, int(body.get("min_distinct_tactics") if "min_distinct_tactics" in body else (existing or {}).get("min_distinct_tactics", 1))),
        "min_distinct_sources": max(1, int(body.get("min_distinct_sources") if "min_distinct_sources" in body else (existing or {}).get("min_distinct_sources", 1))),
        "min_rule_level": max(0, int(body.get("min_rule_level") if "min_rule_level" in body else (existing or {}).get("min_rule_level", 3))),
        "match_sources": _as_list(body.get("match_sources")) if "match_sources" in body else (existing or {}).get("match_sources", []),
        "match_tactics": _as_list(body.get("match_tactics")) if "match_tactics" in body else (existing or {}).get("match_tactics", []),
        "match_techniques": _as_list(body.get("match_techniques")) if "match_techniques" in body else (existing or {}).get("match_techniques", []),
        "match_rule_ids": _as_list(body.get("match_rule_ids")) if "match_rule_ids" in body else (existing or {}).get("match_rule_ids", []),
        "stage_a_tactics": _as_list(body.get("stage_a_tactics")) if "stage_a_tactics" in body else (existing or {}).get("stage_a_tactics", []),
        "stage_b_tactics": _as_list(body.get("stage_b_tactics")) if "stage_b_tactics" in body else (existing or {}).get("stage_b_tactics", []),
        "match_query": str(body.get("match_query") if "match_query" in body else (existing or {}).get("match_query", "")).strip(),
    }
    if existing:
        cfg["correlation_rules"] = [rec if r.get("id") == rid else r for r in rules]
    else:
        cfg["correlation_rules"] = rules + [rec]
    save_config(cfg)
    append_audit("correlation_rule", request.rastro_user, "human", "upsert_correlation_rule", target=rid, policy_decision="ALLOW", details={"rule_type": rec["rule_type"], "severity": rec["severity"], "enabled": rec["enabled"]})
    return jsonify({"ok": True, "rule": rec})


@app.route("/rastro-api/correlations/rules/<rid>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_correlation_rule(rid):
    cfg = load_config()
    rules = list(cfg.get("correlation_rules") or DEFAULT_CORRELATION_RULES)
    before = len(rules)
    cfg["correlation_rules"] = [r for r in rules if r.get("id") != rid]
    save_config(cfg)
    append_audit("correlation_rule", request.rastro_user, "human", "delete_correlation_rule", target=rid, policy_decision="ALLOW")
    return jsonify({"ok": True, "deleted": before - len(cfg["correlation_rules"])})


@app.route("/rastro-api/correlations/retrospect", methods=["POST"])
@require_auth(is_api=True)
def run_retrospection_endpoint():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    time_range = str(body.get("range") or "24h").strip()
    save_db = bool(body.get("save", True))
    rules = cfg.get("correlation_rules") or DEFAULT_CORRELATION_RULES
    out = run_retrospection(ch_query, ch_insert, rules, time_range=time_range, save=save_db)
    append_audit("retrospection", request.rastro_user, "correlation_engine", "run_retrospection", target=time_range, policy_decision="ALLOW_TIER0_READ", details={"scanned_events": out["scanned_events"], "incidents_found": out["incidents_found"]})
    return jsonify(out)


@app.route("/rastro-api/correlations/incidents")
@require_auth(is_api=True)
def list_correlated_incidents():
    rows = ch_query(
        """
        SELECT
            incident_id, toString(ci.created_at) AS created_at, rule_id, rule_name, severity,
            entity_ip, entity_host, sources, mitre_tactics, mitre_techniques,
            event_count, toString(ci.first_seen) AS first_seen, toString(ci.last_seen) AS last_seen,
            span_seconds, risk_score, story_summary, timeline_json, ai_analysis, status
        FROM rastrosoc.correlated_incidents AS ci FINAL
        ORDER BY ci.last_seen DESC
        LIMIT 100
        """
    ).get("data") or []

    incidents = []
    for r in rows:
        try:
            srcs = json.loads(r.get("sources") or "[]")
        except Exception:
            srcs = []
        try:
            tactics = json.loads(r.get("mitre_tactics") or "[]")
        except Exception:
            tactics = []
        try:
            techs = json.loads(r.get("mitre_techniques") or "[]")
        except Exception:
            techs = []
        try:
            tl = json.loads(r.get("timeline_json") or "[]")
        except Exception:
            tl = []
        incidents.append({
            "incident_id": r.get("incident_id"),
            "created_at": r.get("created_at"),
            "created_at_wib": utc_str_to_wib(r.get("created_at")),
            "rule_id": r.get("rule_id"),
            "rule_name": r.get("rule_name"),
            "severity": r.get("severity"),
            "entity_ip": r.get("entity_ip"),
            "entity_host": r.get("entity_host"),
            "sources": srcs,
            "mitre_tactics": tactics,
            "mitre_techniques": techs,
            "event_count": int(r.get("event_count") or 0),
            "first_seen": r.get("first_seen"),
            "last_seen": r.get("last_seen"),
            "first_seen_wib": utc_str_to_wib(r.get("first_seen")),
            "last_seen_wib": utc_str_to_wib(r.get("last_seen")),
            "span_seconds": int(r.get("span_seconds") or 0),
            "risk_score": int(r.get("risk_score") or 0),
            "story_summary": r.get("story_summary") or "",
            "timeline": tl,
            "ai_analysis": r.get("ai_analysis") or "",
            "status": r.get("status") or "open",
        })

    rt_rows = ch_query(
        """
        SELECT toString(a.ts) AS ts, alert_id, rule_id, rule_level, rule_description, source, src_ip, dst_ip, mitre_ids
        FROM rastrosoc.alerts AS a
        WHERE rule_id IN ('101060','101061','101062','101063','101064','101065','101066','101067','101068')
        ORDER BY a.ts DESC
        LIMIT 25
        """
    ).get("data") or []
    for rt in rt_rows:
        rt["ts_wib"] = utc_str_to_wib(rt.get("ts"))

    return jsonify({"incidents": incidents, "count": len(incidents), "realtime_triggers": rt_rows})


@app.route("/rastro-api/correlations/analyze-story", methods=["POST"])
@require_auth(is_api=True)
def analyze_correlation_story():
    cfg = load_config()
    ai = cfg.get("ai") or {}
    body = request.get_json(silent=True) or {}
    inc_id = str(body.get("incident_id") or "").strip()
    inc = body.get("incident")

    if not inc and inc_id:
        safe_id = inc_id.replace("'", "")
        rows = ch_query(
            f"SELECT incident_id, rule_id, rule_name, severity, entity_ip, entity_host, sources, mitre_tactics, mitre_techniques, "
            f"event_count, toString(ci.first_seen) AS first_seen, toString(ci.last_seen) AS last_seen, span_seconds, risk_score, story_summary, timeline_json, status "
            f"FROM rastrosoc.correlated_incidents AS ci FINAL WHERE incident_id = '{safe_id}' LIMIT 1"
        ).get("data") or []
        if rows:
            r = rows[0]
            inc = {
                "incident_id": r["incident_id"],
                "rule_id": r["rule_id"],
                "rule_name": r["rule_name"],
                "severity": r["severity"],
                "entity_ip": r["entity_ip"],
                "entity_host": r["entity_host"],
                "sources": json.loads(r.get("sources") or "[]"),
                "mitre_tactics": json.loads(r.get("mitre_tactics") or "[]"),
                "mitre_techniques": json.loads(r.get("mitre_techniques") or "[]"),
                "event_count": int(r.get("event_count") or 0),
                "first_seen": r.get("first_seen"),
                "last_seen": r.get("last_seen"),
                "first_seen_wib": utc_str_to_wib(r.get("first_seen")),
                "last_seen_wib": utc_str_to_wib(r.get("last_seen")),
                "span_seconds": int(r.get("span_seconds") or 0),
                "risk_score": int(r.get("risk_score") or 0),
                "story_summary": r.get("story_summary") or "",
                "timeline": json.loads(r.get("timeline_json") or "[]"),
                "status": r.get("status") or "open",
            }

    if not inc:
        return jsonify({"error": "Incident not found"}), 404

    if not ai.get("enabled"):
        tl = inc.get("timeline") or []
        analysis_txt = (
            f"Retrospection Story Summary (Deterministic — AI Endpoint disabled):\n"
            f"- Rule: {inc.get('rule_name')} ({inc.get('rule_id')}) | Severity: {inc.get('severity')} | Risk: {inc.get('risk_score')}/100\n"
            f"- Window (WIB): {inc.get('first_seen_wib')} -> {inc.get('last_seen_wib')} ({inc.get('span_seconds')}s)\n"
            f"- Sources: {', '.join(inc.get('sources') or [])} | MITRE Tactics: {', '.join(inc.get('mitre_tactics') or ['Unmapped'])}\n"
            f"- Recommendation: Inspect first trigger ({tl[0]['title'] if tl else '-'}) and verify host {inc.get('entity_ip')} isolation/IAM logs. Enable AI in Settings for full root-cause synthesis."
        )
        return jsonify({"ok": True, "ai_generated": False, "incident_id": inc.get("incident_id"), "ai_analysis": analysis_txt, "ai_analysis_html": md_to_html(analysis_txt)})

    lang_note = (
        "Write in Indonesian (Bahasa Indonesia). Cite exact timestamps in WIB (UTC+7), source sensors, IPs, and MITRE techniques."
        if ai.get("language", "id") == "id"
        else "Write in English. Cite exact timestamps in WIB (UTC+7), source sensors, IPs, and MITRE techniques."
    )
    skill_txt = read_skill_content("extrahop-triage")
    sys_msg = (
        f"You are Rastro AI Incident Story Analyst. Reconstruct the attack chain chronologically from these correlated SIEM events, "
        f"explain root cause, assess blast radius, and propose concrete containment/remediation steps.\n{skill_txt}\n{lang_note}"
    )
    compact_inc = {
        "rule_name": inc.get("rule_name"),
        "severity": inc.get("severity"),
        "entity_ip": inc.get("entity_ip"),
        "sources": inc.get("sources"),
        "mitre_tactics": inc.get("mitre_tactics"),
        "mitre_techniques": inc.get("mitre_techniques"),
        "first_seen_wib": inc.get("first_seen_wib"),
        "last_seen_wib": inc.get("last_seen_wib"),
        "timeline": (inc.get("timeline") or [])[:15],
    }
    try:
        analysis_txt, latency_ms, model_used, usage = call_llm_metered(
            "investigation",
            "correlation_story_analyst",
            [
                {"role": "system", "content": sys_msg},
                {"role": "user", "content": f"Correlated Incident Story:\n{json.dumps(compact_inc, ensure_ascii=False)[:4500]}"},
            ],
            cfg,
            json_mode=False,
            actor=request.rastro_user,
        )
        if inc.get("incident_id"):
            ch_insert("rastrosoc.correlated_incidents", [{
                "incident_id": inc["incident_id"],
                "rule_id": inc.get("rule_id", ""),
                "rule_name": inc.get("rule_name", ""),
                "severity": inc.get("severity", "high"),
                "entity_ip": inc.get("entity_ip", ""),
                "entity_host": inc.get("entity_host", ""),
                "sources": json.dumps(inc.get("sources") or []),
                "mitre_tactics": json.dumps(inc.get("mitre_tactics") or []),
                "mitre_techniques": json.dumps(inc.get("mitre_techniques") or []),
                "event_count": int(inc.get("event_count") or 0),
                "first_seen": inc.get("first_seen") or utc_now_ms(),
                "last_seen": inc.get("last_seen") or utc_now_ms(),
                "span_seconds": int(inc.get("span_seconds") or 0),
                "risk_score": int(inc.get("risk_score") or 0),
                "story_summary": inc.get("story_summary") or "",
                "timeline_json": json.dumps(inc.get("timeline") or []),
                "ai_analysis": analysis_txt,
                "status": inc.get("status") or "open",
            }])
        append_audit("correlation_ai", request.rastro_user, "correlation_story_analyst", "analyze_story", target=inc.get("incident_id", ""), policy_decision="ALLOW_TIER0_READ", details={"usage": usage})
        return jsonify({"ok": True, "ai_generated": True, "incident_id": inc.get("incident_id"), "ai_analysis": analysis_txt, "ai_analysis_html": md_to_html(analysis_txt), "latency_ms": latency_ms, "model": model_used, "usage": usage})
    except Exception as e:
        return jsonify({"error": str(e)}), 502


# ------------------------------------------------------------------ Module #1-#7 Enterprise SOC APIs & Branded HTML Reports
@app.route("/rastro-api/cases", methods=["GET", "POST"])
@require_auth(is_api=True)
def cases_endpoint():
    cfg = load_config()
    if request.method == "GET":
        tid = request.args.get("tenant_id") or None
        return jsonify(list_cases(ch_query, tenant_id=tid))
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden: requires analyst or approver role"}), 403
    body = request.get_json(silent=True) or {}
    cid = "CASE-" + datetime.now(timezone.utc).strftime("%Y%m%d-") + str(uuid.uuid4())[:6].upper()
    rec = {
        "case_id": cid,
        "tenant_id": str(body.get("tenant_id") or "rastro-hq"),
        "title": str(body.get("title") or "Manual Security Case"),
        "severity": str(body.get("severity") or "high").lower(),
        "status": str(body.get("status") or "OPEN").upper(),
        "assignee": str(body.get("assignee") or request.rastro_user),
        "entity_ip": str(body.get("entity_ip") or ""),
        "sla_minutes": int(body.get("sla_minutes") or 60),
        "summary": str(body.get("summary") or ""),
        "ai_report_md": str(body.get("ai_report_md") or body.get("summary") or ""),
        "notes": [{"ts_wib": utc_str_to_wib(utc_now_ms()), "author": request.rastro_user, "note": "Investigation opened"}],
    }
    upsert_case(ch_insert, rec)
    inc_ids = body.get("incident_ids") or []
    al_ids = body.get("alert_ids") or []
    if inc_ids or al_ids:
        attach_detections_to_case(ch_query, ch_insert, cid, incident_ids=inc_ids, alert_ids=al_ids, actor=request.rastro_user)
    append_audit("case_mgmt", request.rastro_user, "human", "create_case", target=cid, policy_decision="ALLOW")
    return jsonify({"ok": True, "case": get_case(ch_query, cid)})


@app.route("/rastro-api/cases/from-incident", methods=["POST"])
@require_auth(is_api=True)
def case_from_incident_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    iid = str(body.get("incident_id") or "").strip()
    tid = str(body.get("tenant_id") or "rastro-hq").strip()
    if not iid:
        return jsonify({"error": "incident_id is required"}), 400
    c = create_case_from_incident(ch_query, ch_insert, iid, actor=request.rastro_user, tenant_id=tid)
    if not c:
        return jsonify({"error": "Correlated incident not found"}), 404
    append_audit("case_mgmt", request.rastro_user, "human", "escalate_incident_to_case", target=c["case_id"], policy_decision="ALLOW", evidence_refs=iid)
    return jsonify({"ok": True, "case": c})


@app.route("/rastro-api/cases/<cid>", methods=["GET", "PATCH", "DELETE"])
@require_auth(is_api=True)
def case_detail_endpoint(cid):
    cfg = load_config()
    if request.method == "GET":
        c = get_case(ch_query, cid)
        if not c:
            return jsonify({"error": "Case not found"}), 404
        return jsonify({"case": c})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    if request.method == "DELETE":
        c = get_case(ch_query, cid)
        if not c:
            return jsonify({"error": "Investigation not found"}), 404
        delete_case(ch_query, cid)
        append_audit("case_mgmt", request.rastro_user, "human", "delete_case", target=cid, policy_decision="ALLOW")
        return jsonify({"ok": True, "deleted": cid})
    body = request.get_json(silent=True) or {}
    c = update_case(ch_query, ch_insert, cid, body, actor=request.rastro_user)
    if not c:
        return jsonify({"error": "Case not found"}), 404
    append_audit("case_mgmt", request.rastro_user, "human", f"update_case:{c['status']}", target=cid, policy_decision="ALLOW")
    return jsonify({"ok": True, "case": c})


@app.route("/rastro-api/cases/<cid>/attach", methods=["POST"])
@require_auth(is_api=True)
def case_attach_detections_endpoint(cid):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    inc_ids = body.get("incident_ids") or []
    al_ids = body.get("alert_ids") or []
    if not inc_ids and not al_ids:
        return jsonify({"error": "incident_ids or alert_ids is required"}), 400
    c = attach_detections_to_case(ch_query, ch_insert, cid, incident_ids=inc_ids, alert_ids=al_ids, actor=request.rastro_user)
    if not c:
        return jsonify({"error": "Investigation not found"}), 404
    append_audit("case_mgmt", request.rastro_user, "human", "attach_detections", target=cid, policy_decision="ALLOW", evidence_refs=",".join(inc_ids or al_ids)[:120])
    return jsonify({"ok": True, "case": c})


@app.route("/rastro-api/cases/<cid>/detach", methods=["POST"])
@require_auth(is_api=True)
def case_detach_evidence_endpoint(cid):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    if "index" not in body:
        return jsonify({"error": "index is required"}), 400
    c = detach_evidence_from_case(ch_query, ch_insert, cid, int(body["index"]), actor=request.rastro_user)
    if not c:
        return jsonify({"error": "Investigation not found"}), 404
    append_audit("case_mgmt", request.rastro_user, "human", "detach_detection", target=cid, policy_decision="ALLOW")
    return jsonify({"ok": True, "case": c})


@app.route("/rastro-api/cases/<cid>/notes", methods=["POST"])
@require_auth(is_api=True)
def case_add_note_endpoint(cid):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    note = str((request.get_json(silent=True) or {}).get("note") or "").strip()
    if not note:
        return jsonify({"error": "note is required"}), 400
    c = update_case(ch_query, ch_insert, cid, {"note": note}, actor=request.rastro_user)
    if not c:
        return jsonify({"error": "Case not found"}), 404
    append_audit("case_mgmt", request.rastro_user, "human", "add_case_note", target=cid, policy_decision="ALLOW")
    return jsonify({"ok": True, "case": c})


@app.route("/rastro-api/reports/executive.html", methods=["GET", "POST"])
@require_auth(is_api=True)
def report_executive_html():
    cfg = load_config()
    ai = cfg.get("ai") or {}
    body = request.get_json(silent=True) or {}
    time_range = str(request.args.get("range") or body.get("range") or "24h")
    tenant_id = str(request.args.get("tenant_id") or body.get("tenant_id") or "rastro-hq")
    tenant_obj = next((t for t in (cfg.get("tenants") or DEFAULT_TENANTS) if t["id"] == tenant_id), DEFAULT_TENANTS[0])

    where_sql, params = build_where_clause("", time_range)
    stats = ch_query(
        f"SELECT count() AS total, countIf(rule_level>=12) AS crit, countIf(rule_level>=8 AND rule_level<12) AS high, "
        f"countIf(rule_level>=5 AND rule_level<8) AS med, countIf(lower(source) IN ('ndr', 'extrahop')) AS extrahop "
        f"FROM rastrosoc.alerts AS a {where_sql}",
        params,
    ).get("data", [{}])[0]
    top_det = ch_query(
        f"SELECT if(det_title!='', det_title, rule_description) AS title, max(rule_level) AS max_lvl, count() AS cnt "
        f"FROM rastrosoc.alerts AS a {where_sql} GROUP BY title ORDER BY cnt DESC LIMIT 10",
        params,
    ).get("data", [])
    top_src = ch_query(
        f"SELECT src_ip, count() AS cnt FROM rastrosoc.alerts AS a {where_sql} GROUP BY src_ip HAVING src_ip!='' ORDER BY cnt DESC LIMIT 8",
        params,
    ).get("data", [])
    timeline = build_wib_timeline(ch_query, where_sql, params, time_range)
    mitre_data = build_mitre_matrix(ch_query, time_range="30d")
    aud_rows = ch_query("SELECT seq, toString(al.ts) AS ts, event_type, actor, agent_name, action, target, policy_decision, prompt_hash, evidence_refs, details_json, prev_hash, entry_hash FROM rastrosoc.audit_ledger AS al ORDER BY seq ASC").get("data", [])
    comp = evaluate_tenant_compliance(ch_query, mitre_data, {"valid": True, "checked": len(aud_rows)}, cfg, tenant_id=tenant_id)

    ai_md = body.get("report_md") or ""
    usage_meta = body.get("usage") or {}
    if not ai_md and ai.get("enabled") and request.args.get("ai", "1") != "0":
        try:
            lang_note = "Write in Indonesian (Bahasa Indonesia). Cite WIB (UTC+7) timestamps." if ai.get("language", "id") == "id" else "Write in English. Cite WIB (UTC+7) timestamps."
            skill_txt = read_skill_content("executive-briefing")
            ai_md, _lat, mdl, u = call_llm_metered(
                "triage", "exec_report_html",
                [
                    {"role": "system", "content": f"You are Rastro AI Advisor writing an Executive SOC Briefing.\n{skill_txt}\n{lang_note}"},
                    {"role": "user", "content": f"Window: {time_range}\nStats: {json.dumps(stats)}\nTop Detections: {json.dumps(top_det[:6])}\nTop Source IPs: {json.dumps(top_src[:6])}"},
                ],
                cfg, json_mode=False, actor=request.rastro_user,
            )
            usage_meta = {**u, "model": mdl}
        except Exception:
            pass
    if not ai_md:
        ai_md = f"## Executive Summary ({time_range})\n- Total telemetry events: **{stats.get('total', 0)}** (**{stats.get('crit', 0)}** critical, **{stats.get('high', 0)}** high).\n- NDR ExtraHop detections: **{stats.get('extrahop', 0)}**."

    html_doc = render_executive_html_report(stats, top_det, top_src, timeline, mitre_data, comp, ai_md, usage_meta, time_range, tenant_name=tenant_obj["name"])
    resp = Response(html_doc, mimetype="text/html; charset=utf-8")
    if request.args.get("download") == "1":
        resp.headers["Content-Disposition"] = f'attachment; filename="rastro-executive-report-{time_range}.html"'
    return resp


@app.route("/rastro-api/reports/case/<cid>.html")
@require_auth(is_api=True)
def report_case_html(cid):
    c = get_case(ch_query, cid)
    if not c:
        return jsonify({"error": "Case not found"}), 404
    graph = build_attack_graph(ch_query, entity_ip=c.get("entity_ip", ""), incident_id=c.get("incident_id", ""), time_range="30d", theme="light")
    html_doc = render_case_html_report(c, graph["svg"], c.get("evidence") or [])
    resp = Response(html_doc, mimetype="text/html; charset=utf-8")
    if request.args.get("download") == "1":
        resp.headers["Content-Disposition"] = f'attachment; filename="rastro-{cid}.html"'
    return resp


_UNIFIED_REPORT_ALL_SECTIONS = ["siem", "edr", "exposure", "pqc", "cwpp", "mitre_soar", "governance"]


def _parse_report_days(raw_days=None, raw_range=None):
    """Parse customizable report timeframe (1, 7, 14, 21, 30, up to 90 days)."""
    if raw_days is not None and str(raw_days).strip() != "":
        try:
            d = int(str(raw_days).strip())
            return max(1, min(90, d))
        except Exception:
            pass
    rr = str(raw_range or "").strip().lower()
    if rr in ("24h", "1d", "15m", "1h", "6h"):
        return 1
    m = re.match(r"^(\d{1,2})d$", rr)
    if m:
        return max(1, min(90, int(m.group(1))))
    return 7


def _normalize_report_sections(sections):
    if not sections:
        return list(_UNIFIED_REPORT_ALL_SECTIONS)
    if isinstance(sections, str):
        raw_list = [s.strip().lower() for s in sections.split(",") if s.strip()]
    else:
        raw_list = [str(s).strip().lower() for s in sections if str(s).strip()]
    valid = [s for s in _UNIFIED_REPORT_ALL_SECTIONS if s in raw_list]
    return valid or list(_UNIFIED_REPORT_ALL_SECTIONS)


def _collect_unified_report(days=7, tenant_id="rastro-hq", sections=None, include_ai=False, actor="admin", cfg=None):
    """Aggregate live telemetry & posture across all RastroSOC modules for a customizable timeframe."""
    cfg = cfg or load_config()
    days = max(1, min(90, int(days or 7)))
    time_range = "24h" if days == 1 else f"{days}d"
    window_label = "Last 1 Day" if days == 1 else f"Last {days} Days"
    enabled = _normalize_report_sections(sections)
    enabled_set = set(enabled)

    tenant_obj = next((t for t in (cfg.get("tenants") or DEFAULT_TENANTS) if t["id"] == tenant_id), DEFAULT_TENANTS[0])
    tenant_cidrs = tenant_obj.get("cidrs")

    wib_tz = timezone(timedelta(hours=7))
    now_utc = datetime.now(timezone.utc)
    now_wib = now_utc.astimezone(wib_tz)
    start_wib = now_wib - timedelta(days=days)
    cutoff_utc_str = (now_utc - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")

    report = {
        "meta": {
            "days": days,
            "time_range": time_range,
            "window_label": window_label,
            "window_start_wib": start_wib.strftime("%Y-%m-%d %H:%M:%S WIB"),
            "window_end_wib": now_wib.strftime("%Y-%m-%d %H:%M:%S WIB"),
            "generated_wib": now_wib.strftime("%Y-%m-%d %H:%M:%S WIB"),
            "tenant_id": tenant_obj.get("id") or tenant_id,
            "tenant_name": tenant_obj.get("name") or "Rastro HQ",
            "sections": enabled,
        },
        "executive_kpis": {},
        "siem": {},
        "edr": {},
        "exposure": {},
        "pqc": {},
        "cwpp": {},
        "mitre_soar": {},
        "governance": {},
        "ai_narrative_md": "",
        "ai_usage": {},
    }

    # 1. SIEM & NDR
    siem_stats = {"total": 0, "crit": 0, "high": 0, "med": 0, "ndr_total": 0}
    if "siem" in enabled_set:
        try:
            where_sql, params = build_where_clause("", time_range)
            siem_stats = (ch_query(
                f"SELECT count() AS total, countIf(rule_level>=12) AS crit, "
                f"countIf(rule_level>=8 AND rule_level<12) AS high, "
                f"countIf(rule_level>=5 AND rule_level<8) AS med, "
                f"countIf(lower(source) IN ('ndr', 'extrahop')) AS ndr_total "
                f"FROM rastrosoc.alerts AS a {where_sql}",
                params,
            ).get("data") or [siem_stats])[0]
            source_breakdown = ch_query(
                f"SELECT lower(source) AS source, count() AS cnt "
                f"FROM rastrosoc.alerts AS a {where_sql} GROUP BY source ORDER BY cnt DESC LIMIT 12",
                params,
            ).get("data") or []
            top_detections = ch_query(
                f"SELECT if(det_title!='', det_title, rule_description) AS title, "
                f"max(rule_level) AS max_lvl, count() AS cnt "
                f"FROM rastrosoc.alerts AS a {where_sql} GROUP BY title ORDER BY cnt DESC LIMIT 15",
                params,
            ).get("data") or []
            timeline = build_wib_timeline(ch_query, where_sql, params, time_range)
            top_sources = compute_entity_risk_scores(ch_query, time_range=time_range, tenant_cidrs=tenant_cidrs)[:12]
            report["siem"] = {
                "stats": {k: int(v or 0) for k, v in siem_stats.items()},
                "source_breakdown": [{"source": r.get("source") or "unknown", "cnt": int(r.get("cnt") or 0)} for r in source_breakdown],
                "top_detections": [{"title": r.get("title") or "", "max_lvl": int(r.get("max_lvl") or 0), "cnt": int(r.get("cnt") or 0)} for r in top_detections],
                "top_sources": top_sources,
                "timeline": timeline,
            }
        except Exception as exc:
            report["siem"] = {"stats": siem_stats, "error": str(exc)}

    # 2. EDR Fleet, Process/Kernel Telemetry, IOA & RTR
    edr_total = edr_active = ioa_total_hits = 0
    if "edr" in enabled_set:
        try:
            edr_data = list_edr_agents(cfg)
            sensors = edr_data.get("sensors") or edr_data.get("agents") or []
            edr_total = len(sensors)
            edr_active = sum(1 for a in sensors if str(a.get("status", "")).lower() == "active")
            edr_offline = edr_total - edr_active
            proc_cnt = int((ch_query(
                f"SELECT count() AS c FROM rastrosoc.alerts AS a "
                f"WHERE a.ts >= now('UTC') - INTERVAL {days} DAY "
                f"AND (proc_cmd != '' OR proc_name != '' OR kernel_syscall != '')"
            ).get("data") or [{}])[0].get("c") or 0)

            ioa_rules = cfg.get("ioa_rules") or DEFAULT_IOA_RULES
            ioa_res = scan_behavioral_ioas(ch_query, ioa_rules, time_range=time_range)
            rule_hits = ioa_res.get("rule_hits") or {}
            ioa_total_hits = int(ioa_res.get("total_detections") or 0)
            rules_by_id = {r["id"]: r for r in ioa_rules}
            ioa_hits = []
            for iid, cnt in sorted(rule_hits.items(), key=lambda x: x[1], reverse=True):
                if int(cnt or 0) > 0:
                    meta_r = rules_by_id.get(iid) or {}
                    ioa_hits.append({
                        "id": iid,
                        "name": meta_r.get("name") or iid,
                        "tactic": meta_r.get("tactic") or "",
                        "mitre_id": meta_r.get("mitre_id") or "",
                        "severity": meta_r.get("severity") or "high",
                        "hits": int(cnt),
                    })

            rtr_cnt = int((ch_query(
                f"SELECT count() AS c FROM rastrosoc.rtr_commands WHERE ts >= now('UTC') - INTERVAL {days} DAY"
            ).get("data") or [{}])[0].get("c") or 0)
            rtr_rows = ch_query(
                f"SELECT cmd_id, session_id, sensor_id, sensor_name, toString(c.ts) AS ts, "
                f"operator, command, tier, transport, exit_code, duration_ms, policy_decision "
                f"FROM rastrosoc.rtr_commands AS c "
                f"WHERE c.ts >= now('UTC') - INTERVAL {days} DAY ORDER BY c.ts DESC LIMIT 25"
            ).get("data") or []
            for r in rtr_rows:
                r["ts_wib"] = utc_str_to_wib(r.get("ts"))

            report["edr"] = {
                "fleet": {"total": edr_total, "active": edr_active, "disconnected": edr_offline},
                "sensors": sensors[:30],
                "process_events_count": proc_cnt,
                "ioa_total_hits": ioa_total_hits,
                "ioa_hits": ioa_hits,
                "rtr_count": rtr_cnt,
                "rtr_history": rtr_rows,
            }
        except Exception as exc:
            report["edr"] = {"fleet": {"total": 0, "active": 0, "disconnected": 0}, "error": str(exc)}

    # 3. Exposure Management, CVEs/KEV, CIS & Drifts
    exp_summary = {"assets_total": 0, "findings_open": 0, "critical_open": 0, "high_open": 0, "kev_open": 0}
    if "exposure" in enabled_set:
        try:
            exp_summary = exposure_engine.get_exposure_summary(ch_query)
            exp_findings = exposure_engine.list_exposure_findings(ch_query, status="open", limit=30)
            drift_cnt = int((ch_query(
                f"SELECT count() AS c FROM rastrosoc.exposure_drifts WHERE ts >= now('UTC') - INTERVAL {days} DAY"
            ).get("data") or [{}])[0].get("c") or 0)
            drifts = ch_query(
                f"SELECT drift_id, toString(ed.ts) AS ts, asset_id, hostname, ip, drift_type, severity, title "
                f"FROM rastrosoc.exposure_drifts AS ed WHERE ed.ts >= now('UTC') - INTERVAL {days} DAY "
                f"ORDER BY ed.ts DESC LIMIT 30"
            ).get("data") or []
            for d in drifts:
                d["ts_wib"] = utc_str_to_wib(d.get("ts"))
            report["exposure"] = {
                "summary": exp_summary,
                "findings": exp_findings,
                "drift_count": drift_cnt,
                "drifts": drifts,
            }
        except Exception as exc:
            report["exposure"] = {"summary": exp_summary, "error": str(exc)}

    # 4. Post-Quantum Cryptography (PQC) Readiness & CBOM
    pqc_summary = {"total_items": 0, "hybrid_pqc_ready": 0, "crypto_agile": 0, "hndl_high_risk": 0, "deprecated_critical": 0, "avg_readiness_score": 0.0}
    if "pqc" in enabled_set:
        try:
            pqc_summary = pqc_engine.get_pqc_summary(ch_query)
            pqc_audits = pqc_engine.list_pqc_audits(ch_query, limit=40)
            report["pqc"] = {"summary": pqc_summary, "audits": pqc_audits}
        except Exception as exc:
            report["pqc"] = {"summary": pqc_summary, "error": str(exc)}

    # 5. CWPP (Cloud, Kubernetes & Serverless)
    cwpp_summary = {"total": 0, "privileged": 0, "host_escape": 0, "run_as_root": 0, "hosts": 0}
    if "cwpp" in enabled_set:
        try:
            cwpp_data = exposure_engine.list_cwpp_workloads(ch_query, limit=40)
            cwpp_summary = cwpp_data.get("summary") or cwpp_summary
            cloud_alerts_cnt = int((ch_query(
                f"SELECT count() AS c FROM rastrosoc.alerts "
                f"WHERE ts >= now('UTC') - INTERVAL {days} DAY "
                f"AND lower(source) IN ('kubernetes', 'k8s_audit', 'serverless', 'entra_id', 'google_workspace', 'aws_cloudtrail')"
            ).get("data") or [{}])[0].get("c") or 0)
            report["cwpp"] = {
                "summary": cwpp_summary,
                "workloads": cwpp_data.get("workloads") or [],
                "cloud_k8s_alerts_count": cloud_alerts_cnt,
            }
        except Exception as exc:
            report["cwpp"] = {"summary": cwpp_summary, "error": str(exc)}

    # 6. MITRE ATT&CK, IOCs, Cases & SOAR
    mitre_data = {"summary": {}, "tactics": []}
    if "mitre_soar" in enabled_set or "governance" in enabled_set:
        try:
            mitre_data = build_mitre_matrix(ch_query, time_range=time_range)
        except Exception:
            mitre_data = {"summary": {}, "tactics": []}

    if "mitre_soar" in enabled_set:
        try:
            corr_cnt = int((ch_query(
                f"SELECT count() AS c FROM rastrosoc.correlated_incidents FINAL "
                f"WHERE last_seen >= now('UTC') - INTERVAL {days} DAY"
            ).get("data") or [{}])[0].get("c") or 0)
            cases_resp = list_cases(ch_query, tenant_id=tenant_id if tenant_id != "rastro-hq" else None)
            all_cases = cases_resp.get("cases") or []
            win_cases = [c for c in all_cases if str(c.get("created_at") or "") >= cutoff_utc_str]
            iocs_list = list_iocs(ch_query, tenant_id=None)
            soar_cnt = int((ch_query(
                f"SELECT count() AS c FROM rastrosoc.playbook_runs WHERE ts >= now('UTC') - INTERVAL {days} DAY"
            ).get("data") or [{}])[0].get("c") or 0)
            soar_runs = ch_query(
                f"SELECT run_id, toString(pr.ts) AS ts, playbook_id, playbook_name, trigger_source, trigger_ref, "
                f"status, actions_executed, duration_ms, actor "
                f"FROM rastrosoc.playbook_runs AS pr WHERE pr.ts >= now('UTC') - INTERVAL {days} DAY "
                f"ORDER BY pr.ts DESC LIMIT 20"
            ).get("data") or []
            for sr in soar_runs:
                sr["ts_wib"] = utc_str_to_wib(sr.get("ts"))
            report["mitre_soar"] = {
                "mitre": mitre_data,
                "correlated_count": corr_cnt,
                "cases_count": len(win_cases),
                "cases_open": sum(1 for c in win_cases if c.get("status") in ("OPEN", "INVESTIGATING", "CONTAINED")),
                "cases_total_all_time": len(all_cases),
                "cases": win_cases[:20],
                "iocs_count": len(iocs_list),
                "soar_runs_count": soar_cnt,
                "soar_runs": soar_runs,
            }
        except Exception as exc:
            report["mitre_soar"] = {"mitre": mitre_data, "error": str(exc)}

    # 7. Governance, Compliance, HITL, FinOps & Audit Ledger
    comp_data = {"score_pct": 0, "pass": 0, "warn": 0, "gap": 0, "controls": []}
    audit_info = {"valid": False, "checked": 0}
    if "governance" in enabled_set:
        try:
            audit_info = _verify_audit_chain()
            comp_data = evaluate_tenant_compliance(ch_query, mitre_data, audit_info, cfg, tenant_id=tenant_id)
            ctrls = comp_data.get("controls") or []
            c_pass = sum(1 for c in ctrls if c.get("status") == "PASS")
            c_warn = sum(1 for c in ctrls if c.get("status") == "WARN")
            c_gap = len(ctrls) - c_pass - c_warn
            c_score = round(((c_pass + 0.5 * c_warn) / max(1, len(ctrls))) * 100) if ctrls else 0
            comp_data = {**comp_data, "score_pct": c_score, "pass": c_pass, "warn": c_warn, "gap": c_gap}
            hitl_row = (ch_query(
                f"SELECT count() AS total, countIf(status='PENDING') AS pending, "
                f"countIf(status='APPROVED') AS approved, countIf(status='REJECTED') AS rejected "
                f"FROM rastrosoc.approval_queue FINAL WHERE created_at >= now('UTC') - INTERVAL {days} DAY"
            ).get("data") or [{}])[0]
            fin_row = (ch_query(
                f"SELECT count() AS calls, coalesce(sum(total_tokens), 0) AS total_tokens, "
                f"coalesce(sum(estimated_cost_usd), 0.0) AS cost_usd "
                f"FROM rastrosoc.token_usage WHERE ts >= now('UTC') - INTERVAL {days} DAY"
            ).get("data") or [{}])[0]
            report["governance"] = {
                "compliance": comp_data,
                "audit_ledger": {"valid": bool(audit_info.get("valid")), "checked": int(audit_info.get("checked") or 0)},
                "hitl": {k: int(v or 0) for k, v in hitl_row.items()},
                "finops": {
                    "calls": int(fin_row.get("calls") or 0),
                    "total_tokens": int(fin_row.get("total_tokens") or 0),
                    "cost_usd": round(float(fin_row.get("cost_usd") or 0.0), 6),
                },
            }
        except Exception as exc:
            report["governance"] = {"compliance": comp_data, "audit_ledger": audit_info, "error": str(exc)}

    report["executive_kpis"] = {
        "total_alerts": int(siem_stats.get("total") or 0),
        "crit_alerts": int(siem_stats.get("crit") or 0),
        "high_alerts": int(siem_stats.get("high") or 0),
        "edr_total": edr_total,
        "edr_active": edr_active,
        "ioa_hits": ioa_total_hits,
        "open_exposure": int(exp_summary.get("findings_open") or 0),
        "crit_high_exposure": int(exp_summary.get("critical_open") or 0) + int(exp_summary.get("high_open") or 0),
        "pqc_readiness_pct": float(pqc_summary.get("avg_readiness_score") or 0.0),
        "pqc_quantum_vuln": int(pqc_summary.get("hndl_high_risk") or 0) + int(pqc_summary.get("deprecated_critical") or 0),
        "cwpp_workloads": int(cwpp_summary.get("total") or 0),
        "cwpp_privileged": int(cwpp_summary.get("privileged") or 0),
        "compliance_pct": int(comp_data.get("score_pct") or 0),
        "audit_valid": bool(audit_info.get("valid")),
    }

    ai_cfg = cfg.get("ai") or {}
    if include_ai and ai_cfg.get("enabled"):
        try:
            skill_txt = read_skill_content("executive-briefing")
            compact_summary = {
                "window": window_label,
                "kpis": report["executive_kpis"],
                "top_detections": (report["siem"].get("top_detections") or [])[:5],
                "top_exposure": [
                    {"cve": f.get("cve_id") or f.get("finding_id"), "title": f.get("title"), "sev": f.get("severity"), "kev": f.get("is_kev")}
                    for f in (report["exposure"].get("findings") or [])[:5]
                ],
                "pqc_summary": pqc_summary,
                "cwpp_summary": cwpp_summary,
            }
            ai_md, _lat, mdl, usage = call_llm_metered(
                "triage",
                "unified_report_html",
                [
                    {"role": "system", "content": f"You are Rastro Agentic SOC Advisor generating a concise unified platform executive security report in operational English.\n{skill_txt}"},
                    {"role": "user", "content": f"Synthesize top risks, remediation priorities, and PQC/CWPP/EDR posture for {window_label} ({report['meta']['window_start_wib']} -> {report['meta']['window_end_wib']}):\n{json.dumps(compact_summary)}"},
                ],
                cfg,
                json_mode=False,
                actor=actor,
            )
            report["ai_narrative_md"] = ai_md or ""
            report["ai_usage"] = {**(usage or {}), "model": mdl}
        except Exception:
            pass

    return report


@app.route("/rastro-api/reports/unified.json")
@require_auth(is_api=True)
def report_unified_json():
    cfg = load_config()
    days = _parse_report_days(request.args.get("days"), request.args.get("range"))
    tenant_id = str(request.args.get("tenant_id") or "rastro-hq")
    sections = request.args.get("sections") or ""
    include_ai = request.args.get("ai", "0") == "1"
    data = _collect_unified_report(days=days, tenant_id=tenant_id, sections=sections, include_ai=include_ai, actor=request.rastro_user, cfg=cfg)
    resp = Response(json.dumps(data, ensure_ascii=False, indent=2), mimetype="application/json; charset=utf-8")
    if request.args.get("download") == "1":
        resp.headers["Content-Disposition"] = f'attachment; filename="rastrosoc-unified-report-{days}d.json"'
    return resp


@app.route("/rastro-api/reports/unified.html")
@require_auth(is_api=True)
def report_unified_html():
    cfg = load_config()
    days = _parse_report_days(request.args.get("days"), request.args.get("range"))
    tenant_id = str(request.args.get("tenant_id") or "rastro-hq")
    sections = request.args.get("sections") or ""
    include_ai = request.args.get("ai", "0") == "1"
    data = _collect_unified_report(days=days, tenant_id=tenant_id, sections=sections, include_ai=include_ai, actor=request.rastro_user, cfg=cfg)
    html_doc = render_unified_html_report(data)
    resp = Response(html_doc, mimetype="text/html; charset=utf-8")
    if request.args.get("download") == "1":
        resp.headers["Content-Disposition"] = f'attachment; filename="rastrosoc-unified-report-{days}d.html"'
    return resp


@app.route("/rastro-api/entities/risk")
@require_auth(is_api=True)
def entity_risk_endpoint():
    cfg = load_config()
    rng = request.args.get("range", "24h")
    tid = request.args.get("tenant_id", "")
    cidrs = None
    if tid:
        t = next((x for x in (cfg.get("tenants") or DEFAULT_TENANTS) if x["id"] == tid), None)
        if t:
            cidrs = t.get("cidrs")
    entities = compute_entity_risk_scores(ch_query, time_range=rng, tenant_cidrs=cidrs)
    return jsonify({"range": rng, "entities": entities})


@app.route("/rastro-api/graph")
@require_auth(is_api=True)
def attack_graph_endpoint():
    eip = request.args.get("entity_ip", "")
    iid = request.args.get("incident_id", "")
    rng = request.args.get("range", "7d")
    theme = request.args.get("theme", "dark")
    return jsonify(build_attack_graph(ch_query, entity_ip=eip, incident_id=iid, time_range=rng, theme=theme))


@app.route("/rastro-api/iocs", methods=["GET", "POST"])
@require_auth(is_api=True)
def iocs_endpoint():
    cfg = load_config()
    if request.method == "GET":
        tid = request.args.get("tenant_id") or None
        return jsonify({"iocs": list_iocs(ch_query, tenant_id=tid)})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    raw = body.get("payload") or body.get("ioc_value") or ""
    feed = str(body.get("feed_source") or "manual")
    sev = str(body.get("severity") or "high")
    tid = str(body.get("tenant_id") or "rastro-hq")
    items = parse_ioc_payload(raw, feed_source=feed, default_severity=sev)
    if not items and body.get("ioc_value"):
        items = [{"ioc_value": body["ioc_value"], "feed_source": feed, "severity": sev, "notes": body.get("notes", "")}]
    added = add_iocs(ch_insert, items, tenant_id=tid)
    append_audit("ioc_watchlist", request.rastro_user, "human", "import_iocs", target=feed, policy_decision="ALLOW", details={"count": added})
    return jsonify({"ok": True, "imported": added})


@app.route("/rastro-api/iocs/<path:val>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_ioc_endpoint(val):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    delete_ioc(ch_query, val)
    append_audit("ioc_watchlist", request.rastro_user, "human", "delete_ioc", target=val, policy_decision="ALLOW")
    return jsonify({"ok": True})


@app.route("/rastro-api/iocs/sweep", methods=["POST"])
@require_auth(is_api=True)
def ioc_sweep_endpoint():
    body = request.get_json(silent=True) or {}
    rng = str(body.get("range") or "30d")
    tid = str(body.get("tenant_id") or "rastro-hq")
    vals = body.get("ioc_values")
    res = run_ioc_sweep(ch_query, ch_insert, ioc_values=vals, time_range=rng, tenant_id=tid)
    append_audit("ioc_sweep", request.rastro_user, "ioc_hunter", "retroactive_sweep", target=rng, policy_decision="ALLOW_TIER0_READ", details={"checked": res["iocs_checked"], "hits": res["total_hits"]})
    return jsonify(res)


@app.route("/rastro-api/iocs/sweeps")
@require_auth(is_api=True)
def ioc_sweeps_history():
    rows = ch_query("SELECT toString(sw.ts) AS ts, sweep_id, tenant_id, range_used, iocs_checked, total_hits FROM rastrosoc.ioc_sweeps AS sw ORDER BY sw.ts DESC LIMIT 25").get("data") or []
    for r in rows:
        r["ts_wib"] = utc_str_to_wib(r.get("ts"))
    return jsonify({"sweeps": rows})


@app.route("/rastro-api/sigma/parse", methods=["POST"])
@require_auth(is_api=True)
def sigma_parse_endpoint():
    yaml_txt = str((request.get_json(silent=True) or {}).get("yaml") or "")
    try:
        return jsonify(parse_sigma_yaml(yaml_txt))
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@app.route("/rastro-api/correlations/backtest", methods=["POST"])
@require_auth(is_api=True)
def correlation_backtest_endpoint():
    body = request.get_json(silent=True) or {}
    rule = body.get("rule") or {}
    rng = str(body.get("range") or "30d")
    if not rule:
        return jsonify({"error": "rule object required"}), 400
    return jsonify(preview_correlation_rule(ch_query, rule, time_range=rng))


@app.route("/rastro-api/automation/status")
@require_auth(is_api=True)
def automation_status_endpoint():
    cfg = load_config()
    st_path = "/var/lib/rastrosoc/scheduler_state.json"
    st = {}
    if os.path.exists(st_path):
        try:
            with open(st_path, "r") as f:
                st = json.load(f)
        except Exception:
            pass
    sensors = ch_query(
        "SELECT source_ip, source_type, toString(hb.last_event_ts) AS last_event_ts, events_1h, events_24h, silence_minutes, status, toString(hb.checked_at) AS checked_at "
        "FROM rastrosoc.sensor_heartbeats AS hb FINAL ORDER BY silence_minutes ASC"
    ).get("data") or []
    for s in sensors:
        s["last_event_wib"] = utc_str_to_wib(s.get("last_event_ts"))
        s["checked_at_wib"] = utc_str_to_wib(s.get("checked_at"))
    if not sensors:
        sil = int((cfg.get("automation") or {}).get("silence_threshold_minutes") or 30)
        hb_live = check_sensor_heartbeats(ch_query, ch_insert, silence_threshold_minutes=sil)
        sensors = hb_live["sensors"]
    return jsonify({"automation": cfg.get("automation") or {}, "scheduler_state": st, "sensors": sensors})


@app.route("/rastro-api/automation/run-heartbeat", methods=["POST"])
@require_auth(is_api=True)
def automation_heartbeat_now():
    cfg = load_config()
    sil = int((cfg.get("automation") or {}).get("silence_threshold_minutes") or 30)
    res = check_sensor_heartbeats(ch_query, ch_insert, silence_threshold_minutes=sil)
    return jsonify(res)


@app.route("/rastro-api/automation/run-retrospect-now", methods=["POST"])
@require_auth(is_api=True)
def automation_retrospect_now():
    cfg = load_config()
    rules = cfg.get("correlation_rules") or DEFAULT_CORRELATION_RULES
    out = run_retrospection(ch_query, ch_insert, rules, time_range="24h", save=True)
    append_audit("auto_retrospection", request.rastro_user, "correlation_engine", "manual_trigger", target="24h", policy_decision="ALLOW_TIER0_READ", details={"incidents": out["incidents_found"]})
    return jsonify(out)


@app.route("/rastro-api/connectors", methods=["GET", "POST"])
@require_auth(is_api=True)
def connectors_endpoint():
    cfg = load_config()
    conns = list(cfg.get("response_connectors") or DEFAULT_CONNECTORS)
    if request.method == "GET":
        out = []
        for c in conns:
            x = dict(c)
            x["api_key_set"] = bool(x.get("api_key"))
            x["api_key"] = mask_secret(x.get("api_key", ""))
            x["auth"] = connector_auth.mask_auth_config(connector_auth.resolve_effective_auth(c))
            out.append(x)
        return jsonify({"connectors": out})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden: requires containment_approver role"}), 403
    body = request.get_json(silent=True) or {}
    cid = str(body.get("id") or "").strip()
    if not cid:
        return jsonify({"error": "connector id required"}), 400
    existing = next((c for c in conns if c["id"] == cid), None)
    new_key = str(body.get("api_key") or "").strip()
    if (new_key.startswith("****") or new_key == "__KEEP__") and existing:
        new_key = existing.get("api_key", "")
    raw_auth = body.get("auth") if isinstance(body.get("auth"), dict) else None
    ex_auth = (existing or {}).get("auth") if isinstance((existing or {}).get("auth"), dict) else None
    eff_auth = connector_auth.normalize_auth_config(
        raw_auth, existing_auth=ex_auth, legacy_auth_type=body.get("auth_type") or (existing or {}).get("auth_type") or "bearer", legacy_api_key=new_key
    )
    if eff_auth.get("type") == "static_token" and eff_auth.get("token"):
        new_key = eff_auth["token"]
    rec = {
        "id": cid,
        "name": str(body.get("name") or (existing or {}).get("name") or cid),
        "type": str(body.get("type") or (existing or {}).get("type") or "webhook"),
        "base_url": str(body.get("base_url") if "base_url" in body else (existing or {}).get("base_url", "")).strip(),
        "api_key": new_key,
        "auth": eff_auth,
        "verify_tls": bool(body.get("verify_tls") if "verify_tls" in body else (existing or {}).get("verify_tls", True)),
        "enabled": bool(body.get("enabled") if "enabled" in body else (existing or {}).get("enabled", False)),
        "mode": str(body.get("mode") or (existing or {}).get("mode") or "live"),
        "notes": str(body.get("notes") if "notes" in body else (existing or {}).get("notes", "")).strip(),
    }
    connector_auth.clear_token_cache(cid)
    cfg["response_connectors"] = [rec if c["id"] == cid else c for c in conns] if existing else conns + [rec]
    save_config(cfg)
    append_audit("connectors", request.rastro_user, "human", "upsert_connector", target=cid, policy_decision="ALLOW")
    return jsonify({"ok": True, "id": cid})


@app.route("/rastro-api/connectors/<cid>/test", methods=["POST"])
@require_auth(is_api=True)
def test_connector_endpoint(cid):
    cfg = load_config()
    conns = cfg.get("response_connectors") or DEFAULT_CONNECTORS
    c = next((x for x in conns if x["id"] == cid), None)
    if not c:
        return jsonify({"error": "Connector not found"}), 404
    flow = connector_auth.test_auth_flow(c)
    msg = flow.get("message") or flow.get("error") or ("OK" if flow.get("ok") else "Unreachable")
    res_txt = f"auth={flow.get('auth_type', 'none')} | {msg}"
    if flow.get("ok"):
        return jsonify({"ok": True, "connector": cid, "result": res_txt, "auth": flow})
    return jsonify({"ok": False, "connector": cid, "error": res_txt, "auth": flow}), 400


@app.route("/rastro-api/integrations/telegram/webhook", methods=["POST"])
def telegram_hitl_webhook():
    cfg = load_config()
    secret = request.args.get("secret") or request.headers.get("X-Telegram-Bot-Api-Secret-Token") or ""
    if not secret or not secrets.compare_digest(secret, cfg.get("internal_hook_token", "")):
        return jsonify({"error": "Forbidden"}), 403
    upd = request.get_json(silent=True) or {}
    cb = upd.get("callback_query") or {}
    data = str(cb.get("data") or "")
    if not data.startswith("hitl:"):
        return jsonify({"ok": True, "ignored": True})
    _, decision, aid = (data.split(":", 2) + ["", ""])[:3]
    if decision not in ("approve", "reject") or not aid:
        return jsonify({"ok": False}), 400
    rows = ch_query("SELECT id, toString(aq.created_at) AS created_at, toString(aq.expires_at) AS expires_at, alert_id, detection_id, title, src_ip, dst_ip, action_tier, action_type, target, proposed_params, ai_verdict, ai_confidence, ai_summary, cited_evidence, status FROM rastrosoc.approval_queue AS aq FINAL WHERE id = {id:String} LIMIT 1", {"id": aid}).get("data") or []
    if not rows:
        return jsonify({"ok": False, "error": "not found"}), 404
    cur = rows[0]
    tg_user = "telegram:" + str((cb.get("from") or {}).get("username") or (cb.get("from") or {}).get("id") or "approver")
    exec_res = execute_live_containment(cur["action_type"], cur["target"], aid, tg_user, cfg) if decision == "approve" else "Rejected via Telegram"
    now_s = utc_now_ms()
    ch_insert("rastrosoc.approval_queue", [{**cur, "status": "APPROVED" if decision == "approve" else "REJECTED", "decided_by": tg_user, "decided_at": now_s, "decision_note": "Telegram inline HITL", "human_verdict": "True Positive" if decision == "approve" else "False Positive", "execution_result": exec_res}])
    append_audit("hitl_telegram", tg_user, "human", f"{decision}:{cur['action_type']}", target=cur["target"], policy_decision="HUMAN_APPROVED" if decision == "approve" else "HUMAN_REJECTED", evidence_refs=cur["alert_id"])
    return jsonify({"ok": True, "decision": decision, "approval_id": aid, "execution_result": exec_res})


@app.route("/rastro-api/compliance")
@require_auth(is_api=True)
def compliance_endpoint():
    cfg = load_config()
    tid = request.args.get("tenant_id", "rastro-hq")
    mitre_data = build_mitre_matrix(ch_query, time_range="30d")
    rows = ch_query("SELECT seq, toString(al.ts) AS ts, event_type, actor, agent_name, action, target, policy_decision, prompt_hash, evidence_refs, details_json, prev_hash, entry_hash FROM rastrosoc.audit_ledger AS al ORDER BY seq ASC").get("data", [])
    broken = []
    exp_prev = "0" * 64
    for r in rows:
        if r["prev_hash"] != exp_prev or compute_audit_hash(r["prev_hash"], r["ts"], r["event_type"], r["actor"], r["agent_name"], r["action"], r["target"], r["policy_decision"], r["prompt_hash"], r["evidence_refs"], r["details_json"]) != r["entry_hash"]:
            broken.append(r["seq"])
        exp_prev = r["entry_hash"]
    res = evaluate_tenant_compliance(ch_query, mitre_data, {"valid": len(broken) == 0, "checked": len(rows)}, cfg, tenant_id=tid)
    fw_f = str(request.args.get("framework") or "").strip()
    st_f = str(request.args.get("status") or "").strip().upper()
    if fw_f or st_f:
        res["controls"] = [
            c for c in (res.get("controls") or [])
            if (not fw_f or c.get("framework") == fw_f) and (not st_f or c.get("status") == st_f)
        ]
    return jsonify(res)


@app.route("/rastro-api/governance/presets")
@require_auth(is_api=True)
def governance_presets_endpoint():
    return jsonify({"presets": INDUSTRY_PRESETS})


@app.route("/rastro-api/tenants/<tid>/governance", methods=["GET", "POST"])
@require_auth(is_api=True)
def tenant_governance_endpoint(tid):
    cfg = load_config()
    if request.method == "GET":
        return jsonify(resolve_tenant_governance(tid, cfg))
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden: requires containment_approver role"}), 403
    body = request.get_json(silent=True) or {}
    tpols = dict(cfg.get("tenant_policies") or {})
    cur = dict(tpols.get(tid) or {})

    preset_key = str(body.get("apply_preset") or "").strip()
    if preset_key and preset_key in INDUSTRY_PRESETS:
        pr = INDUSTRY_PRESETS[preset_key]
        cur["policy"] = {**cur.get("policy", {}), **pr["policy"]}
        cur["governance"] = json.loads(json.dumps(pr["governance"]))

    if isinstance(body.get("policy"), dict):
        p_in = dict(body["policy"])
        if isinstance(p_in.get("protected_assets"), str):
            p_in["protected_assets"] = [x.strip() for x in p_in["protected_assets"].split(",") if x.strip()]
        cur["policy"] = {**cur.get("policy", {}), **p_in}

    if isinstance(body.get("governance"), dict):
        g_in = dict(body["governance"])
        cur["governance"] = {**cur.get("governance", {}), **g_in}

    tpols[tid] = cur
    cfg["tenant_policies"] = tpols
    save_config(cfg)
    append_audit("tenant_governance", request.rastro_user, "human", "update_tenant_governance", target=tid, policy_decision="ALLOW", details={"preset": preset_key or cur.get("governance", {}).get("industry_preset", "custom")})
    return jsonify({"ok": True, **resolve_tenant_governance(tid, cfg)})


def _latest_alert_ip(public_only=False):
    try:
        rows = ch_query(
            "SELECT src_ip FROM rastrosoc.alerts WHERE src_ip != '' AND src_ip != '-' ORDER BY ts DESC LIMIT 25"
        ).get("data") or []
        for r in rows:
            ip = str(r.get("src_ip") or "").strip()
            if not ip:
                continue
            if not public_only or is_public_ip(ip):
                return ip
    except Exception:
        pass
    return ""


# ------------------------------------------------------------------ Custom AI Agent Studio
def _build_agent_tool_map(cfg, rng="24h"):
    rules = cfg.get("correlation_rules") or DEFAULT_CORRELATION_RULES
    return {
        "search_alerts": lambda _t: exec_search("", rng, 15, 0),
        "list_extrahop_detections": lambda _t: exec_search("source:extrahop", rng, 15, 0),
        "get_host_timeline": lambda _t: exec_search("", rng, 15, 0),
        "pull_seam_context": lambda _t: (lambda ip: pull_from_seams(ip, cfg, ch_query, lookup_threat_intel) if ip else {"skipped": True, "reason": "No recent host IP in ClickHouse"})(_latest_alert_ip(public_only=False)),
        "list_edr_agents": lambda _t: list_edr_agents(cfg),
        "search_process_commands": lambda _t: search_process_telemetry(ch_query, time_range=rng, limit=15),
        "scan_behavioral_ioas": lambda _t: scan_behavioral_ioas(ch_query, cfg.get("ioa_rules") or DEFAULT_IOA_RULES, time_range="30d"),
        "list_cloud_k8s_alerts": lambda _t: exec_search("source:kubernetes OR source:serverless OR source:entra_id OR source:google_workspace OR source:aws_cloudtrail", rng, 20, 0),
        "get_entity_risk_scores": lambda _t: compute_entity_risk_scores(ch_query, time_range=rng)[:10],
        "lookup_threat_intel": lambda _t: (lambda ip: lookup_threat_intel(ip, cfg) if ip else {"skipped": True, "reason": "No recent public IP in ClickHouse"})(_latest_alert_ip(public_only=True)),
        "get_exposure_summary": lambda _t: exposure_engine.get_exposure_summary(ch_query),
        "list_exposure_findings": lambda _t: exposure_engine.list_exposure_findings(ch_query, limit=15),
        "list_exposure_drifts": lambda _t: exposure_engine.list_exposure_drifts(ch_query, limit=15),
        "get_pqc_audit_summary": lambda _t: pqc_engine.get_pqc_summary(ch_query),
        "list_cwpp_workloads": lambda _t: exposure_engine.list_cwpp_workloads(ch_query, limit=15),
        "get_mitre_matrix": lambda _t: build_mitre_matrix(ch_query, time_range="30d").get("summary", {}),
        "run_retrospection": lambda _t: run_retrospection(ch_query, ch_insert, rules, time_range="7d", save=False),
        "list_cases": lambda _t: list_cases(ch_query, tenant_id=_t),
        "run_ioc_sweep": lambda _t: run_ioc_sweep(ch_query, ch_insert, time_range="30d", tenant_id=_t),
        "get_compliance_posture": lambda _t: evaluate_tenant_compliance(ch_query, build_mitre_matrix(ch_query, time_range="30d"), {"valid": True, "checked": 0}, cfg, tenant_id=_t),
        "get_unified_platform_report": lambda _t: _collect_unified_report(days=7, tenant_id=_t, include_ai=False, cfg=cfg).get("executive_kpis", {}),
        "search_rag_docs": lambda _t: rag_web_engine.search_rag_chunks(ch_query, "SOC triage containment", tenant_id=_t, top_k=3),
        "web_search_intel": lambda _t: rag_web_engine.web_search_intel("CISA KEV latest advisories", cfg=cfg, max_results=3),
    }


@app.route("/rastro-api/agents", methods=["GET", "POST"])
@require_auth(is_api=True)
def agents_endpoint():
    cfg = load_config()
    agents = list(cfg.get("agents") or DEFAULT_AGENTS)
    all_tools = list(dict.fromkeys(t for sc in rag_web_engine.MCP_DOMAIN_SCOPES.values() for t in sc["tools"]))
    if request.method == "GET":
        return jsonify({
            "agents": agents,
            "available_tools": all_tools,
            "mcp_domains": list(rag_web_engine.MCP_DOMAIN_SCOPES.values()),
            "remote_mcp_servers": [
                {"id": s.get("id"), "name": s.get("name"), "category": s.get("category")}
                for s in (cfg.get("mcp_servers") or []) if s.get("enabled", True)
            ],
            "connected_endpoints": ai_models.build_connected_endpoints_view(cfg),
        })
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    aid = re.sub(r"[^a-zA-Z0-9_-]", "", str(body.get("id") or "").strip())
    if not aid:
        aid = "agent-" + re.sub(r"[^a-z0-9]+", "-", str(body.get("name") or "custom").lower()).strip("-")[:20] + "-" + uuid.uuid4().hex[:4]
    existing = next((a for a in agents if a["id"] == aid), None)

    def _as_list(v):
        if isinstance(v, list):
            return [str(x).strip() for x in v if str(x).strip()]
        if isinstance(v, str):
            return [x.strip() for x in v.split(",") if x.strip()]
        return []

    mcp_scopes = _as_list(body.get("allowed_mcp_servers")) if "allowed_mcp_servers" in body else (existing or {}).get("allowed_mcp_servers", ["siem", "ndr", "edr", "itdr", "exposure"])
    raw_tools = _as_list(body.get("tools")) if "tools" in body else (existing or {}).get("tools", ["search_alerts"])
    scoped_tools = rag_web_engine.resolve_allowed_tools_for_scopes(mcp_scopes, raw_tools) if mcp_scopes else raw_tools

    rec = {
        "id": aid,
        "name": str(body.get("name") or (existing or {}).get("name") or aid).strip(),
        "description": str(body.get("description") if "description" in body else (existing or {}).get("description", "")).strip(),
        "agent_tier": str(body.get("agent_tier") or (existing or {}).get("agent_tier") or "L2").strip().upper(),
        "model_slot": str(body.get("model_slot") or (existing or {}).get("model_slot") or "investigation").strip(),
        "model_override": str(body.get("model_override") if "model_override" in body else (existing or {}).get("model_override", "")).strip(),
        "base_url_override": str(body.get("base_url_override") if "base_url_override" in body else (existing or {}).get("base_url_override", "")).strip(),
        "allowed_mcp_servers": mcp_scopes,
        "allow_rag": bool(body.get("allow_rag") if "allow_rag" in body else (existing or {}).get("allow_rag", True)),
        "allow_web_search": bool(body.get("allow_web_search") if "allow_web_search" in body else (existing or {}).get("allow_web_search", True)),
        "system_prompt": str(body.get("system_prompt") if "system_prompt" in body else (existing or {}).get("system_prompt", "You are a specialized Rastro AI SOC Agent.")).strip(),
        "skills": _as_list(body.get("skills")) if "skills" in body else (existing or {}).get("skills", []),
        "tools": scoped_tools,
        "tenant_id": str(body.get("tenant_id") or (existing or {}).get("tenant_id") or "*").strip(),
        "trigger_mode": str(body.get("trigger_mode") or (existing or {}).get("trigger_mode") or "manual").strip(),
        "enabled": bool(body.get("enabled") if "enabled" in body else (existing or {}).get("enabled", True)),
    }
    cfg["agents"] = [rec if a["id"] == aid else a for a in agents] if existing else agents + [rec]
    save_config(cfg)
    append_audit("agent_studio", request.rastro_user, "human", "upsert_agent", target=aid, policy_decision="ALLOW")
    return jsonify({"ok": True, "agent": rec})


@app.route("/rastro-api/agents/<aid>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_agent_endpoint(aid):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    agents = list(cfg.get("agents") or DEFAULT_AGENTS)
    before = len(agents)
    cfg["agents"] = [a for a in agents if a["id"] != aid]
    save_config(cfg)
    append_audit("agent_studio", request.rastro_user, "human", "delete_agent", target=aid, policy_decision="ALLOW")
    return jsonify({"ok": True, "deleted": before - len(cfg["agents"])})


@app.route("/rastro-api/agents/<aid>/run", methods=["POST"])
@require_auth(is_api=True)
def run_agent_endpoint(aid):
    cfg = load_config()
    agents = list(cfg.get("agents") or DEFAULT_AGENTS)
    agent_def = next((a for a in agents if a["id"] == aid), None)
    if not agent_def:
        return jsonify({"error": "Agent not found"}), 404
    body = request.get_json(silent=True) or {}
    prompt = str(body.get("prompt") or "Run a concise security assessment using your assigned tools and skills.").strip()
    tid = str(body.get("tenant_id") or (agent_def["tenant_id"] if agent_def.get("tenant_id") != "*" else "rastro-hq")).strip()
    rng = str(body.get("range") or "24h")
    web_mode = str(body.get("web_fallback_mode") or (cfg.get("web_intel") or {}).get("mode") or "auto").strip().lower()
    tool_map = _build_agent_tool_map(cfg, rng=rng)

    def _rag_fn(q, tenant_id=tid, domain_tags=None, top_k=4):
        return rag_web_engine.search_rag_chunks(ch_query, q, tenant_id=tenant_id, domain_tags=domain_tags, top_k=top_k)

    def _web_fn(q, cfg=cfg, max_results=4):
        return rag_web_engine.web_search_intel(q, cfg=cfg, max_results=max_results)

    try:
        out = run_custom_agent(
            agent_def, prompt, tid, cfg, tool_map, read_skill_content, call_llm_metered,
            actor=request.rastro_user, search_rag_fn=_rag_fn, web_search_fn=_web_fn, web_mode=web_mode,
        )
        append_audit("agent_run", request.rastro_user, aid, "execute_custom_agent", target=tid, policy_decision="ALLOW_TIER0_READ", details={"tools": out["tools_used"], "scopes": out.get("mcp_scopes_used"), "skills": out["skills_loaded"]})
        return jsonify(out)
    except Exception as e:
        return jsonify({"error": str(e)}), 502


@app.route("/rastro-api/orchestrator/run", methods=["POST"])
@require_auth(is_api=True)
def orchestrator_run_endpoint():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    prompt = str(body.get("prompt") or "Conduct full L1-L3 Agentic SOC threat triage, specialist MCP investigation, RAG/Web intel correlation, and Policy Gate evaluation.").strip()
    tid = str(body.get("tenant_id") or "rastro-hq").strip()
    rng = str(body.get("range") or "24h")
    web_mode = str(body.get("web_fallback_mode") or (cfg.get("web_intel") or {}).get("mode") or "auto").strip().lower()
    spec_ids = body.get("specialist_ids") or None
    tool_map = _build_agent_tool_map(cfg, rng=rng)

    def _rag_fn(q, tenant_id=tid, domain_tags=None, top_k=5):
        return rag_web_engine.search_rag_chunks(ch_query, q, tenant_id=tenant_id, domain_tags=domain_tags, top_k=top_k)

    def _web_fn(q, cfg=cfg, max_results=5):
        return rag_web_engine.web_search_intel(q, cfg=cfg, max_results=max_results)

    try:
        out = run_tiered_orchestration(
            prompt, tid, cfg, tool_map, read_skill_content, call_llm_metered,
            _rag_fn, _web_fn, evaluate_policy_gate,
            actor=request.rastro_user, web_mode=web_mode, specialist_ids=spec_ids,
        )
        append_audit("orchestrator_run", request.rastro_user, "soc_manager", "run_tiered_orchestration", target=tid, policy_decision="ALLOW_TIER0_READ", details={"stages": len(out.get("stages") or []), "usage": out.get("usage")})
        return jsonify(out)
    except Exception as e:
        return jsonify({"error": str(e)}), 502


@app.route("/rastro-api/policy/rules", methods=["GET", "POST"])
@require_auth(is_api=True)
def policy_rules_endpoint():
    cfg = load_config()
    pol = cfg.setdefault("policy", {})
    wcfg = cfg.setdefault("web_intel", dict(DEFAULT_CONFIG["web_intel"]))
    if request.method == "GET":
        return jsonify({
            "rules": list(pol.get("rules") or DEFAULT_POLICY_RULES),
            "web_intel": {
                "enabled": bool(wcfg.get("enabled", True)),
                "mode": wcfg.get("mode", "auto"),
                "provider": wcfg.get("provider", "builtin"),
                "allowed_domains": wcfg.get("allowed_domains") or [],
                "blocked_domains": wcfg.get("blocked_domains") or [],
            },
        })
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden: requires containment_approver / manage_settings"}), 403
    body = request.get_json(silent=True) or {}
    if body.get("reset_defaults"):
        pol["rules"] = json.loads(json.dumps(DEFAULT_POLICY_RULES))
    elif isinstance(body.get("rules"), list):
        cleaned = []
        for idx, r in enumerate(body["rules"][:40]):
            if not isinstance(r, dict) or not str(r.get("action_type") or "").strip():
                continue
            cleaned.append({
                "id": str(r.get("id") or f"PG-{idx+1:02d}").strip(),
                "action_type": re.sub(r"[^a-zA-Z0-9_.-]", "", str(r.get("action_type")).strip()),
                "tier": max(0, min(3, int(r.get("tier") if r.get("tier") is not None else 1))),
                "decision": str(r.get("decision") or "REQUIRE_HITL").upper(),
                "allowed_agent_tiers": [str(x).strip().upper() for x in (r.get("allowed_agent_tiers") or ["L1", "L2", "L3", "MANAGER"]) if str(x).strip()],
                "allowed_roles": [str(x).strip() for x in (r.get("allowed_roles") or ["*"]) if str(x).strip()],
                "description": str(r.get("description") or "").strip()[:180],
                "enabled": bool(r.get("enabled", True)),
            })
        pol["rules"] = cleaned
    if isinstance(body.get("web_intel"), dict):
        wi = body["web_intel"]
        if "enabled" in wi:
            wcfg["enabled"] = bool(wi["enabled"])
        if "mode" in wi:
            wcfg["mode"] = str(wi["mode"]).lower()
        for dk in ("allowed_domains", "blocked_domains"):
            if dk in wi:
                raw_d = wi[dk]
                wcfg[dk] = [x.strip().lower() for x in (raw_d.split(",") if isinstance(raw_d, str) else raw_d) if str(x).strip()]
    save_config(cfg)
    append_audit("policy_gate", request.rastro_user, "human", "update_policy_rules", target="policy.rules", policy_decision="ALLOW")
    return jsonify({"ok": True, "rules": pol.get("rules"), "web_intel": wcfg})


@app.route("/rastro-api/mcp-servers", methods=["GET", "POST"])
@require_auth(is_api=True)
def mcp_servers_endpoint():
    cfg = load_config()
    if request.method == "GET":
        safe_remote = []
        for s in (cfg.get("mcp_servers") or []):
            item = dict(s)
            if item.get("auth_token"):
                item["auth_token_set"] = True
                item["auth_token"] = mask_secret(item["auth_token"])
            item["auth"] = connector_auth.mask_auth_config(connector_auth.resolve_effective_auth(s))
            item["token_status"] = connector_auth.get_token_status(s)
            safe_remote.append(item)
        return jsonify({
            "native_domains": list(rag_web_engine.MCP_DOMAIN_SCOPES.values()),
            "remote_servers": safe_remote,
        })
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    sid = re.sub(r"[^a-zA-Z0-9_-]", "", str(body.get("id") or "").lower().strip())
    if not sid:
        sid = "mcp-" + re.sub(r"[^a-z0-9]+", "-", str(body.get("name") or "ext").lower()).strip("-")[:16] + "-" + uuid.uuid4().hex[:4]
    servers = list(cfg.get("mcp_servers") or [])
    existing = next((s for s in servers if s.get("id") == sid), None)
    tok_in = str(body.get("auth_token") or "")
    tok = (existing or {}).get("auth_token", "") if (tok_in.startswith("****") or tok_in == "__KEEP__") else tok_in.strip()
    raw_auth = body.get("auth") if isinstance(body.get("auth"), dict) else None
    ex_auth = (existing or {}).get("auth") if isinstance((existing or {}).get("auth"), dict) else None
    eff_auth = connector_auth.normalize_auth_config(
        raw_auth, existing_auth=ex_auth, legacy_auth_type="bearer" if tok else "none", legacy_api_key=tok
    )
    if eff_auth.get("type") == "static_token" and eff_auth.get("token"):
        tok = eff_auth["token"]
    rec = {
        "id": sid,
        "name": str(body.get("name") or sid).strip(),
        "category": str(body.get("category") or "NDR").strip(),
        "url": str(body.get("url") or "").strip(),
        "auth_token": tok,
        "auth": eff_auth,
        "verify_tls": bool(body.get("verify_tls", True)),
        "enabled": bool(body.get("enabled", True)),
        "cached_tools": (existing or {}).get("cached_tools") or [],
    }
    connector_auth.clear_token_cache(sid)
    cfg["mcp_servers"] = [rec if s.get("id") == sid else s for s in servers] if existing else servers + [rec]
    save_config(cfg)
    append_audit("mcp_registry", request.rastro_user, "human", "upsert_mcp_server", target=sid, policy_decision="ALLOW")
    return jsonify({"ok": True, "server": {**rec, "auth_token": mask_secret(rec["auth_token"])}})


@app.route("/rastro-api/mcp-servers/<sid>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_mcp_server_endpoint(sid):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    cfg["mcp_servers"] = [s for s in (cfg.get("mcp_servers") or []) if s.get("id") != sid]
    save_config(cfg)
    append_audit("mcp_registry", request.rastro_user, "human", "delete_mcp_server", target=sid, policy_decision="ALLOW")
    return jsonify({"ok": True})


@app.route("/rastro-api/mcp-servers/<sid>/test", methods=["POST"])
@require_auth(is_api=True)
def test_mcp_server_endpoint(sid):
    cfg = load_config()
    servers = list(cfg.get("mcp_servers") or [])
    srv = next((s for s in servers if s.get("id") == sid), None)
    if not srv:
        return jsonify({"error": "MCP server not found"}), 404
    res = rag_web_engine.discover_remote_mcp_tools(srv)
    if res.get("ok"):
        srv["cached_tools"] = [{"name": t.get("name"), "description": str(t.get("description") or "")[:120]} for t in (res.get("tools") or [])[:30]]
        cfg["mcp_servers"] = [srv if s.get("id") == sid else s for s in servers]
        save_config(cfg)
    return jsonify(res)


@app.route("/rastro-api/rag/docs", methods=["GET", "POST"])
@require_auth(is_api=True)
def rag_docs_endpoint():
    cfg = load_config()
    if request.method == "GET":
        tid = request.args.get("tenant_id") or None
        return jsonify({"docs": rag_web_engine.list_rag_documents(ch_query, tenant_id=tid)})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403

    if request.content_type and "multipart/form-data" in request.content_type.lower():
        fobj = request.files.get("file")
        if not fobj or not fobj.filename:
            return jsonify({"error": "file is required"}), 400
        raw_bytes = fobj.read()
        content, src_type = rag_web_engine.extract_text_from_upload(fobj.filename, raw_bytes)
        title = str(request.form.get("title") or fobj.filename).strip()
        category = str(request.form.get("category") or "sop_playbook").strip()
        raw_tags = str(request.form.get("domain_tags") or "siem")
        tags = [x.strip() for x in raw_tags.split(",") if x.strip()]
        tid = str(request.form.get("tenant_id") or "rastro-hq").strip()
        fname = fobj.filename
    else:
        body = request.get_json(silent=True) or {}
        title = str(body.get("title") or "").strip()
        content = str(body.get("content") or "").strip()
        category = str(body.get("category") or "sop_playbook").strip()
        raw_tags = body.get("domain_tags") or ["siem"]
        tags = [x.strip() for x in raw_tags.split(",")] if isinstance(raw_tags, str) else list(raw_tags)
        tid = str(body.get("tenant_id") or "rastro-hq").strip()
        src_type = str(body.get("source_type") or "markdown")
        fname = str(body.get("filename") or "")
        if not title or not content:
            return jsonify({"error": "title and content are required"}), 400

    try:
        doc = rag_web_engine.ingest_rag_document(
            ch_query, ch_insert, title=title, content=content, category=category,
            domain_tags=tags, filename=fname, source_type=src_type, tenant_id=tid, uploaded_by=request.rastro_user,
        )
        append_audit("rag_kb", request.rastro_user, "human", "ingest_rag_doc", target=doc["doc_id"], policy_decision="ALLOW")
        return jsonify({"ok": True, "doc": doc})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/rastro-api/rag/docs/<doc_id>", methods=["GET", "DELETE"])
@require_auth(is_api=True)
def rag_doc_detail_endpoint(doc_id):
    cfg = load_config()
    if request.method == "GET":
        doc = rag_web_engine.get_rag_document(ch_query, doc_id)
        if not doc:
            return jsonify({"error": "Document not found"}), 404
        return jsonify({"doc": doc})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    rag_web_engine.delete_rag_document(ch_query, doc_id)
    append_audit("rag_kb", request.rastro_user, "human", "delete_rag_doc", target=doc_id, policy_decision="ALLOW")
    return jsonify({"ok": True, "deleted": doc_id})


@app.route("/rastro-api/rag/search", methods=["POST"])
@require_auth(is_api=True)
def rag_search_endpoint():
    body = request.get_json(silent=True) or {}
    q = str(body.get("query") or "").strip()
    if not q:
        return jsonify({"error": "query is required"}), 400
    tid = body.get("tenant_id") or None
    tags = body.get("domain_tags") or None
    top_k = min(20, int(body.get("top_k") or 5))
    return jsonify(rag_web_engine.search_rag_chunks(ch_query, q, tenant_id=tid, domain_tags=tags, top_k=top_k))


@app.route("/rastro-api/web-intel/search", methods=["POST"])
@require_auth(is_api=True)
def web_intel_search_endpoint():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    q = str(body.get("query") or "").strip()
    if not q:
        return jsonify({"error": "query is required"}), 400
    dec, reason = evaluate_policy_gate("web_search_intel", 0, q[:60], cfg, actor_role=resolve_user_rbac(request.rastro_user, cfg)["role"])
    if dec.startswith("BLOCKED"):
        return jsonify({"error": reason, "policy_decision": dec}), 403
    res = rag_web_engine.web_search_intel(q, cfg=cfg, max_results=min(10, int(body.get("max_results") or 5)))
    append_audit("web_intel", request.rastro_user, "human", "web_search_intel", target=q[:100], policy_decision=dec)
    return jsonify(res)


@app.route("/rastro-api/tenants", methods=["GET", "POST"])
@require_auth(is_api=True)
def tenants_endpoint():
    cfg = load_config()
    tenants = list(cfg.get("tenants") or DEFAULT_TENANTS)
    if request.method == "GET":
        return jsonify({"tenants": tenants})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    tid = re.sub(r"[^a-z0-9_-]", "", str(body.get("id") or "").lower().strip())
    if not tid:
        tid = re.sub(r"[^a-z0-9]+", "-", str(body.get("name") or "tenant").lower()).strip("-")[:20] or "tenant"
    cidrs = body.get("cidrs")
    if isinstance(cidrs, str):
        cidrs = [x.strip() for x in cidrs.split(",") if x.strip()]
    rec = {
        "id": tid,
        "name": str(body.get("name") or tid),
        "cidrs": cidrs or ["10.0.0.0/8"],
        "sla_minutes": int(body.get("sla_minutes") or 60),
        "contact_email": str(body.get("contact_email") or "soc@rastro.local"),
    }
    cfg["tenants"] = [rec if t["id"] == tid else t for t in tenants] if any(t["id"] == tid for t in tenants) else tenants + [rec]
    save_config(cfg)
    append_audit("mssp_tenants", request.rastro_user, "human", "upsert_tenant", target=tid, policy_decision="ALLOW")
    return jsonify({"ok": True, "tenant": rec})


@app.route("/rastro-api/tenants/<tid>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_tenant_endpoint(tid):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden"}), 403
    if tid == "rastro-hq":
        return jsonify({"error": "Cannot delete default tenant"}), 400
    cfg["tenants"] = [t for t in (cfg.get("tenants") or DEFAULT_TENANTS) if t["id"] != tid]
    save_config(cfg)
    return jsonify({"ok": True})


@app.route("/rastro-api/rbac", methods=["GET", "POST"])
@require_auth(is_api=True)
def rbac_endpoint():
    cfg = load_config()
    rbac = dict(cfg.get("rbac") or DEFAULT_RBAC)
    if request.method == "GET":
        return jsonify({"rbac": rbac, "current_user": resolve_user_rbac(request.rastro_user, cfg)})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    uname = str(body.get("username") or "").strip()
    role = str(body.get("role") or "tier1_analyst").strip()
    tenants = body.get("tenants")
    if isinstance(tenants, str):
        tenants = [x.strip() for x in tenants.split(",") if x.strip()]
    if not uname:
        return jsonify({"error": "username required"}), 400
    rbac[uname] = {"role": role, "tenants": tenants or ["rastro-hq"]}
    cfg["rbac"] = rbac
    save_config(cfg)
    append_audit("mssp_rbac", request.rastro_user, "human", "update_rbac", target=uname, policy_decision="ALLOW", details=rbac[uname])
    return jsonify({"ok": True, "rbac": rbac})


@app.route("/rastro-api/users", methods=["GET", "POST"])
@require_auth(is_api=True)
def users_endpoint():
    cfg = load_config()
    _ensure_native_auth(cfg)
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden: requires containment_approver"}), 403
    rbac = dict(cfg.get("rbac") or DEFAULT_RBAC)

    if request.method == "GET":
        users = rastro_auth.list_users(current_user=request.rastro_user)
        return jsonify(
            {
                "ok": True,
                "users": users,
                "roles": sorted(VALID_RBAC_ROLES),
                "tenants": [t["id"] for t in (cfg.get("tenants") or DEFAULT_TENANTS)],
            }
        )

    body = request.get_json(silent=True) or {}
    uname = str(body.get("username") or "").strip()
    password = str(body.get("password") or "")
    role = str(body.get("role") or "tier1_analyst").strip()
    department = str(body.get("department") or "SOC").strip() or "SOC"
    description = str(body.get("description") or "").strip()
    tenants = _parse_tenants_list(body.get("tenants"), role)

    if not re.match(r"^[a-zA-Z0-9._-]{3,32}$", uname):
        return jsonify({"error": "Username must be 3-32 chars (letters, digits, ., _, -)"}), 400
    if uname.lower() in PROTECTED_USERS:
        return jsonify({"error": f"Username '{uname}' is reserved"}), 400

    ok, res = rastro_auth.create_user(uname, password, role, tenants, department, description)
    if not ok:
        code = 409 if "already exists" in str(res).lower() else 400
        return jsonify({"error": res}), code

    rbac[uname] = {"role": role, "tenants": tenants, "department": department, "description": description or f"RastroSOC {role}"}
    cfg["rbac"] = rbac
    save_config(cfg)
    append_audit(
        "user_mgmt",
        request.rastro_user,
        "human",
        "create_user",
        target=uname,
        policy_decision="ALLOW",
        details={"role": role, "tenants": tenants, "department": department},
    )
    return jsonify({"ok": True, **res}), 201


@app.route("/rastro-api/users/<username>", methods=["PUT", "DELETE"])
@require_auth(is_api=True)
def user_detail_endpoint(username):
    cfg = load_config()
    _ensure_native_auth(cfg)
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden: requires containment_approver"}), 403
    uname = str(username or "").strip()
    if not re.match(r"^[a-zA-Z0-9._-]{1,32}$", uname):
        return jsonify({"error": "Invalid username"}), 400
    if uname.lower() in SYSTEM_SERVICE_USERS:
        return jsonify({"error": "System service account cannot be modified"}), 403
    rbac = dict(cfg.get("rbac") or DEFAULT_RBAC)

    if request.method == "DELETE":
        if uname.lower() in PROTECTED_USERS:
            return jsonify({"error": "System user cannot be deleted"}), 403
        if uname == request.rastro_user:
            return jsonify({"error": "Cannot delete your own active account"}), 400
        deleted = rastro_auth.delete_user(uname)
        if not deleted:
            return jsonify({"error": f"User '{uname}' not found"}), 404
        rbac.pop(uname, None)
        cfg["rbac"] = rbac
        save_config(cfg)
        append_audit("user_mgmt", request.rastro_user, "human", "delete_user", target=uname, policy_decision="ALLOW")
        return jsonify({"ok": True, "deleted": uname})

    body = request.get_json(silent=True) or {}
    new_pw = str(body.get("password") or "")
    reset_2fa = bool(body.get("reset_2fa", False))
    if new_pw and uname == "admin":
        return jsonify({"error": "Gunakan tab Change My Password untuk mengubah password akun admin yang sedang login."}), 400

    ok, res = rastro_auth.update_user(
        uname,
        role=str(body.get("role")).strip() if body.get("role") else None,
        tenants=body.get("tenants") if "tenants" in body else None,
        department=body.get("department") if "department" in body else None,
        description=body.get("description") if "description" in body else None,
        password=new_pw or None,
        reset_2fa=reset_2fa,
    )
    if not ok:
        return jsonify({"error": res}), 404 if "not found" in str(res).lower() else 400

    rbac[uname] = {"role": res["role"], "tenants": res["tenants"], "department": res["department"], "description": f"RastroSOC {res['role']}"}
    cfg["rbac"] = rbac
    save_config(cfg)
    append_audit(
        "user_mgmt",
        request.rastro_user,
        "human",
        "reset_password_and_update" if new_pw else "update_user",
        target=uname,
        policy_decision="ALLOW",
        details={"role": res["role"], "tenants": res["tenants"], "department": res["department"], "password_changed": bool(new_pw), "totp_reset": reset_2fa},
    )
    return jsonify({"ok": True, **res})


# ------------------------------------------------------------------ Rastro EDR Sensor Fleet, Installers, Process & IOA Engine
@app.route("/rastro-api/edr/agents")
@require_auth(is_api=True)
def edr_agents_endpoint():
    if request.args.get("nocache") != "1":
        cached = _cache_get("agents:list", 4.0)
        if cached is not None:
            return jsonify(cached)
    cfg = load_config()
    res = list_edr_agents(cfg)
    _cache_set("agents:list", res)
    return jsonify(res)


@app.route("/rastro-api/edr/check-versions", methods=["POST"])
@require_auth(is_api=True)
def edr_check_versions_endpoint():
    _cache_invalidate("agents:")
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    probe_rtr = bool(body.get("probe_rtr", True))
    fleet = list_edr_agents(cfg)
    probe_results = []
    if probe_rtr:
        active_ids = [s["id"] for s in (fleet.get("sensors") or []) if s.get("status") == "active"]
        if active_ids:
            def _probe_one(sid):
                try:
                    return probe_sensor_rtr(cfg, sid)
                except Exception as exc:
                    return {"ok": False, "sensor_id": sid, "rtr_ready": False, "status": "Probe Error", "error": str(exc)}
            with ThreadPoolExecutor(max_workers=min(4, len(active_ids))) as pool:
                probe_results = list(pool.map(_probe_one, active_ids))
            fleet = list_edr_agents(cfg)

    checked_at_wib = utc_str_to_wib(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))
    summary = fleet.get("summary") or {}
    append_audit(
        "edr_version_check",
        request.rastro_user,
        "human",
        "check_all_sensor_versions",
        target=f"fleet:{summary.get('total', 0)}",
        policy_decision="ALLOW",
        details={"summary": summary, "probe_rtr": probe_rtr},
    )
    return jsonify(
        {
            "ok": True,
            "checked_at_wib": checked_at_wib,
            "probe_results": probe_results,
            **fleet,
        }
    )


@app.route("/rastro-api/edr/installer-command", methods=["POST"])
@require_auth(is_api=True)
def edr_installer_endpoint():
    body = request.get_json(silent=True) or {}
    os_type = str(body.get("os") or "windows")
    server_ip = str(body.get("server_ip") or "10.100.31.111").strip()
    sensor_name = str(body.get("sensor_name") or "").strip()
    group = str(body.get("group") or "default").strip()
    cmd_cap = bool(body.get("include_cmd_capture", True))
    return jsonify(build_installer_instructions(os_type, server_ip, sensor_name, group, cmd_cap))


@app.route("/rastro-api/edr/agents/<aid>/isolate", methods=["POST"])
@require_auth(is_api=True)
def edr_isolate_agent_endpoint(aid):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    fleet = list_edr_agents(cfg)
    sensor = next((s for s in fleet.get("sensors", []) if s["id"] == str(aid)), None)
    if not sensor:
        return jsonify({"error": "Sensor not found"}), 404
    target = sensor["ip"] if sensor["ip"] not in ("-", "127.0.0.1", "any") else sensor["name"]
    p_dec, p_reason = evaluate_policy_gate("isolate_host", 2, target, cfg)
    if p_dec.startswith("BLOCKED"):
        append_audit("edr_isolate", request.rastro_user, "human", "request_isolate", target=target, policy_decision=p_dec)
        return jsonify({"error": f"Blocked by Policy Gate: {p_reason}"}), 403

    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(minutes=int((cfg.get("policy") or {}).get("tier2_approval_ttl_minutes") or 30))
    app_id = "apr-" + uuid.uuid4().hex[:10]
    approval = {
        "id": app_id,
        "created_at": now_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "expires_at": exp_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "alert_id": f"edr-sensor-{aid}",
        "detection_id": f"edr-{aid}",
        "title": f"Manual Host Isolation Request: {sensor['name']} ({target})",
        "src_ip": target,
        "dst_ip": "",
        "action_tier": 2,
        "action_type": "isolate_host",
        "target": target,
        "proposed_params": json.dumps({"agent_id": aid, "sensor_name": sensor["name"]}),
        "ai_verdict": "Analyst Requested",
        "ai_confidence": 95,
        "ai_summary": f"Operator {request.rastro_user} requested host isolation for EDR sensor {sensor['name']} (ID {aid}, OS {sensor['os']}).",
        "cited_evidence": f"sensor_id={aid} name={sensor['name']} ip={sensor['ip']}",
        "status": "PENDING",
        "decided_by": "",
        "decided_at": "1970-01-01 00:00:00.000",
        "decision_note": "",
        "human_verdict": "",
        "execution_result": "",
    }
    ch_insert("rastrosoc.approval_queue", [approval])
    send_telegram_hitl_card(approval, cfg)
    append_audit("edr_isolate", request.rastro_user, "human", "enqueue_isolate_host", target=target, policy_decision=p_dec, details={"approval_id": app_id})
    return jsonify({"ok": True, "approval": approval})


@app.route("/rastro-api/edr/processes")
@require_auth(is_api=True)
def edr_processes_endpoint():
    q = request.args.get("q", "")
    host = request.args.get("host", "")
    rng = request.args.get("range", "24h")
    limit = max(1, min(200, int(request.args.get("limit", 80))))
    return jsonify(search_process_telemetry(ch_query, q=q, host=host, time_range=rng, limit=limit))


@app.route("/rastro-api/edr/agents/<path:aid>/telemetry")
@require_auth(is_api=True)
def edr_agent_telemetry_endpoint(aid):
    cfg = load_config()
    q = request.args.get("q", "")
    rng = request.args.get("range", "24h")
    limit = max(1, min(250, int(request.args.get("limit", 120))))
    return jsonify(get_sensor_telemetry(cfg, ch_query, aid, q=q, time_range=rng, limit=limit))


@app.route("/rastro-api/edr/process-tree")
@require_auth(is_api=True)
def edr_process_tree_endpoint():
    host = request.args.get("host", "")
    entity_ip = request.args.get("entity_ip", "")
    incident_id = request.args.get("incident_id", "")
    rng = request.args.get("range", "30d")
    return jsonify(build_falcon_attack_graph(ch_query, host=host, entity_ip=entity_ip, incident_id=incident_id, time_range=rng))


# ------------------------------------------------------------------ Rastro Real Time Response (RTR)
@app.route("/rastro-api/rtr/sessions", methods=["GET", "POST"])
@require_auth(is_api=True)
def rtr_sessions_endpoint():
    cfg = load_config()
    if request.method == "GET":
        return jsonify({"sessions": list_rtr_sessions(ch_query)})
    body = request.get_json(silent=True) or {}
    sid = str(body.get("sensor_id") or "000").strip()
    sess = create_rtr_session(cfg, ch_insert, sid, request.rastro_user)
    append_audit("rtr_session", request.rastro_user, "rastro_rtr", "open_session", target=f"{sess['sensor_id']}:{sess['sensor_name']}", policy_decision="ALLOW")
    return jsonify({"ok": True, "session": sess})


@app.route("/rastro-api/rtr/sessions/<sid>/close", methods=["POST"])
@require_auth(is_api=True)
def rtr_close_session_endpoint(sid):
    sess = close_rtr_session(sid)
    if not sess:
        return jsonify({"error": "Session not found"}), 404
    append_audit("rtr_session", request.rastro_user, "rastro_rtr", "close_session", target=sid, policy_decision="ALLOW")
    return jsonify({"ok": True, "session": sess})


@app.route("/rastro-api/rtr/exec", methods=["POST"])
@require_auth(is_api=True)
def rtr_exec_endpoint():
    cfg = load_config()
    rbac = resolve_user_rbac(request.rastro_user, cfg)
    body = request.get_json(silent=True) or {}
    session_id = str(body.get("session_id") or "").strip()
    sensor_id = str(body.get("sensor_id") or "000").strip()
    command = str(body.get("command") or "").strip()
    approval_id = str(body.get("approval_id") or "").strip()
    out = execute_rtr_command(cfg, ch_query, ch_insert, evaluate_policy_gate, append_audit, session_id, sensor_id, command, request.rastro_user, rbac, approval_id=approval_id)
    if not out.get("ok"):
        return jsonify(out), 400
    return jsonify(out)


@app.route("/rastro-api/rtr/history")
@require_auth(is_api=True)
def rtr_history_endpoint():
    sid = request.args.get("sensor_id", "")
    sess = request.args.get("session_id", "")
    lim = int(request.args.get("limit", 80))
    return jsonify({"commands": list_rtr_history(ch_query, sensor_id=sid, session_id=sess, limit=lim)})


@app.route("/rastro-api/rtr/scripts", methods=["GET", "POST"])
@require_auth(is_api=True)
def rtr_scripts_endpoint():
    cfg = load_config()
    if request.method == "GET":
        return jsonify({"scripts": list_all_rtr_scripts(cfg)})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    name = re.sub(r"[^a-zA-Z0-9_-]", "-", str(body.get("name") or "").strip().lower()).strip("-")
    content = str(body.get("content") or "").strip()
    if not name or not content:
        return jsonify({"error": "Script name and content required"}), 400
    rec = {
        "name": name,
        "os": str(body.get("os") or "linux").strip().lower(),
        "tier": "TIER2_ADMIN",
        "description": str(body.get("description") or "Custom Rastro RTR Cloud Script").strip(),
        "content": content,
    }
    scripts = [s for s in (cfg.get("rtr_scripts") or []) if s.get("name") != name]
    scripts.append(rec)
    cfg["rtr_scripts"] = scripts
    save_config(cfg)
    append_audit("rtr_script", request.rastro_user, "rastro_rtr", "upsert_script", target=name, policy_decision="ALLOW")
    return jsonify({"ok": True, "script": rec})


@app.route("/rastro-api/rtr/scripts/<name>", methods=["DELETE"])
@require_auth(is_api=True)
def rtr_delete_script_endpoint(name):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    before = len(cfg.get("rtr_scripts") or [])
    cfg["rtr_scripts"] = [s for s in (cfg.get("rtr_scripts") or []) if s.get("name") != name]
    save_config(cfg)
    return jsonify({"ok": True, "deleted": before - len(cfg["rtr_scripts"])})


@app.route("/rastro-api/rtr/deploy-snippet", methods=["POST"])
@require_auth(is_api=True)
def rtr_deploy_snippet_endpoint():
    body = request.get_json(silent=True) or {}
    return jsonify(build_rtr_deploy_snippet(body.get("os", "windows"), body.get("server_ip", "10.100.31.111")))


@app.route("/rastro-api/rtr/callback", methods=["POST"])
def rtr_callback_endpoint():
    cfg = load_config()
    tok = request.headers.get("X-Rastro-RTR-Token", "")
    if not tok or tok != cfg.get("rtr_callback_token"):
        return jsonify({"error": "Forbidden"}), 403
    body = request.get_json(silent=True) or {}
    jid = str(body.get("job_id") or "").strip()
    if not jid:
        return jsonify({"error": "job_id required"}), 400
    record_rtr_callback(jid, body)
    return jsonify({"ok": True})


@app.route("/rastro-api/rtr/probe/<path:aid>", methods=["POST"])
@require_auth(is_api=True)
def rtr_probe_endpoint(aid):
    cfg = load_config()
    res = probe_sensor_rtr(cfg, aid)
    append_audit("rtr_probe", request.rastro_user, "rastro_rtr", "probe_rtr", target=str(aid), policy_decision="ALLOW" if res.get("rtr_ready") else "TELEMETRY_ONLY")
    return jsonify(res)


@app.route("/rastro-api/rtr/sync-core", methods=["POST"])
@require_auth(is_api=True)
def rtr_sync_core_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    res = sync_rtr_core_to_shared(cfg)
    _cache_invalidate("agents:")
    append_audit("rtr_sync", request.rastro_user, "rastro_rtr", "sync_core_shared", target="shared/default", policy_decision="ALLOW", details=res)
    return jsonify(res)


# ------------------------------------------------------------------ Rust Native Agent Channel
def _get_agent_auth_token(cfg=None):
    c = cfg or load_config()
    tok = str(c.get("agent_auth_token") or "").strip()
    if not tok:
        tok = secrets.token_hex(24)
        c["agent_auth_token"] = tok
        save_config(c)
    return tok


def _verify_rust_agent_req():
    tok = request.headers.get("X-Rastro-Agent-Token", "").strip()
    expected = _get_agent_auth_token()
    return bool(tok and expected and secrets.compare_digest(tok, expected))


def _update_rust_agents_file(agent_id, rec):
    p = "/var/lib/rastrosoc/rust_agents.json"
    os.makedirs(os.path.dirname(p), exist_ok=True)
    lock_p = p + ".lock"
    with open(lock_p, "w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        try:
            cur = {}
            if os.path.exists(p):
                try:
                    cur = json.load(open(p, "r")) or {}
                except Exception:
                    cur = {}
            old = cur.get(agent_id) or {}
            old.update(rec)
            cur[agent_id] = old
            tmp = p + ".tmp"
            with open(tmp, "w") as f:
                json.dump(cur, f, indent=2)
            os.replace(tmp, p)
        finally:
            fcntl.flock(lf, fcntl.LOCK_UN)


@app.route("/rastro-api/agent/register", methods=["POST"])
def rust_agent_register():
    if not _verify_rust_agent_req():
        return jsonify({"error": "Forbidden"}), 403
    body = request.get_json(silent=True) or {}
    aid = re.sub(r"[^a-zA-Z0-9._-]", "_", str(body.get("agent_id") or "").strip())
    if not aid:
        return jsonify({"error": "agent_id required"}), 400
    now_ts = time.time()
    now_wib = utc_str_to_wib(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))
    rec = {
        "agent_id": aid,
        "sensor_id": str(body.get("sensor_id") or aid),
        "hostname": str(body.get("hostname") or aid),
        "ip": str(body.get("ip") or request.headers.get("X-Real-IP") or request.remote_addr or "-"),
        "os": str(body.get("os") or body.get("platform") or "linux"),
        "platform": str(body.get("platform") or "linux"),
        "arch": str(body.get("arch") or "x86_64"),
        "version": str(body.get("version") or "1.0.0"),
        "rss_mb": float(body.get("rss_mb") or 0.0),
        "last_seen_ts": now_ts,
        "last_seen_wib": now_wib,
    }
    if body.get("capabilities"):
        rec["capabilities"] = body["capabilities"]
    _update_rust_agents_file(aid, rec)
    _cache_invalidate("agents:")
    return jsonify({"ok": True, "agent_id": aid, "sensor_id": rec["sensor_id"]})


@app.route("/rastro-api/agent/poll")
def rust_agent_poll():
    if not _verify_rust_agent_req():
        return jsonify({"error": "Forbidden"}), 403
    aid = re.sub(r"[^a-zA-Z0-9._-]", "_", str(request.args.get("agent_id") or "").strip())
    if not aid:
        return jsonify({"error": "agent_id required"}), 400
    timeout_s = max(1, min(25, int(request.args.get("timeout", 18))))
    qdir = os.path.join("/var/lib/rastrosoc/agent_queues", aid)
    os.makedirs(qdir, exist_ok=True)
    _update_rust_agents_file(aid, {
        "last_seen_ts": time.time(),
        "last_seen_wib": utc_str_to_wib(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")),
    })
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        files = sorted(f for f in os.listdir(qdir) if f.endswith(".json"))
        if files:
            fp = os.path.join(qdir, files[0])
            try:
                job = json.load(open(fp, "r"))
                os.remove(fp)
                return jsonify(job), 200
            except Exception:
                try:
                    os.remove(fp)
                except Exception:
                    pass
        time.sleep(0.03)
    return ("", 204)


@app.route("/rastro-api/agent/result", methods=["POST"])
def rust_agent_result():
    if not _verify_rust_agent_req():
        return jsonify({"error": "Forbidden"}), 403
    body = request.get_json(silent=True) or {}
    jid = re.sub(r"[^a-zA-Z0-9._-]", "_", str(body.get("job_id") or "").strip())
    if not jid:
        return jsonify({"error": "job_id required"}), 400
    rdir = "/var/lib/rastrosoc/agent_results"
    os.makedirs(rdir, exist_ok=True)
    p = os.path.join(rdir, f"{jid}.json")
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(body, f)
    os.replace(tmp, p)
    return jsonify({"ok": True})


@app.route("/rastro-api/agent/installer-command", methods=["POST"])
@require_auth(is_api=True)
def rust_agent_installer_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    srv = str(body.get("server_ip") or "10.100.31.111").strip()
    os_k = str(body.get("os") or "windows").lower().strip()
    sid = re.sub(r"[^a-zA-Z0-9._-]", "", str(body.get("sensor_id") or "").strip())
    persistent = bool(body.get("persistent", True))
    tok = _get_agent_auth_token(cfg)
    sid_arg = f" --sensor-id {sid}" if sid else ""
    if os_k == "windows":
        bin_url = f"https://{srv}/rastro-assets/rastro-agent-windows-amd64.exe"
        ps_sid = f" --sensor-id {sid}" if sid else ""
        if persistent:
            cmd = (
                "[Net.ServicePointManager]::ServerCertificateValidationCallback={$true}; "
                '$d="C:\\Program Files\\RastroAgent"; New-Item -ItemType Directory -Force -Path $d | Out-Null; '
                f'Invoke-WebRequest -Uri "{bin_url}" -OutFile "$d\\rastro-agent.exe" -UseBasicParsing; '
                f'$act = New-ScheduledTaskAction -Execute "$d\\rastro-agent.exe" -Argument "--server https://{srv} --token {tok} --insecure{ps_sid}"; '
                '$trg = New-ScheduledTaskTrigger -AtStartup; $prn = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest; '
                '$set = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 0); '
                'Register-ScheduledTask -TaskName "RastroAgent" -Action $act -Trigger $trg -Principal $prn -Settings $set -Force | Out-Null; Start-ScheduledTask -TaskName "RastroAgent"'
            )
        else:
            ps_arr = f', "--sensor-id", "{sid}"' if sid else ""
            cmd = (
                "[Net.ServicePointManager]::ServerCertificateValidationCallback={$true}; "
                '$d="C:\\Program Files\\RastroAgent"; New-Item -ItemType Directory -Force -Path $d | Out-Null; '
                f'Invoke-WebRequest -Uri "{bin_url}" -OutFile "$d\\rastro-agent.exe" -UseBasicParsing; '
                f'Start-Process -FilePath "$d\\rastro-agent.exe" -ArgumentList "--server","https://{srv}","--token","{tok}","--insecure"{ps_arr} -WindowStyle Hidden'
            )
    elif os_k == "kubernetes":
        bin_url = f"https://{srv}/rastro-assets/rastro-agent-linux-amd64"
        cmd = (
            f"kubectl -n rastrosoc create secret generic rastro-agent-secret --from-literal=RASTRO_SERVER_URL=https://{srv} --from-literal=RASTRO_AGENT_TOKEN={tok} --dry-run=client -o yaml | kubectl apply -f - && "
            "kubectl apply -f deploy/kubernetes/rastro-agent-daemonset.yaml"
        )
    else:
        bin_url = f"https://{srv}/rastro-assets/rastro-agent-linux-amd64"
        cmd = (
            f"curl -skL \"{bin_url}\" -o /opt/rastrosoc/bin/rastro-agent && chmod 750 /opt/rastrosoc/bin/rastro-agent && "
            f"nohup /opt/rastrosoc/bin/rastro-agent --server https://{srv} --token {tok}{sid_arg} --insecure >/var/log/rastro-agent.log 2>&1 &"
        )
    return jsonify({"ok": True, "os": os_k, "bin_url": bin_url, "command": cmd, "token_preview": tok[:6] + "..."})


@app.route("/rastro-api/ioa/rules", methods=["GET", "POST"])
@require_auth(is_api=True)
def ioa_rules_endpoint():
    cfg = load_config()
    rules = list(cfg.get("ioa_rules") or DEFAULT_IOA_RULES)
    if request.method == "GET":
        return jsonify({"rules": rules})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    rid = re.sub(r"[^a-zA-Z0-9_-]", "", str(body.get("id") or "").strip())
    if not rid:
        rid = "IOA-" + uuid.uuid4().hex[:6].upper()
    existing = next((r for r in rules if r["id"] == rid), None)
    pat = str(body.get("pattern") if "pattern" in body else (existing or {}).get("pattern", "")).strip()
    if not pat:
        return jsonify({"error": "regex pattern is required"}), 400
    try:
        re.compile(pat)
    except re.error as e:
        return jsonify({"error": f"Invalid regex: {e}"}), 400
    rec = {
        "id": rid,
        "name": str(body.get("name") or (existing or {}).get("name") or rid).strip(),
        "tactic": str(body.get("tactic") or (existing or {}).get("tactic") or "Execution").strip(),
        "mitre_id": str(body.get("mitre_id") or (existing or {}).get("mitre_id") or "T1059").strip().upper(),
        "severity": str(body.get("severity") or (existing or {}).get("severity") or "high").strip().lower(),
        "pattern": pat,
        "description": str(body.get("description") if "description" in body else (existing or {}).get("description", "")).strip(),
        "enabled": bool(body.get("enabled") if "enabled" in body else (existing or {}).get("enabled", True)),
    }
    cfg["ioa_rules"] = [rec if r["id"] == rid else r for r in rules] if existing else rules + [rec]
    save_config(cfg)
    append_audit("ioa_rule", request.rastro_user, "human", "upsert_ioa", target=rid, policy_decision="ALLOW")
    return jsonify({"ok": True, "rule": rec})


@app.route("/rastro-api/ioa/rules/<rid>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_ioa_rule_endpoint(rid):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    rules = list(cfg.get("ioa_rules") or DEFAULT_IOA_RULES)
    before = len(rules)
    cfg["ioa_rules"] = [r for r in rules if r["id"] != rid]
    save_config(cfg)
    append_audit("ioa_rule", request.rastro_user, "human", "delete_ioa", target=rid, policy_decision="ALLOW")
    return jsonify({"ok": True, "deleted": before - len(cfg["ioa_rules"])})


@app.route("/rastro-api/ioa/scan", methods=["POST"])
@require_auth(is_api=True)
def ioa_scan_endpoint():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    rng = str(body.get("range") or "30d")
    rules = cfg.get("ioa_rules") or DEFAULT_IOA_RULES
    res = scan_behavioral_ioas(ch_query, rules, time_range=rng)
    append_audit("ioa_scan", request.rastro_user, "edr_ioa_engine", "scan_ioa", target=rng, policy_decision="ALLOW_TIER0_READ", details={"detections": res["total_detections"]})
    return jsonify(res)


# ------------------------------------------------------------------ Unified Exposure Management (Agent + Network Probe + Importer)
@app.route("/rastro-api/agent/exposure", methods=["POST"])
def rust_agent_exposure_endpoint():
    if not _verify_rust_agent_req():
        return jsonify({"error": "Forbidden"}), 403
    body = request.get_json(silent=True) or {}
    if not body.get("agent_id") and not body.get("sensor_id"):
        return jsonify({"error": "agent_id or sensor_id required"}), 400
    cfg = load_config()
    res = exposure_engine.ingest_agent_exposure(body, ch_query, ch_insert, cfg=cfg, notify_fn=dispatch_notifications)
    if res.get("drifts_detected", 0) > 0:
        _run_soar_for_event({"alert_id": res["asset_id"], "source": "exposure_drift", "rule_level": 12 if res.get("kev_count", 0) > 0 else 10, "det_title": f"Exposure Drift on {res['asset_id']}", "src_ip": body.get("ip", "-"), "agent_id": body.get("sensor_id", ""), "is_kev": res.get("kev_count", 0) > 0}, cfg)
    _cache_invalidate("exposure:")
    return jsonify(res)


def _get_cloud_ingest_token(cfg=None):
    c = cfg or load_config()
    tok = str(c.get("cloud_ingest_token") or "").strip()
    if not tok:
        tok = secrets.token_hex(24)
        c["cloud_ingest_token"] = tok
        save_config(c)
    return tok


def _verify_ingest_or_user():
    tok = request.headers.get("X-Rastro-Ingest-Token", "").strip()
    if not tok:
        auth_h = request.headers.get("Authorization", "").strip()
        if auth_h.lower().startswith("bearer "):
            tok = auth_h[7:].strip()
    expected = _get_cloud_ingest_token()
    if tok and expected and secrets.compare_digest(tok, expected):
        return "ingest-webhook"
    return verify_user_request()


def _soar_rtr_readonly_helper(agent_or_sensor, target_ip):
    cfg = load_config()
    agents_map = _load_rust_agents_map()
    now_ts = time.time()
    aid = ""
    for k, info in agents_map.items():
        if now_ts - float(info.get("last_seen_ts") or 0) > 120:
            continue
        if agent_or_sensor in (k, info.get("sensor_id"), info.get("hostname"), info.get("ip")) or target_ip == info.get("ip"):
            aid = k
            break
    if not aid:
        return {"executed": False, "note": "No matching online Rust agent"}
    ps_res = _enqueue_and_wait_rust_agent(aid, "soar-triage", "ps", "/tmp", timeout_sec=10.0)
    return {"executed": True, "agent_id": aid, "ps_exit": (ps_res or {}).get("exit_code")}


def _run_soar_for_event(alert_row, cfg, actor="soar-engine", force_pb_id=""):
    try:
        return playbooks_engine.evaluate_and_run_playbooks(
            alert_row, cfg, ch_query, ch_insert, append_audit,
            rtr_fn=_soar_rtr_readonly_helper, notify_fn=dispatch_notifications,
            actor=actor, force_pb_id=force_pb_id,
        )
    except Exception:
        return []


@app.route("/rastro-api/agent/events", methods=["POST"])
def rust_agent_events_endpoint():
    if not _verify_rust_agent_req():
        return jsonify({"error": "Forbidden"}), 403
    body = request.get_json(silent=True) or {}
    aid = str(body.get("agent_id") or "rust-agent")
    sid = str(body.get("sensor_id") or aid)
    host = str(body.get("hostname") or sid)
    ip = str(body.get("ip") or "-")
    evs = body.get("events") or []
    alerts = []
    for ev in evs:
        if not isinstance(ev, dict):
            continue
        etype = str(ev.get("event_type") or "modified")
        fpath = str(ev.get("path") or "unknown")
        sev = str(ev.get("severity") or "medium").lower()
        lvl = 10 if sev == "high" else 8
        alerts.append(cloud_connectors._make_alert_row(
            rule_id=f"FIM-{etype.upper()}",
            rule_level=lvl,
            title=f"Native FIM/Persistence {etype.upper()}: {fpath} on {host}",
            source="rastro_fim",
            decoder_name="rust_agent_fim",
            mitre_ids=["T1547" if ("run" in fpath.lower() or "task:" in fpath.lower() or "cron" in fpath.lower() or "systemd" in fpath.lower()) else "T1565"],
            agent_id=sid,
            agent_name=host,
            location=fpath,
            src_ip=ip,
            det_category="fim_persistence",
            det_description=f"prev={ev.get('prev_hash', '')} new={ev.get('new_hash', '')}",
            full_log=f"FIM {etype} on {host} ({ip}): {fpath}",
            raw_obj=ev,
            proc_name="rastro-fim",
            proc_cmd=fpath,
            proc_user="root",
        ))
    if alerts:
        ch_insert("rastrosoc.alerts", alerts)
        cfg = load_config()
        for a in alerts:
            if int(a.get("rule_level") or 0) >= 8:
                _run_soar_for_event(a, cfg, actor=f"agent:{sid}")
        _cache_invalidate("health:")
    return jsonify({"ok": True, "events_ingested": len(alerts)})


@app.route("/rastro-api/agent/self-update", methods=["POST"])
@require_auth(is_api=True)
def rust_agent_self_update_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    req_aid = str(body.get("agent_id") or "").strip()
    req_sid = str(body.get("sensor_id") or "").strip()
    force = bool(body.get("force", False))
    agents_map = _load_rust_agents_map()
    now_ts = time.time()
    cmd = "self_update force" if force else "self_update"
    results = []
    for aid, info in agents_map.items():
        if now_ts - float(info.get("last_seen_ts") or 0) > 120:
            continue
        if req_aid and aid != req_aid:
            continue
        if req_sid and str(info.get("sensor_id") or "") != req_sid:
            continue
        res = _enqueue_and_wait_rust_agent(aid, "self-update", cmd, "/tmp", timeout_sec=18.0)
        results.append({"agent_id": aid, "sensor_id": info.get("sensor_id", aid), "ok": bool(res and res.get("exit_code") == 0), "stdout": (res or {}).get("stdout", ""), "stderr": (res or {}).get("stderr", "")})
    if not results:
        return jsonify({"ok": False, "error": "No online Rust agent matched"}), 404
    append_audit("agent_self_update", request.rastro_user, "human", "self_update", target=",".join(r["agent_id"] for r in results), policy_decision="ALLOW")
    return jsonify({"ok": any(r["ok"] for r in results), "results": results})


@app.route("/rastro-api/exposure/summary")
@require_auth(is_api=True)
def exposure_summary_endpoint():
    nocache = request.args.get("nocache") == "1"
    if not nocache:
        cached = _cache_get("exposure:summary", 6.0)
        if cached is not None:
            return jsonify(cached)
    res = exposure_engine.get_exposure_summary(ch_query)
    _cache_set("exposure:summary", res)
    return jsonify(res)


@app.route("/rastro-api/exposure/assets")
@require_auth(is_api=True)
def exposure_assets_endpoint():
    lim = int(request.args.get("limit", 100))
    return jsonify({"assets": exposure_engine.list_exposure_assets(ch_query, limit=lim)})


@app.route("/rastro-api/exposure/findings")
@require_auth(is_api=True)
def exposure_findings_endpoint():
    return jsonify({
        "findings": exposure_engine.list_exposure_findings(
            ch_query,
            asset_id=request.args.get("asset_id", "").strip(),
            category=request.args.get("category", "").strip(),
            severity=request.args.get("severity", "").strip(),
            kev_only=request.args.get("kev_only", "").lower() in ("1", "true", "yes"),
            status=request.args.get("status", "open").strip(),
            q=request.args.get("q", "").strip(),
            limit=int(request.args.get("limit", 200)),
        )
    })


@app.route("/rastro-api/exposure/findings/status", methods=["POST"])
@app.route("/rastro-api/exposure/findings/<path:finding_id>/status", methods=["POST"])
@require_auth(is_api=True)
def exposure_finding_status_endpoint(finding_id=""):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    fid = finding_id or str(body.get("finding_id") or "").strip()
    aid = str(body.get("asset_id") or "").strip()
    new_st = str(body.get("status") or "").strip().lower()
    if not aid or not fid:
        return jsonify({"error": "asset_id and finding_id are required"}), 400
    try:
        res = exposure_engine.update_finding_status(ch_query, ch_insert, aid, fid, new_st)
        _cache_invalidate("exposure:")
        append_audit("exposure_finding", request.rastro_user, "human", f"status:{new_st}", target=f"{aid}/{fid}", policy_decision="ALLOW")
        return jsonify(res)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/rastro-api/exposure/scan/agent", methods=["POST"])
@require_auth(is_api=True)
def exposure_scan_agent_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    req_aid = str(body.get("agent_id") or "").strip()
    req_sid = str(body.get("sensor_id") or "").strip()
    agents_map = _load_rust_agents_map()
    now_ts = time.time()
    targets = []
    for aid, info in agents_map.items():
        if now_ts - float(info.get("last_seen_ts") or 0) > 120:
            continue
        if req_aid and aid != req_aid:
            continue
        if req_sid and str(info.get("sensor_id") or "") != req_sid:
            continue
        targets.append((aid, info))

    if not targets:
        return jsonify({"ok": False, "error": "No online Rust agent matched the target"}), 404

    results = []
    for aid, info in targets:
        res = _enqueue_and_wait_rust_agent(aid, "exposure-on-demand", "exposure_scan", "/tmp", timeout_sec=22.0)
        parsed = {}
        ok = bool(res and int(res.get("exit_code", 1)) == 0)
        if res and res.get("stdout"):
            try:
                parsed = json.loads(res["stdout"])
            except Exception:
                parsed = {"raw": res.get("stdout", "")[:300]}
        results.append({
            "agent_id": aid,
            "sensor_id": info.get("sensor_id", aid),
            "hostname": info.get("hostname", aid),
            "ok": ok,
            "duration_ms": (res or {}).get("duration_ms", 0),
            "summary": parsed,
            "stderr": (res or {}).get("stderr", "") if not ok else "",
        })
    _cache_invalidate("exposure:")
    append_audit("exposure_scan", request.rastro_user, "human", "agent_scan", target=",".join(a for a, _ in targets), policy_decision="ALLOW_TIER0_READ")
    return jsonify({"ok": any(r["ok"] for r in results), "scanned": len(results), "results": results})


@app.route("/rastro-api/exposure/scan/network", methods=["POST"])
@require_auth(is_api=True)
def exposure_scan_network_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    target = str(body.get("target") or "").strip()
    raw_ports = body.get("ports")
    ports = None
    if isinstance(raw_ports, str) and raw_ports.strip():
        ports = [int(p.strip()) for p in raw_ports.split(",") if p.strip().isdigit()]
    elif isinstance(raw_ports, list):
        ports = [int(p) for p in raw_ports if str(p).isdigit()]
    try:
        res = exposure_engine.run_network_exposure_probe(target, ports=ports, actor=request.rastro_user, cfg=cfg, ch_query=ch_query, ch_insert=ch_insert, notify_fn=dispatch_notifications)
        _cache_invalidate("exposure:")
        append_audit("exposure_probe", request.rastro_user, "exposure_engine", "network_probe", target=target, policy_decision="ALLOW_TIER0_READ", details={"assets": res["assets_discovered"], "findings": res["findings_total"]})
        return jsonify(res)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/rastro-api/exposure/feeds/sync", methods=["POST"])
@require_auth(is_api=True)
def exposure_feeds_sync_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    try:
        res = exposure_engine.sync_cisa_kev()
        _cache_invalidate("exposure:")
        append_audit("exposure_feeds", request.rastro_user, "exposure_engine", "sync_cisa_kev", target="cisa_kev", policy_decision="ALLOW", details={"count": res["count"]})
        return jsonify(res)
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 502


@app.route("/rastro-api/exposure/import", methods=["POST"])
@require_auth(is_api=True)
def exposure_import_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    raw_payload = body.get("payload") or body.get("content") or ""
    if isinstance(raw_payload, (dict, list)):
        raw_payload = json.dumps(raw_payload)
    fmt = str(body.get("format") or "auto").strip()
    try:
        res = exposure_engine.import_scanner_report(raw_payload, fmt=fmt, actor=request.rastro_user, ch_query=ch_query, ch_insert=ch_insert)
        _cache_invalidate("exposure:")
        append_audit("exposure_import", request.rastro_user, "exposure_engine", f"import_{res['format']}", target=fmt, policy_decision="ALLOW", details=res)
        return jsonify(res)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/rastro-api/exposure/scans")
@require_auth(is_api=True)
def exposure_scans_endpoint():
    lim = int(request.args.get("limit", 40))
    return jsonify({"scans": exposure_engine.list_exposure_scans(ch_query, limit=lim)})


@app.route("/rastro-api/exposure/remediate", methods=["POST"])
@require_auth(is_api=True)
def exposure_remediate_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    asset_id = str(body.get("asset_id") or "").strip()
    finding_id = str(body.get("finding_id") or "").strip()
    sensor_id = str(body.get("sensor_id") or "").strip()
    rem_cmd = str(body.get("command") or "").strip()
    title = str(body.get("title") or finding_id or "Exposure Remediation").strip()
    host_ip = str(body.get("ip") or "").strip()
    if not sensor_id and asset_id.startswith("sensor:"):
        sensor_id = asset_id.split("sensor:", 1)[1]
    if not rem_cmd:
        return jsonify({"error": "Remediation command is required"}), 400
    target = sensor_id or host_ip or asset_id
    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(hours=4)
    app_id = "apr-" + uuid.uuid4().hex[:10]
    approval = {
        "id": app_id,
        "created_at": now_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "expires_at": exp_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "alert_id": finding_id or asset_id,
        "detection_id": asset_id,
        "title": f"[Exposure Remediation] {title[:120]}",
        "src_ip": host_ip or target,
        "dst_ip": "10.100.31.111",
        "action_tier": 1,
        "action_type": "exposure_remediation",
        "target": target,
        "proposed_params": json.dumps({"asset_id": asset_id, "finding_id": finding_id, "command": rem_cmd}),
        "ai_verdict": "True Positive",
        "ai_confidence": 95,
        "ai_summary": f"Queued from Exposure Management for {target}. Proposed RTR remediation: {rem_cmd}",
        "cited_evidence": f"asset={asset_id} finding={finding_id}",
        "status": "PENDING",
        "decided_by": "",
        "decided_at": now_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "decision_note": "",
        "human_verdict": "",
        "execution_result": "",
    }
    ch_insert("rastrosoc.approval_queue", [approval])
    append_audit("exposure_remediate", request.rastro_user, "human", "queue_hitl_remediation", target=target, policy_decision="ALLOW_WITH_APPROVAL", details={"approval_id": app_id, "finding_id": finding_id})
    return jsonify({"ok": True, "approval_id": app_id, "status": "PENDING", "target": target})


@app.route("/rastro-api/exposure/drifts")
@require_auth(is_api=True)
def exposure_drifts_endpoint():
    lim = int(request.args.get("limit", 60))
    return jsonify({"drifts": exposure_engine.list_exposure_drifts(ch_query, limit=lim)})


@app.route("/rastro-api/exposure/drifts/check", methods=["POST"])
@require_auth(is_api=True)
def exposure_drifts_check_endpoint():
    cfg = load_config()
    res = exposure_engine.run_scheduled_drift_check(ch_query, ch_insert, cfg=cfg, notify_fn=dispatch_notifications)
    for d in res.get("drifts") or []:
        _run_soar_for_event({"alert_id": d["drift_id"], "source": "exposure_drift", "rule_level": 12 if d["severity"] == "critical" else 10, "det_title": d["title"], "src_ip": d["ip"], "agent_id": d["asset_id"], "is_kev": d["drift_type"] == "new_kev_cve"}, cfg)
    _cache_invalidate("exposure:")
    return jsonify(res)


# ------------------------------------------------------------------ Quantum / PQC Audit (CBOM) & Container CWPP
@app.route("/rastro-api/pqc/summary")
@require_auth(is_api=True)
def pqc_summary_endpoint():
    cached = _cache_get("exposure:pqc_summary", 6.0)
    if cached is not None:
        return jsonify(cached)
    res = pqc_engine.get_pqc_summary(ch_query)
    _cache_set("exposure:pqc_summary", res)
    return jsonify(res)


@app.route("/rastro-api/pqc/audits")
@require_auth(is_api=True)
def pqc_audits_endpoint():
    grade = str(request.args.get("grade") or "").strip()
    kind = str(request.args.get("audit_kind") or "").strip()
    lim = int(request.args.get("limit", 150))
    return jsonify({"audits": pqc_engine.list_pqc_audits(ch_query, grade=grade, audit_kind=kind, limit=lim)})


@app.route("/rastro-api/pqc/scan", methods=["POST"])
@require_auth(is_api=True)
def pqc_scan_endpoint():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    target = str(body.get("target") or "10.100.31.111").strip()
    ports_raw = str(body.get("ports") or "").strip()
    ports = [int(p.strip()) for p in ports_raw.split(",") if p.strip().isdigit()] if ports_raw else None
    try:
        res = pqc_engine.run_network_pqc_audit(
            target, ports=ports, actor=request.rastro_user,
            ch_query=ch_query, ch_insert=ch_insert, cfg=cfg, notify_fn=dispatch_notifications,
        )
        _cache_invalidate("exposure:")
        append_audit("pqc_audit", request.rastro_user, "pqc_engine", "network_pqc_audit", target=target, policy_decision="ALLOW_TIER0_READ", details={"items": res["pqc_items_audited"], "ready": res["hybrid_pqc_ready"]})
        return jsonify(res)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/rastro-api/pqc/cbom")
@require_auth(is_api=True)
def pqc_cbom_export_endpoint():
    cbom = pqc_engine.export_cyclonedx_cbom(ch_query)
    append_audit("pqc_cbom_export", request.rastro_user, "human", "export_cyclonedx_cbom", target="cyclonedx-1.6", policy_decision="ALLOW")
    return Response(
        json.dumps(cbom, indent=2, ensure_ascii=False),
        mimetype="application/json",
        headers={"Content-Disposition": 'attachment; filename="rastrosoc-cbom-cyclonedx-1.6.json"'},
    )


@app.route("/rastro-api/cwpp/workloads")
@require_auth(is_api=True)
def cwpp_workloads_endpoint():
    lim = int(request.args.get("limit", 120))
    return jsonify(exposure_engine.list_cwpp_workloads(ch_query, limit=lim))


@app.route("/rastro-api/cwpp/k8s-daemonset")
@require_auth(is_api=True)
def cwpp_k8s_daemonset_endpoint():
    cfg = load_config()
    tok = _get_agent_auth_token(cfg)
    srv = (request.host_url or "https://10.100.31.111/").rstrip("/")
    yaml_txt = f"""apiVersion: v1
kind: Namespace
metadata:
  name: rastrosoc
---
apiVersion: v1
kind: Secret
metadata:
  name: rastro-agent-secret
  namespace: rastrosoc
type: Opaque
stringData:
  RASTRO_SERVER_URL: "{srv}"
  RASTRO_AGENT_TOKEN: "{tok}"
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: rastro-agent-node-sensor
  namespace: rastrosoc
  labels:
    app: rastro-agent
    rastrosoc.io/component: cwpp-node-sensor
spec:
  selector:
    matchLabels:
      app: rastro-agent
  template:
    metadata:
      labels:
        app: rastro-agent
    spec:
      hostNetwork: true
      hostPID: true
      containers:
        - name: rastro-agent
          image: ghcr.io/zibzeus/rastro-agent:1.4.0
          imagePullPolicy: IfNotPresent
          command: ["/usr/local/bin/rastro-agent"]
          envFrom:
            - secretRef:
                name: rastro-agent-secret
          env:
            - name: RASTRO_INSECURE
              value: "true"
            - name: RASTRO_EXPOSURE_INTERVAL_SEC
              value: "21600"
            - name: RASTRO_FIM_INTERVAL_SEC
              value: "60"
            - name: RASTRO_CWPP_CONTAINERS
              value: "true"
          securityContext:
            readOnlyRootFilesystem: true
          resources:
            requests:
              cpu: "10m"
              memory: "16Mi"
            limits:
              cpu: "100m"
              memory: "48Mi"
          volumeMounts:
            - name: host-etc
              mountPath: /etc
              readOnly: true
            - name: containerd-sock-dir
              mountPath: /run/containerd
              readOnly: true
      volumes:
        - name: host-etc
          hostPath:
            path: /etc
        - name: containerd-sock-dir
          hostPath:
            path: /run/containerd
            type: DirectoryOrCreate
"""
    manifest = {}
    mpath = "/var/www/rastro-assets/rastro-serverless-manifest.json"
    if os.path.exists(mpath):
        try:
            with open(mpath, "r", encoding="utf-8") as mf:
                manifest = json.load(mf)
        except Exception:
            manifest = {}
    if request.args.get("download") == "1":
        return Response(
            yaml_txt,
            mimetype="text/yaml",
            headers={"Content-Disposition": 'attachment; filename="rastro-agent-daemonset.yaml"'},
        )
    return jsonify({"yaml": yaml_txt, "serverless_extension": manifest, "server_url": srv})


# ------------------------------------------------------------------ Cloud, Identity, Kubernetes & Serverless Ingestion
@app.route("/rastro-api/ingest/k8s-audit", methods=["POST"])
def ingest_k8s_audit_endpoint():
    actor = _verify_ingest_or_user()
    if not actor:
        return jsonify({"error": "Unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    try:
        res = cloud_connectors.ingest_k8s_audit(body, ch_insert)
        cfg = load_config()
        soar_runs = 0
        for a in res.get("alerts") or []:
            if int(a.get("rule_level") or 0) >= 10:
                soar_runs += len(_run_soar_for_event(a, cfg, actor=actor))
        append_audit("k8s_ingest", actor, "cloud_connectors", "ingest_k8s_audit", target=f"events={res['events_received']}", policy_decision="ALLOW", details={"alerts": res["alerts_created"], "soar_runs": soar_runs})
        return jsonify({"ok": True, "events_received": res["events_received"], "alerts_created": res["alerts_created"], "soar_runs": soar_runs})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/rastro-api/ingest/serverless", methods=["POST"])
def ingest_serverless_endpoint():
    actor = _verify_ingest_or_user()
    if not actor:
        return jsonify({"error": "Unauthorized"}), 401
    prov = request.args.get("provider", "aws_lambda")
    raw = request.get_json(silent=True)
    if raw is None:
        raw = request.get_data(as_text=True) or ""
    if isinstance(raw, dict) and "provider" in raw:
        prov = raw["provider"]
    try:
        res = cloud_connectors.ingest_serverless_events(raw, provider=prov, ch_insert=ch_insert)
        cfg = load_config()
        soar_runs = 0
        for a in res.get("alerts") or []:
            if int(a.get("rule_level") or 0) >= 10:
                soar_runs += len(_run_soar_for_event(a, cfg, actor=actor))
        append_audit("serverless_ingest", actor, "cloud_connectors", "ingest_serverless", target=res["provider"], policy_decision="ALLOW", details={"alerts": res["alerts_created"], "soar_runs": soar_runs})
        return jsonify({"ok": True, "provider": res["provider"], "events_received": res["events_received"], "alerts_created": res["alerts_created"], "soar_runs": soar_runs})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/rastro-api/ingest/cloud-identity", methods=["POST"])
def ingest_cloud_identity_endpoint():
    actor = _verify_ingest_or_user()
    if not actor:
        return jsonify({"error": "Unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    prov = request.args.get("provider") or (body.get("provider") if isinstance(body, dict) else None) or "entra_id"
    payload = body.get("events", body) if isinstance(body, dict) and "events" in body else body
    try:
        res = cloud_connectors.ingest_cloud_identity_events(payload, provider=prov, ch_insert=ch_insert)
        append_audit("cloud_identity_ingest", actor, "cloud_connectors", f"ingest_{res['provider']}", target=res["provider"], policy_decision="ALLOW", details={"alerts": res["alerts_created"]})
        return jsonify({"ok": True, "provider": res["provider"], "events_received": res["events_received"], "alerts_created": res["alerts_created"]})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/rastro-api/cloud/config", methods=["GET", "POST"])
@require_auth(is_api=True)
def cloud_config_endpoint():
    cfg = load_config()
    tok = _get_cloud_ingest_token(cfg)
    if request.method == "GET":
        cc = json.loads(json.dumps(cfg.get("cloud_connectors") or {}))
        for k in ("entra_id", "google_workspace"):
            if isinstance(cc.get(k), dict):
                for sk in ("client_secret", "access_token"):
                    if cc[k].get(sk):
                        cc[k][sk] = mask_secret(cc[k][sk])
        return jsonify({"cloud_ingest_token": tok, "cloud_connectors": cc})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    cur = cfg.get("cloud_connectors") or {}
    for k in ("entra_id", "google_workspace", "aws_cloudtrail"):
        if isinstance(body.get(k), dict):
            dst = cur.get(k) or {}
            for fk, fv in body[k].items():
                if fk in ("client_secret", "access_token") and str(fv).startswith("****"):
                    continue
                dst[fk] = fv
            cur[k] = dst
    cfg["cloud_connectors"] = cur
    save_config(cfg)
    append_audit("cloud_config", request.rastro_user, "human", "update_cloud_connectors", target="cloud_connectors", policy_decision="ALLOW")
    return jsonify({"ok": True})


@app.route("/rastro-api/cloud/poll-now", methods=["POST"])
@require_auth(is_api=True)
def cloud_poll_now_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    res = cloud_connectors.poll_cloud_identity_sources(cfg, ch_insert)
    return jsonify(res)


# ------------------------------------------------------------------ SOAR Playbooks & Ticketing
@app.route("/rastro-api/playbooks", methods=["GET", "POST"])
@require_auth(is_api=True)
def playbooks_endpoint():
    cfg = load_config()
    pbs = list(cfg.get("playbooks") or playbooks_engine.DEFAULT_PLAYBOOKS)
    if request.method == "GET":
        return jsonify({"playbooks": pbs})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    if body.get("yaml"):
        try:
            rec = playbooks_engine.parse_playbook_yaml(body["yaml"])
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
    else:
        pid = re.sub(r"[^a-zA-Z0-9_-]", "", str(body.get("id") or "").strip()) or ("PB-" + uuid.uuid4().hex[:6].upper())
        srcs = body.get("trigger_sources") or []
        if isinstance(srcs, str):
            srcs = [s.strip() for s in srcs.split(",") if s.strip()]
        acts = body.get("actions") or ["open_case", "notify_channels"]
        if isinstance(acts, str):
            acts = [a.strip() for a in acts.split(",") if a.strip()]
        rec = {
            "id": pid,
            "name": str(body.get("name") or pid).strip(),
            "description": str(body.get("description") or "").strip(),
            "enabled": bool(body.get("enabled", True)),
            "trigger_sources": srcs,
            "min_level": int(body.get("min_level") or 8),
            "require_kev": bool(body.get("require_kev", False)),
            "actions": acts,
        }
    exists = any(p.get("id") == rec["id"] for p in pbs)
    cfg["playbooks"] = [rec if p.get("id") == rec["id"] else p for p in pbs] if exists else pbs + [rec]
    save_config(cfg)
    append_audit("soar_playbook", request.rastro_user, "human", "upsert_playbook", target=rec["id"], policy_decision="ALLOW")
    return jsonify({"ok": True, "playbook": rec})


@app.route("/rastro-api/playbooks/<pb_id>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_playbook_endpoint(pb_id):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    pbs = list(cfg.get("playbooks") or playbooks_engine.DEFAULT_PLAYBOOKS)
    cfg["playbooks"] = [p for p in pbs if p.get("id") != pb_id]
    save_config(cfg)
    append_audit("soar_playbook", request.rastro_user, "human", "delete_playbook", target=pb_id, policy_decision="ALLOW")
    return jsonify({"ok": True})


@app.route("/rastro-api/playbooks/<pb_id>/run", methods=["POST"])
@require_auth(is_api=True)
def run_playbook_endpoint(pb_id):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    ev = body.get("event")
    if not ev:
        alert_id = str(body.get("alert_id") or "").strip()
        if alert_id:
            rows = ch_query(
                "SELECT alert_id, source, rule_id, rule_level, rule_description, det_title, src_ip, agent_id, mitre_ids "
                "FROM rastrosoc.alerts WHERE alert_id = {aid:String} LIMIT 1",
                {"aid": alert_id},
            ).get("data") or []
        else:
            pbs = list(cfg.get("playbooks") or playbooks_engine.DEFAULT_PLAYBOOKS)
            pb = next((p for p in pbs if p.get("id") == pb_id), None)
            if not pb:
                return jsonify({"error": f"Playbook {pb_id} not found"}), 404
            srcs = [str(s).strip().lower() for s in (pb.get("trigger_sources") or []) if str(s).strip()]
            min_lvl = int(pb.get("min_level") or 0)
            where_parts = [f"rule_level >= {min_lvl}"]
            if srcs:
                src_list = ",".join("'" + s.replace("'", "") + "'" for s in srcs)
                where_parts.append(f"lower(source) IN ({src_list})")
            rows = ch_query(
                f"SELECT alert_id, source, rule_id, rule_level, rule_description, det_title, src_ip, agent_id, mitre_ids "
                f"FROM rastrosoc.alerts WHERE {' AND '.join(where_parts)} ORDER BY ts DESC LIMIT 1"
            ).get("data") or ch_query(
                "SELECT alert_id, source, rule_id, rule_level, rule_description, det_title, src_ip, agent_id, mitre_ids "
                "FROM rastrosoc.alerts ORDER BY ts DESC LIMIT 1"
            ).get("data") or []
        if not rows:
            return jsonify({"error": "No real telemetry alert available in ClickHouse to run playbook against"}), 400
        ev = rows[0]
    runs = _run_soar_for_event(ev, cfg, actor=request.rastro_user, force_pb_id=pb_id)
    if not runs:
        return jsonify({"error": f"Playbook {pb_id} not found"}), 404
    return jsonify({"ok": True, "runs": runs})


@app.route("/rastro-api/playbooks/runs")
@require_auth(is_api=True)
def playbook_runs_endpoint():
    lim = int(request.args.get("limit", 40))
    return jsonify({"runs": playbooks_engine.list_playbook_runs(ch_query, limit=lim)})


@app.route("/rastro-api/ticketing/config", methods=["GET", "POST"])
@require_auth(is_api=True)
def ticketing_config_endpoint():
    cfg = load_config()
    tcfg = dict(playbooks_engine.DEFAULT_TICKETING, **(cfg.get("ticketing") or {}))
    if request.method == "GET":
        safe = dict(tcfg)
        if safe.get("api_token"):
            safe["api_token"] = mask_secret(safe["api_token"])
        return jsonify({"ticketing": safe})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    for k in ("enabled", "provider", "mode", "base_url", "project_key", "username"):
        if k in body:
            tcfg[k] = body[k]
    if "api_token" in body and not str(body["api_token"]).startswith("****"):
        tcfg["api_token"] = str(body["api_token"]).strip()
    cfg["ticketing"] = tcfg
    save_config(cfg)
    append_audit("ticketing_config", request.rastro_user, "human", "update_ticketing", target=tcfg["provider"], policy_decision="ALLOW")
    return jsonify({"ok": True})


# ------------------------------------------------------------------ Rastro MCP Server (Read-Only JSON-RPC 2.0)
MCP_TOOLS = [
    {"name": "search_alerts", "description": "Search RastroSOC ClickHouse alerts using Simple Search syntax (e.g. 'telegram', 'source:10.100.31.101', 'source:ndr sev:high', 'ip:10.100.22.35').", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "range": {"type": "string", "default": "24h"}, "limit": {"type": "integer", "default": 20}}}},
    {"name": "get_host_timeline", "description": "Get 24h alert timeline and summary for a host IP address.", "inputSchema": {"type": "object", "properties": {"ip": {"type": "string"}}, "required": ["ip"]}},
    {"name": "list_extrahop_detections", "description": "List recent ExtraHop Reveal(x) NDR detections from ClickHouse.", "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 20}, "min_risk": {"type": "integer", "default": 0}}}},
    {"name": "lookup_threat_intel", "description": "Lookup IP/domain reputation in cached VirusTotal, AbuseIPDB, and OTX.", "inputSchema": {"type": "object", "properties": {"indicator": {"type": "string"}}, "required": ["indicator"]}},
    {"name": "pull_seam_context", "description": "Pull live contextual evidence on-demand across enabled Agentic SOC Seams (NDR, EDR, Identity, CDR, Threat Intel) without moving data.", "inputSchema": {"type": "object", "properties": {"indicator": {"type": "string"}, "categories": {"type": "array", "items": {"type": "string"}}}, "required": ["indicator"]}},
    {"name": "get_mitre_matrix", "description": "Get full 14-tactic MITRE ATT&CK Enterprise coverage matrix from ClickHouse telemetry.", "inputSchema": {"type": "object", "properties": {"range": {"type": "string", "default": "30d"}}}},
    {"name": "get_soc_metrics", "description": "Get live 24h SOC KPIs, pending HITL approvals, and AI FinOps token budget usage.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "list_skills", "description": "List available SOC SKILL.md SOP playbooks.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "read_skill", "description": "Read a specific SOC SKILL.md SOP playbook by name.", "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}},
    {"name": "run_retrospection", "description": "Run historical cross-source and MITRE kill-chain correlation retrospection across ClickHouse alerts with WIB timestamps.", "inputSchema": {"type": "object", "properties": {"range": {"type": "string", "default": "7d"}}}},
    {"name": "list_cases", "description": "List incident management cases with MTTA/MTTR SLA status and WIB timestamps.", "inputSchema": {"type": "object", "properties": {"tenant_id": {"type": "string"}}}},
    {"name": "get_entity_risk_scores", "description": "Get Risk-Based Alerting (RBA) composite entity risk leaderboard from ClickHouse.", "inputSchema": {"type": "object", "properties": {"range": {"type": "string", "default": "24h"}}}},
    {"name": "run_ioc_sweep", "description": "Run retroactive IOC watchlist sweep across historical ClickHouse telemetry.", "inputSchema": {"type": "object", "properties": {"range": {"type": "string", "default": "30d"}}}},
    {"name": "get_compliance_posture", "description": "Evaluate live ISO 27001:2022, NIST CSF 2.0, and UU PDP/BSSN control posture.", "inputSchema": {"type": "object", "properties": {"tenant_id": {"type": "string", "default": "rastro-hq"}}}},
    {"name": "list_edr_agents", "description": "List enrolled Rastro EDR endpoint sensors, OS, IPs, and WIB keepalive status.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "search_process_commands", "description": "Search captured endpoint process creations and exact executed command lines in WIB.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string", "default": ""}, "host": {"type": "string", "default": ""}, "range": {"type": "string", "default": "24h"}}}},
    {"name": "scan_behavioral_ioas", "description": "Evaluate CrowdStrike-style Behavioral IOA rules across endpoint commands and network detections.", "inputSchema": {"type": "object", "properties": {"range": {"type": "string", "default": "30d"}}}},
    {"name": "list_custom_agents", "description": "List configured custom Rastro AI SOC Agents and their bound SKILL.md playbooks and tools.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "get_tenant_governance", "description": "Get customized Policy Gate and Governance compliance profile for a specific tenant/company.", "inputSchema": {"type": "object", "properties": {"tenant_id": {"type": "string", "default": "rastro-hq"}}}},
    {"name": "get_exposure_summary", "description": "Get unified Exposure Management KPIs (monitored assets, CISA KEV count, CIS hardening score, critical/high CVEs).", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "list_exposure_findings", "description": "List prioritized CVEs, CIS posture failures, exposed ports, and TLS/HTTP exposure findings sorted by risk priority.", "inputSchema": {"type": "object", "properties": {"asset_id": {"type": "string", "default": ""}, "category": {"type": "string", "default": ""}, "severity": {"type": "string", "default": ""}, "kev_only": {"type": "boolean", "default": False}, "limit": {"type": "integer", "default": 40}}}},
    {"name": "list_exposure_drifts", "description": "List detected attack surface and exposure drift alerts (newly exposed ports, new KEV CVEs, CIS regressions, expiring TLS certs).", "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 30}}}},
    {"name": "list_soar_playbooks", "description": "List configured automated SOAR response playbooks and recent execution counts.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "list_cloud_k8s_alerts", "description": "List recent Kubernetes Audit, Serverless, and Cloud/Identity security alerts from ClickHouse.", "inputSchema": {"type": "object", "properties": {"range": {"type": "string", "default": "24h"}, "limit": {"type": "integer", "default": 30}}}},
    {"name": "get_pqc_audit_summary", "description": "Get Post-Quantum Cryptography (NIST FIPS 203/204/205 & CNSA 2.0) readiness KPIs and top HNDL risk items.", "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 30}}}},
    {"name": "list_cwpp_workloads", "description": "List discovered Kubernetes/Docker container workloads inspected by rastro-agent CWPP and security posture flags.", "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 40}}}},
    {"name": "get_unified_platform_report", "description": "Generate a unified multi-module security report across SIEM, NDR, EDR, Exposure, PQC CBOM, CWPP, MITRE/SOAR, and Governance for a customizable timeframe (1, 7, 14, 21, 30, up to 90 days).", "inputSchema": {"type": "object", "properties": {"days": {"type": "integer", "default": 7, "minimum": 1, "maximum": 90}, "sections": {"type": "array", "items": {"type": "string"}}, "tenant_id": {"type": "string", "default": "rastro-hq"}}}},
    {"name": "search_rag_docs", "description": "Search indexed internal RAG Knowledge Base documents (SOPs, runbooks, architecture docs, advisories).", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "top_k": {"type": "integer", "default": 5}}, "required": ["query"]}},
    {"name": "web_search_intel", "description": "Live public Internet threat intelligence & CVE fallback search (NVD, OSV.dev, Bing, GitHub Advisories) subject to Policy Gate domain rules.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "max_results": {"type": "integer", "default": 5}}, "required": ["query"]}},
]


def _handle_mcp_rpc(allowed_tools_filter=None, server_name="rastrosoc-mcp"):
    actor = verify_mcp_or_user()
    if not actor:
        return jsonify({"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Unauthorized"}}), 401

    rpc = request.get_json(silent=True) or {}
    rid = rpc.get("id")
    method = rpc.get("method", "")
    params = rpc.get("params") or {}
    allowed_set = set(allowed_tools_filter) if allowed_tools_filter is not None else None
    visible_tools = [t for t in MCP_TOOLS if allowed_set is None or t["name"] in allowed_set]

    if method == "initialize":
        return jsonify({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}, "resources": {}}, "serverInfo": {"name": server_name, "version": "1.4.0"}}})
    if method == "notifications/initialized":
        return ("", 204)
    if method == "tools/list":
        return jsonify({"jsonrpc": "2.0", "id": rid, "result": {"tools": visible_tools}})
    if method == "resources/list":
        res_list = [{"uri": f"rastro://skills/{s['name']}", "name": s["filename"], "mimeType": "text/markdown"} for s in list_skill_files()]
        return jsonify({"jsonrpc": "2.0", "id": rid, "result": {"resources": res_list}})
    if method == "resources/read":
        uri = str(params.get("uri") or "")
        sname = uri.split("/")[-1].replace(".md", "")
        return jsonify({"jsonrpc": "2.0", "id": rid, "result": {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": read_skill_content(sname)}]}})

    if method == "tools/call":
        tname = params.get("name", "")
        if allowed_set is not None and tname not in allowed_set:
            append_audit("mcp_scope_deny", actor, server_name, tname, target="scope_guard", policy_decision="DENIED_OUT_OF_SCOPE")
            return jsonify({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Tool '{tname}' is not permitted on scoped MCP server '{server_name}'"}})
        args = params.get("arguments") or {}
        cfg = load_config()
        try:
            if tname == "search_alerts":
                out = exec_search(args.get("query", ""), args.get("range", "24h"), min(50, int(args.get("limit", 20))), 0)
            elif tname == "get_host_timeline":
                out = exec_search(f"ip:{args.get('ip', '')}", "24h", 30, 0)
            elif tname == "list_extrahop_detections":
                mr = int(args.get("min_risk", 0))
                q = "source:extrahop" + (f" risk:>={mr}" if mr > 0 else "")
                out = exec_search(q, "24h", min(50, int(args.get("limit", 20))), 0)
            elif tname == "lookup_threat_intel":
                out = lookup_threat_intel(args.get("indicator", ""), cfg)
            elif tname == "pull_seam_context":
                out = pull_from_seams(args.get("indicator", ""), cfg, ch_query, lookup_threat_intel, categories=args.get("categories"))
            elif tname == "get_mitre_matrix":
                out = build_mitre_matrix(ch_query, time_range=args.get("range", "30d"))
            elif tname == "get_soc_metrics":
                out = {"budget": check_budget_status(cfg), "search_24h": exec_search("", "24h", 5, 0)}
            elif tname == "list_skills":
                out = {"skills": [s["name"] for s in list_skill_files()]}
            elif tname == "read_skill":
                out = {"name": args.get("name", ""), "content": read_skill_content(args.get("name", ""))}
            elif tname == "run_retrospection":
                out = run_retrospection(ch_query, ch_insert, cfg.get("correlation_rules") or DEFAULT_CORRELATION_RULES, time_range=args.get("range", "7d"), save=False)
            elif tname == "list_cases":
                out = list_cases(ch_query, tenant_id=args.get("tenant_id") or None)
            elif tname == "get_entity_risk_scores":
                out = {"range": args.get("range", "24h"), "entities": compute_entity_risk_scores(ch_query, time_range=args.get("range", "24h"))}
            elif tname == "run_ioc_sweep":
                out = run_ioc_sweep(ch_query, ch_insert, time_range=args.get("range", "30d"))
            elif tname == "get_compliance_posture":
                mitre_d = build_mitre_matrix(ch_query, time_range="30d")
                out = evaluate_tenant_compliance(ch_query, mitre_d, {"valid": True, "checked": 0}, cfg, tenant_id=args.get("tenant_id", "rastro-hq"))
            elif tname == "list_edr_agents":
                out = list_edr_agents(cfg)
            elif tname == "search_process_commands":
                out = search_process_telemetry(ch_query, q=args.get("query", ""), host=args.get("host", ""), time_range=args.get("range", "24h"), limit=40)
            elif tname == "scan_behavioral_ioas":
                out = scan_behavioral_ioas(ch_query, cfg.get("ioa_rules") or DEFAULT_IOA_RULES, time_range=args.get("range", "30d"))
            elif tname == "list_custom_agents":
                out = {"agents": cfg.get("agents") or DEFAULT_AGENTS}
            elif tname == "get_tenant_governance":
                out = resolve_tenant_governance(args.get("tenant_id", "rastro-hq"), cfg)
            elif tname == "get_exposure_summary":
                out = exposure_engine.get_exposure_summary(ch_query)
            elif tname == "list_exposure_findings":
                out = {"findings": exposure_engine.list_exposure_findings(ch_query, asset_id=args.get("asset_id", ""), category=args.get("category", ""), severity=args.get("severity", ""), kev_only=bool(args.get("kev_only", False)), limit=min(100, int(args.get("limit", 40))))}
            elif tname == "list_exposure_drifts":
                out = {"drifts": exposure_engine.list_exposure_drifts(ch_query, limit=min(100, int(args.get("limit", 30))))}
            elif tname == "list_soar_playbooks":
                out = {"playbooks": cfg.get("playbooks") or playbooks_engine.DEFAULT_PLAYBOOKS, "recent_runs": playbooks_engine.list_playbook_runs(ch_query, limit=15)}
            elif tname == "list_cloud_k8s_alerts":
                out = exec_search("source:kubernetes OR source:serverless OR source:entra_id OR source:google_workspace OR source:aws_cloudtrail", args.get("range", "24h"), min(50, int(args.get("limit", 30))), 0)
            elif tname == "get_pqc_audit_summary":
                out = {"summary": pqc_engine.get_pqc_summary(ch_query), "items": pqc_engine.list_pqc_audits(ch_query, limit=min(100, int(args.get("limit", 30))))}
            elif tname == "list_cwpp_workloads":
                out = exposure_engine.list_cwpp_workloads(ch_query, limit=min(150, int(args.get("limit", 40))))
            elif tname == "get_unified_platform_report":
                days = _parse_report_days(args.get("days"), args.get("range"))
                out = _collect_unified_report(
                    days=days,
                    tenant_id=str(args.get("tenant_id") or "rastro-hq"),
                    sections=args.get("sections"),
                    include_ai=False,
                    actor=actor,
                    cfg=cfg,
                )
            elif tname == "search_rag_docs":
                out = rag_web_engine.search_rag_chunks(ch_query, args.get("query", ""), top_k=min(15, int(args.get("top_k", 5))))
            elif tname == "web_search_intel":
                out = rag_web_engine.web_search_intel(args.get("query", ""), cfg=cfg, max_results=min(10, int(args.get("max_results", 5))))
            else:
                return jsonify({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown tool: {tname}"}})

            append_audit("mcp_tool_call", actor, server_name, tname, target=str(args)[:120], policy_decision="ALLOW_TIER0_READ")
            return jsonify({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, indent=2)}]}})
        except Exception as e:
            return jsonify({"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": str(e)}]}})

    return jsonify({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}})


@app.route("/rastro-mcp", methods=["POST"], strict_slashes=False)
def mcp_endpoint():
    return _handle_mcp_rpc(allowed_tools_filter=None, server_name="rastrosoc-mcp")


@app.route("/rastro-mcp/<domain>", methods=["POST"], strict_slashes=False)
def scoped_mcp_endpoint(domain):
    d = str(domain or "").strip().lower()
    scope = rag_web_engine.MCP_DOMAIN_SCOPES.get(d)
    if not scope:
        return jsonify({"jsonrpc": "2.0", "id": None, "error": {"code": -32601, "message": f"Unknown MCP domain: {d}"}}), 404
    return _handle_mcp_rpc(allowed_tools_filter=scope["tools"], server_name=f"rastrosoc-mcp-{d}")


# ------------------------------------------------------------------ Settings
def mask_cfg_view(cfg):
    safe = json.loads(json.dumps(cfg))
    safe.pop("internal_hook_token", None)
    safe.pop("rtr_callback_token", None)
    safe.pop("cloud_ingest_token", None)
    tok = safe.get("mcp_api_token", "")
    safe["mcp_api_token_preview"] = mask_secret(tok)
    safe["mcp_api_token"] = tok  # visible to authenticated admin in Settings for copy-paste
    for path in (
        ("ai", "api_key"),
        ("portfolio", "triage", "api_key"),
        ("portfolio", "investigation", "api_key"),
        ("portfolio", "frontier", "api_key"),
        ("portfolio", "local_private", "api_key"),
        ("web_intel", "api_key"),
        ("threat_intel", "virustotal_api_key"),
        ("threat_intel", "abuseipdb_api_key"),
        ("threat_intel", "otx_api_key"),
        ("notifications", "telegram_bot_token"),
        ("notifications", "slack_webhook_url"),
        ("notifications", "teams_webhook_url"),
        ("notifications", "generic_webhook_url"),
        ("policy", "response_webhook_url"),
        ("ticketing", "api_token"),
        ("cloud_connectors", "entra_id", "client_secret"),
        ("cloud_connectors", "google_workspace", "access_token"),
    ):
        cur = safe
        for k in path[:-1]:
            cur = cur.get(k) or {}
        leaf = path[-1]
        val = cur.get(leaf, "")
        cur[f"{leaf}_set"] = bool(val)
        cur[leaf] = mask_secret(val)
    if isinstance(safe.get("response_connectors"), list):
        for c in safe["response_connectors"]:
            c["api_key_set"] = bool(c.get("api_key"))
            c["api_key"] = mask_secret(c.get("api_key", ""))
    return safe


def apply_settings_update(cfg, incoming):
    secret_paths = {
        ("ai", "api_key"),
        ("portfolio", "triage", "api_key"),
        ("portfolio", "investigation", "api_key"),
        ("portfolio", "frontier", "api_key"),
        ("portfolio", "local_private", "api_key"),
        ("web_intel", "api_key"),
        ("threat_intel", "virustotal_api_key"),
        ("threat_intel", "abuseipdb_api_key"),
        ("threat_intel", "otx_api_key"),
        ("notifications", "telegram_bot_token"),
        ("notifications", "slack_webhook_url"),
        ("notifications", "teams_webhook_url"),
        ("notifications", "generic_webhook_url"),
        ("policy", "response_webhook_url"),
    }

    def merge_node(dst, src, prefix=()):
        for k, v in (src or {}).items():
            if k.endswith("_set") or k in ("internal_hook_token", "mcp_api_token", "mcp_api_token_preview"):
                continue
            p = prefix + (k,)
            if isinstance(v, dict) and isinstance(dst.get(k), dict):
                merge_node(dst[k], v, p)
            elif p in secret_paths:
                sv = str(v or "").strip()
                if sv.startswith("****") or sv == "__KEEP__":
                    continue
                dst[k] = sv
            else:
                dst[k] = v

    for sec in ("ai", "portfolio", "finops", "policy", "threat_intel", "notifications", "branding", "automation", "web_intel"):
        if isinstance(incoming.get(sec), dict):
            merge_node(cfg.setdefault(sec, {}), incoming[sec], (sec,))


@app.route("/rastro-api/settings", methods=["GET", "POST"])
@require_auth(is_api=True)
def settings_endpoint():
    cfg = load_config()
    if request.method == "GET":
        return jsonify(mask_cfg_view(cfg))
    incoming = request.get_json(silent=True) or {}
    apply_settings_update(cfg, incoming)
    save_config(cfg)
    append_audit("settings_update", request.rastro_user, "human", "update_settings", target="config.json", policy_decision="ALLOW")
    return jsonify({"ok": True, "saved": True})


@app.route("/rastro-api/settings/rotate-mcp-token", methods=["POST"])
@require_auth(is_api=True)
def rotate_mcp_token():
    cfg = load_config()
    cfg["mcp_api_token"] = secrets.token_hex(24)
    save_config(cfg)
    append_audit("mcp_token_rotate", request.rastro_user, "human", "rotate_mcp_token", target="mcp", policy_decision="ALLOW")
    return jsonify({"ok": True, "mcp_api_token": cfg["mcp_api_token"]})


@app.route("/rastro-api/ai/models", methods=["GET"])
@require_auth(is_api=True)
def ai_models_list():
    cfg = load_config()
    return jsonify({
        "endpoints": ai_models.build_connected_endpoints_view(cfg),
        "catalog": cfg.get("ai_model_catalog") or {},
    })


@app.route("/rastro-api/ai/models/discover", methods=["POST"])
@require_auth(is_api=True)
def ai_models_discover():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    slot = str(body.get("slot") or "default").strip()
    ai_cfg = cfg.get("ai") or {}
    port = cfg.get("portfolio") or {}

    if slot == "frontier":
        fr = port.get("frontier") or {}
        base_url = str(body.get("base_url") or fr.get("base_url") or ai_cfg.get("base_url") or "").strip()
        raw_key = str(body.get("api_key") or "").strip()
        api_key = raw_key if (raw_key and not raw_key.startswith("****")) else (fr.get("api_key") or ai_cfg.get("api_key") or "")
    elif slot == "local_private":
        loc = port.get("local_private") or {}
        base_url = str(body.get("base_url") or loc.get("base_url") or "").strip()
        raw_key = str(body.get("api_key") or "").strip()
        api_key = raw_key if (raw_key and not raw_key.startswith("****")) else (loc.get("api_key") or "")
    else:
        base_url = str(body.get("base_url") or ai_cfg.get("base_url") or "").strip()
        raw_key = str(body.get("api_key") or "").strip()
        api_key = raw_key if (raw_key and not raw_key.startswith("****")) else (ai_cfg.get("api_key") or "")

    disc = ai_models.discover_provider_models(base_url, api_key=api_key)
    if disc.get("ok") and body.get("save", True):
        ai_models.update_model_catalog(cfg, slot, base_url, disc, verified=bool(body.get("verified", False)))
        save_config(cfg)
    return jsonify({**disc, "slot": slot, "endpoints": ai_models.build_connected_endpoints_view(cfg)})


@app.route("/rastro-api/settings/test-ai", methods=["POST"])
@require_auth(is_api=True)
def test_ai():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    slot = str(body.get("slot") or "default").strip()
    test_cfg = json.loads(json.dumps(cfg))

    ai_cfg = test_cfg.setdefault("ai", {})
    port = test_cfg.setdefault("portfolio", {})
    if slot == "frontier":
        fr = port.setdefault("frontier", {})
        if body.get("base_url"):
            fr["base_url"] = str(body["base_url"]).strip()
        sv = str(body.get("api_key") or "").strip()
        if sv and not sv.startswith("****"):
            fr["api_key"] = sv
        if body.get("model"):
            fr["model"] = str(body["model"]).strip()
        target_base = str(fr.get("base_url") or ai_cfg.get("base_url") or "").strip()
        target_key = str(fr.get("api_key") or ai_cfg.get("api_key") or "").strip()
        target_model = str(fr.get("model") or ai_cfg.get("model") or "").strip()
        call_slot = "frontier"
    elif slot == "local_private":
        loc = port.setdefault("local_private", {})
        loc["enabled"] = True
        if body.get("base_url"):
            loc["base_url"] = str(body["base_url"]).strip()
        sv = str(body.get("api_key") or "").strip()
        if sv and not sv.startswith("****"):
            loc["api_key"] = sv
        if body.get("model"):
            loc["model"] = str(body["model"]).strip()
        target_base = str(loc.get("base_url") or "").strip()
        target_key = str(loc.get("api_key") or "").strip()
        target_model = str(loc.get("model") or "").strip()
        call_slot = "local_private"
    else:
        for k, v in body.items():
            if k == "api_key":
                sv = str(v or "").strip()
                if sv and not sv.startswith("****"):
                    ai_cfg["api_key"] = sv
            elif k in ai_cfg:
                ai_cfg[k] = v
        target_base = str(ai_cfg.get("base_url") or "").strip()
        target_key = str(ai_cfg.get("api_key") or "").strip()
        target_model = str(ai_cfg.get("model") or "").strip()
        call_slot = "triage"

    disc = ai_models.discover_provider_models(target_base, api_key=target_key)
    model_override = target_model
    if not model_override and disc.get("ok") and disc.get("models"):
        model_override = disc["models"][0]["id"]

    try:
        reply, latency_ms, model, usage = call_llm_metered(
            call_slot,
            "connection_test",
            [{"role": "user", "content": "Reply with exactly: Rastro AI Advisor connected."}],
            test_cfg,
            json_mode=False,
            actor=request.rastro_user,
            model_override=model_override,
            base_url_override=target_base,
        )
        # Auto-refresh and persist discovered models as single source of truth after test succeeds
        if disc.get("ok"):
            ai_models.update_model_catalog(cfg, slot, target_base, disc, verified=True)
            save_config(cfg)
        return jsonify({
            "ok": True,
            "slot": slot,
            "latency_ms": latency_ms,
            "model": model,
            "reply": reply[:200],
            "usage": usage,
            "discovery_ok": bool(disc.get("ok")),
            "discovered_count": int(disc.get("count") or 0),
            "discovered_models": disc.get("models") or [],
            "discovery_error": "" if disc.get("ok") else disc.get("error", ""),
            "endpoints": ai_models.build_connected_endpoints_view(cfg),
        })
    except Exception as e:
        return jsonify({
            "ok": False,
            "slot": slot,
            "error": str(e),
            "discovery_ok": bool(disc.get("ok")),
            "discovered_count": int(disc.get("count") or 0),
            "discovered_models": disc.get("models") or [],
        }), 400


@app.route("/rastro-api/settings/test-notify", methods=["POST"])
@require_auth(is_api=True)
def test_notify():
    cfg = load_config()
    test_cfg = json.loads(json.dumps(cfg))
    test_cfg["notifications"]["enabled"] = True
    real_rows = []
    try:
        real_rows = ch_query(
            "SELECT rule_id, rule_level, rule_description, det_title, src_ip, dst_ip, det_url "
            "FROM rastrosoc.alerts ORDER BY ts DESC LIMIT 1"
        ).get("data") or []
    except Exception:
        real_rows = []
    if real_rows:
        r0 = real_rows[0]
        res = dispatch_notifications(
            r0,
            {"verdict": "Connectivity Check (Latest Live Alert)", "confidence": 100, "summary": f"Notification channel verified by {request.rastro_user}."},
            test_cfg,
        )
    else:
        res = dispatch_notifications(
            {"rule_id": "SYS-NOTIFY", "rule_level": 5, "rule_description": "Notification Channel Connectivity Check", "det_title": "Notification Channel Connectivity Check", "src_ip": "", "dst_ip": "", "det_url": ""},
            {"verdict": "Channel Active", "confidence": 100, "summary": f"Notification channel verified by {request.rastro_user}."},
            test_cfg,
        )
    return jsonify({"ok": True, "results": res})


# =========================================================================
# AGENTIC SOC WORKFLOW ROUTES (Mission Control, Triage, 3-Col Case,
# Hunt / Deep Hunt, On-Demand Posture, Context Graph, Provenance Reports,
# Slides PPTX, Replay)
# =========================================================================


@app.route("/rastro-api/mission-control")
@require_auth(is_api=True)
def mission_control_endpoint():
    _ensure_workflow_tables()
    cfg = load_config()
    tid = str(request.args.get("tenant_id") or "rastro-hq").strip()
    return jsonify(soc_workflows.build_mission_control(ch_query, cfg, list_edr_agents, tenant_id=tid))


@app.route("/rastro-api/triage/devices")
@require_auth(is_api=True)
def triage_devices_endpoint():
    _ensure_workflow_tables()
    cfg = load_config()
    bucket = str(request.args.get("bucket") or "").strip()
    tr = str(request.args.get("time_range") or "24h").strip()
    return jsonify(soc_workflows.build_triage_devices(ch_query, cfg=cfg, bucket=bucket, time_range=tr))


@app.route("/rastro-api/triage/queue")
@require_auth(is_api=True)
def triage_queue_endpoint():
    _ensure_workflow_tables()
    tr = str(request.args.get("time_range") or "24h").strip()
    lim = min(120, max(10, int(request.args.get("limit") or 60)))
    return jsonify(soc_workflows.build_triage_queue(ch_query, time_range=tr, limit=lim))


@app.route("/rastro-api/triage/action", methods=["POST"])
@require_auth(is_api=True)
def triage_action_endpoint():
    _ensure_workflow_tables()
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    ekey = str(body.get("entity_key") or "").strip()
    act = str(body.get("action") or "").strip().lower()
    note = str(body.get("note") or "").strip()
    days = int(body.get("days") or 30)
    tid = str(body.get("tenant_id") or "rastro-hq").strip()

    def _create_case_from_triage(entity_key, sev, evidence, actor):
        cid = "CASE-" + datetime.now(timezone.utc).strftime("%Y%m%d-") + str(uuid.uuid4())[:6].upper()
        rec = {
            "case_id": cid,
            "tenant_id": tid,
            "title": f"Triage Escalation: {entity_key}",
            "severity": sev,
            "status": "OPEN",
            "assignee": actor,
            "entity_ip": entity_key,
            "sla_minutes": 60 if sev in ("critical", "high") else 240,
            "summary": f"Escalated from Agentic SOC Triage with {len(evidence)} correlated detections on {entity_key}.",
            "ai_report_md": f"Triage escalation for `{entity_key}` ({len(evidence)} evidence items attached).",
            "evidence": evidence,
            "notes": [{"ts_wib": utc_str_to_wib(utc_now_ms()), "author": actor, "note": note or "Escalated from Triage"}],
        }
        upsert_case(ch_insert, rec)
        append_audit("triage_escalate", actor, "human", "escalate_triage_to_case", target=cid, policy_decision="ALLOW", evidence_refs=entity_key)
        return get_case(ch_query, cid)

    try:
        res = soc_workflows.apply_triage_action(
            ch_query, ch_insert, ekey, act,
            actor=request.rastro_user, note=note, days=days, create_case_fn=_create_case_from_triage,
        )
        append_audit("triage_action", request.rastro_user, "human", f"triage_{act}", target=ekey, policy_decision="ALLOW")
        return jsonify(res)
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@app.route("/rastro-api/cases/<cid>/workspace")
@require_auth(is_api=True)
def case_workspace_endpoint(cid):
    _ensure_workflow_tables()
    cfg = load_config()
    ws = soc_workflows.build_case_workspace(ch_query, cfg, cid)
    if not ws:
        return jsonify({"error": "Case not found"}), 404
    return jsonify(ws)


@app.route("/rastro-api/cases/<cid>/brief", methods=["POST"])
@require_auth(is_api=True)
def case_brief_endpoint(cid):
    _ensure_workflow_tables()
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    updated = soc_workflows.save_case_brief(ch_query, ch_insert, cid, body, actor=request.rastro_user)
    if not updated:
        return jsonify({"error": "Case not found"}), 404
    append_audit("case_mgmt", request.rastro_user, "human", "update_case_brief", target=cid, policy_decision="ALLOW")
    return jsonify({"ok": True, "workspace": soc_workflows.build_case_workspace(ch_query, cfg, cid)})


@app.route("/rastro-api/cases/<cid>/ask", methods=["POST"])
@require_auth(is_api=True)
def case_ask_endpoint(cid):
    _ensure_workflow_tables()
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    question = str(body.get("question") or "").strip()
    if not question:
        return jsonify({"ok": False, "error": "Question is required"}), 400
    res = soc_workflows.ask_case_agent(
        ch_query, ch_insert, cfg, cid, question,
        call_llm_fn=call_llm_metered, actor=request.rastro_user,
    )
    if not res.get("ok"):
        return jsonify(res), 404 if res.get("error") == "Case not found" else 400
    append_audit("case_agent_ask", request.rastro_user, "lead_agent", "ask_follow_up", target=cid, policy_decision="ALLOW_TIER0_READ")
    return jsonify(res)


@app.route("/rastro-api/cases/<cid>/propose-hitl", methods=["POST"])
@require_auth(is_api=True)
def case_propose_hitl_endpoint(cid):
    _ensure_workflow_tables()
    cfg = load_config()
    c = get_case(ch_query, cid)
    if not c:
        return jsonify({"error": "Case not found"}), 404
    body = request.get_json(silent=True) or {}
    a_type = str(body.get("action_type") or "block_ip").strip()
    a_tier = int(body.get("action_tier") or 2)
    target = str(body.get("target") or c.get("entity_ip") or "").strip()
    if not target:
        return jsonify({"error": "Target entity is required for HITL proposal"}), 400
    tid = str(body.get("tenant_id") or c.get("tenant_id") or "rastro-hq").strip()
    p_decision, p_reason = evaluate_policy_gate(
        a_type, a_tier, target, cfg, tenant_id=tid,
        actor_role=resolve_user_rbac(request.rastro_user, cfg)["role"],
    )
    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(hours=12)
    app_id = "apr-" + uuid.uuid4().hex[:10]
    approval = {
        "id": app_id,
        "created_at": now_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "expires_at": exp_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "alert_id": cid,
        "detection_id": cid,
        "title": str(body.get("title") or f"{a_type} on {target} ({cid})"),
        "src_ip": c.get("entity_ip") or target,
        "dst_ip": target,
        "action_tier": a_tier,
        "action_type": a_type,
        "target": target,
        "proposed_params": json.dumps({"case_id": cid, "policy_decision": p_decision, "policy_reason": p_reason, "owner": body.get("owner") or "SOC Analyst"}),
        "ai_verdict": str((c.get("brief") or {}).get("verdict") or "Under Investigation"),
        "ai_confidence": int((c.get("brief") or {}).get("confidence_pct") or 75),
        "ai_summary": str(body.get("summary") or c.get("summary") or f"Recommended {a_type} from Case {cid}"),
        "cited_evidence": f"case_id={cid} entity={target} owner={request.rastro_user}",
        "status": "PENDING",
        "decided_by": "",
        "decided_at": now_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "decision_note": "",
        "human_verdict": "",
        "execution_result": "",
    }
    ch_insert("rastrosoc.approval_queue", [approval])
    send_telegram_hitl_card(approval, cfg)
    append_audit("harness_proposal", request.rastro_user, "case_workspace", a_type, target=target, policy_decision=p_decision, evidence_refs=cid, details={"approval_id": app_id})
    return jsonify({"ok": True, "approval": approval})


@app.route("/rastro-api/hunt/run", methods=["POST"])
@require_auth(is_api=True)
def hunt_run_endpoint():
    _ensure_workflow_tables()
    body = request.get_json(silent=True) or {}
    htype = str(body.get("hunt_type") or "indicators").strip()
    q = str(body.get("query") or "").strip()
    tr = str(body.get("time_range") or "24h").strip()
    res = soc_workflows.run_standard_hunt(ch_query, hunt_type=htype, query=q, time_range=tr)
    append_audit("hunt_query", request.rastro_user, "human", f"hunt_{htype}", target=q or htype, policy_decision="ALLOW_TIER0_READ")
    return jsonify(res)


@app.route("/rastro-api/hunt/deep", methods=["GET", "POST"])
@require_auth(is_api=True)
def hunt_deep_endpoint():
    _ensure_workflow_tables()
    cfg = load_config()
    if request.method == "GET":
        lim = min(60, max(5, int(request.args.get("limit") or 30)))
        return jsonify({"ok": True, "hunts": soc_workflows.list_deep_hunts(ch_query, limit=lim)})
    body = request.get_json(silent=True) or {}
    req_txt = str(body.get("request") or "").strip()
    if not req_txt:
        return jsonify({"ok": False, "error": "Hunt hypothesis / request is required"}), 400
    max_r = int(body.get("max_rounds") or 3)
    budget = float(body.get("budget_usd") or 1.0)
    tr = str(body.get("time_range") or "7d").strip()
    res = soc_workflows.run_deep_hunt(
        ch_query, ch_insert, cfg, req_txt,
        max_rounds=max_r, budget_usd=budget, time_range=tr,
        actor=request.rastro_user, call_llm_fn=call_llm_metered,
    )
    append_audit("deep_hunt", request.rastro_user, "deep_hunt_agent", "run_deep_hunt", target=(res or {}).get("hunt_id", ""), policy_decision="ALLOW_TIER0_READ")
    return jsonify({"ok": True, "hunt": res})


@app.route("/rastro-api/hunt/deep/<hid>")
@require_auth(is_api=True)
def hunt_deep_detail_endpoint(hid):
    _ensure_workflow_tables()
    h = soc_workflows.get_deep_hunt(ch_query, hid)
    if not h:
        return jsonify({"error": "Deep hunt not found"}), 404
    return jsonify({"ok": True, "hunt": h})


@app.route("/rastro-api/hunt/compare", methods=["POST"])
@require_auth(is_api=True)
def hunt_compare_endpoint():
    _ensure_workflow_tables()
    body = request.get_json(silent=True) or {}
    scope = str(body.get("scope") or "").strip()
    pa = int(body.get("period_a_hours") or 24)
    pb = int(body.get("period_b_hours") or 24)
    approach = str(body.get("approach") or "volume_and_entities").strip()
    return jsonify(soc_workflows.run_metric_comparison(ch_query, scope=scope, period_a_hours=pa, period_b_hours=pb, approach=approach))


@app.route("/rastro-api/posture/check", methods=["POST"])
@require_auth(is_api=True)
def posture_check_endpoint():
    _ensure_workflow_tables()
    body = request.get_json(silent=True) or {}
    ctype = str(body.get("check_type") or "certificates").strip()
    append_audit("posture_check", request.rastro_user, "human", f"posture_{ctype}", target=ctype, policy_decision="ALLOW_TIER0_READ")
    return jsonify(soc_workflows.run_posture_check(ch_query, check_type=ctype))


@app.route("/rastro-api/context-graph")
@require_auth(is_api=True)
def context_graph_endpoint():
    _ensure_workflow_tables()
    tr = str(request.args.get("time_range") or "7d").strip()
    scope = str(request.args.get("scope") or "all").strip()
    etype = str(request.args.get("entity_type") or "all").strip()
    q = str(request.args.get("q") or "").strip()
    return jsonify(soc_workflows.build_context_graph(ch_query, time_range=tr, scope=scope, entity_type=etype, q=q))


@app.route("/rastro-api/context-graph/path", methods=["POST"])
@require_auth(is_api=True)
def context_graph_path_endpoint():
    _ensure_workflow_tables()
    body = request.get_json(silent=True) or {}
    src_id = str(body.get("src_id") or "").strip()
    dst_id = str(body.get("dst_id") or "").strip()
    tr = str(body.get("time_range") or "7d").strip()
    graph = soc_workflows.build_context_graph(ch_query, time_range=tr)
    return jsonify(soc_workflows.find_context_path(graph, src_id, dst_id))


@app.route("/rastro-api/reports/snapshots", methods=["GET", "POST"])
@require_auth(is_api=True)
def report_snapshots_endpoint():
    _ensure_workflow_tables()
    cfg = load_config()
    if request.method == "GET":
        st = str(request.args.get("status") or "").strip()
        q = str(request.args.get("q") or "").strip()
        lim = min(100, max(10, int(request.args.get("limit") or 60)))
        return jsonify({"ok": True, "reports": reporting_artifacts.list_report_snapshots(ch_query, status=st, q=q, limit=lim)})
    body = request.get_json(silent=True) or {}
    rtype = str(body.get("report_type") or "unified").strip()
    cid = str(body.get("case_id") or "").strip()
    days = max(1, min(90, int(body.get("days") or 7)))
    tid = str(body.get("tenant_id") or "rastro-hq").strip()
    try:
        snap = reporting_artifacts.create_report_snapshot(
            ch_query, ch_insert, cfg,
            report_type=rtype, case_id=cid, days=days, tenant_id=tid,
            actor=request.rastro_user, unified_collector_fn=_collect_unified_report,
            case_ws_fn=soc_workflows.build_case_workspace,
        )
        append_audit("report_snapshot", request.rastro_user, "human", "generate_report_snapshot", target=snap["report_id"], policy_decision="ALLOW")
        return jsonify({"ok": True, "report": snap})
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@app.route("/rastro-api/reports/snapshots/<rid>")
@require_auth(is_api=True)
def report_snapshot_detail_endpoint(rid):
    _ensure_workflow_tables()
    cfg = load_config()
    snap = reporting_artifacts.get_report_snapshot_verified(ch_query, cfg, rid, case_ws_fn=soc_workflows.build_case_workspace)
    if not snap:
        return jsonify({"error": "Report snapshot not found"}), 404
    return jsonify({"ok": True, "report": snap})


@app.route("/rastro-api/reports/snapshots/<rid>.html")
@require_auth(is_api=False)
def report_snapshot_html_endpoint(rid):
    _ensure_workflow_tables()
    cfg = load_config()
    snap = reporting_artifacts.get_report_snapshot_verified(ch_query, cfg, rid, case_ws_fn=soc_workflows.build_case_workspace)
    if not snap:
        return Response("Report snapshot not found", status=404, mimetype="text/plain")
    return Response(snap.get("html_content") or "", mimetype="text/html; charset=utf-8")


@app.route("/rastro-api/slides", methods=["GET", "POST"])
@require_auth(is_api=True)
def slides_endpoint():
    _ensure_workflow_tables()
    cfg = load_config()
    if request.method == "GET":
        lim = min(60, max(10, int(request.args.get("limit") or 40)))
        return jsonify({"ok": True, "decks": reporting_artifacts.list_slide_decks(ch_query, limit=lim)})
    body = request.get_json(silent=True) or {}
    cids = body.get("case_ids") or []
    title = str(body.get("title") or "").strip()
    audience = str(body.get("audience") or "Board & Executive Leadership").strip()
    try:
        deck = reporting_artifacts.generate_slide_deck(
            ch_query, ch_insert, cfg, cids,
            title=title, audience=audience, actor=request.rastro_user,
            case_ws_fn=soc_workflows.build_case_workspace,
        )
        append_audit("slides_generate", request.rastro_user, "human", "generate_slide_deck", target=deck["deck_id"], policy_decision="ALLOW")
        return jsonify({"ok": True, "deck": deck})
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@app.route("/rastro-api/slides/<did>")
@require_auth(is_api=True)
def slide_deck_detail_endpoint(did):
    _ensure_workflow_tables()
    deck = reporting_artifacts.get_slide_deck(ch_query, did)
    if not deck:
        return jsonify({"error": "Slide deck not found"}), 404
    return jsonify({"ok": True, "deck": deck})


@app.route("/rastro-api/slides/<did>.pptx")
@require_auth(is_api=False)
def slide_deck_pptx_endpoint(did):
    _ensure_workflow_tables()
    deck = reporting_artifacts.get_slide_deck(ch_query, did)
    if not deck:
        return Response("Slide deck not found", status=404, mimetype="text/plain")
    pptx_bytes = reporting_artifacts.export_slide_deck_pptx(deck)
    append_audit("slides_export", request.rastro_user, "human", "export_pptx", target=did, policy_decision="ALLOW")
    return Response(
        pptx_bytes,
        mimetype="application/vnd.openxmlformats-officedocument.presentationml.presentation",
        headers={"Content-Disposition": f'attachment; filename="RastroSOC_{did}.pptx"'},
    )


@app.route("/rastro-api/replay")
@require_auth(is_api=True)
def replay_endpoint():
    _ensure_workflow_tables()
    cid = str(request.args.get("case_id") or "").strip()
    lim = min(200, max(20, int(request.args.get("limit") or 120)))
    return jsonify(soc_workflows.build_replay_timeline(ch_query, case_id=cid, limit=lim))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8090)
