"""Shared RastroSOC backend dependencies, config, ClickHouse & security helpers."""
from flask import jsonify, redirect, request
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
import nats_bus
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
    load_config()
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
    ps_res = _enqueue_and_wait_rust_agent(aid, "soar-triage", "ps", "/", timeout_sec=10.0)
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


def is_async_requested(body: dict | None = None) -> bool:
    """Return True when caller opts into async job execution via ?async=1 or JSON {\"async\": true}."""
    q_val = str(request.args.get("async") or "").strip().lower()
    if q_val in ("1", "true", "yes"):
        return True
    if isinstance(body, dict) and str(body.get("async") or "").strip().lower() in ("1", "true"):
        return True
    return bool(isinstance(body, dict) and body.get("async") is True)


def nats_or_ch_insert(table: str, rows: list[dict], subject: str = "rastro.telemetry.agent") -> str:
    """Publish alert rows durably to NATS JetStream when available; fall back directly to ClickHouse."""
    if not rows:
        return "empty"
    if table == "rastrosoc.alerts":
        ok, _cnt = nats_bus.publish_telemetry(subject, rows)
        if ok:
            return "nats"
    ch_insert(table, rows)
    return "clickhouse"


__all__ = [
    "AUDIT_LOCK",
    "CH_URL",
    "CONFIG_PATH",
    "DEFAULT_AGENTS",
    "DEFAULT_CONFIG",
    "DEFAULT_CONNECTORS",
    "DEFAULT_CORRELATION_RULES",
    "DEFAULT_IOA_RULES",
    "DEFAULT_POLICY_RULES",
    "DEFAULT_RBAC",
    "DEFAULT_RTR_SCRIPTS",
    "DEFAULT_TENANTS",
    "HTTPAdapter",
    "INDUSTRY_PRESETS",
    "INGESTOR_METRICS_URL",
    "PROTECTED_USERS",
    "SKILLS_DIR",
    "SKILL_TEMPLATES",
    "SYSTEM_SERVICE_USERS",
    "ThreadPoolExecutor",
    "VALID_RBAC_ROLES",
    "_AUTH_INITIALIZED",
    "_CH_LOCAL",
    "_DEDUP_CACHE",
    "_DEDUP_CACHE_LOCK",
    "_ENDPOINT_JWT_CACHE",
    "_FAST_CACHE",
    "_FAST_CACHE_LOCK",
    "_TPL_DIR",
    "_UNIFIED_REPORT_ALL_SECTIONS",
    "_WF_TABLES_READY",
    "_build_agent_tool_map",
    "_cache_get",
    "_cache_invalidate",
    "_cache_set",
    "_collect_unified_report",
    "_enqueue_and_wait_rust_agent",
    "_ensure_native_auth",
    "_ensure_workflow_tables",
    "_get_agent_auth_token",
    "_get_ch_session",
    "_get_cloud_ingest_token",
    "_latest_alert_ip",
    "_load_rust_agents_map",
    "_normalize_report_sections",
    "_parse_report_days",
    "_parse_tenants_list",
    "_run_soar_for_event",
    "_soar_rtr_readonly_helper",
    "_update_rust_agents_file",
    "_validate_password_strength",
    "_verify_audit_chain",
    "_verify_ingest_or_user",
    "_verify_rust_agent_req",
    "add_iocs",
    "ai_models",
    "append_audit",
    "apply_settings_update",
    "attach_detections_to_case",
    "build_attack_graph",
    "build_falcon_attack_graph",
    "build_installer_instructions",
    "build_mitre_matrix",
    "build_rtr_deploy_snippet",
    "build_where_clause",
    "build_wib_timeline",
    "call_llm_metered",
    "ch_insert",
    "ch_query",
    "check_budget_status",
    "check_sensor_heartbeats",
    "close_rtr_session",
    "cloud_connectors",
    "compute_audit_hash",
    "compute_entity_risk_scores",
    "connector_auth",
    "create_case_from_incident",
    "create_rtr_session",
    "datetime",
    "decide_rtr_approval",
    "deep_merge",
    "delete_case",
    "delete_ioc",
    "detach_evidence_from_case",
    "dispatch_notifications",
    "evaluate_compliance_posture",
    "evaluate_policy_gate",
    "evaluate_tenant_compliance",
    "exec_search",
    "execute_live_containment",
    "execute_rtr_command",
    "exposure_engine",
    "fcntl",
    "gather_host_context",
    "get_case",
    "get_sensor_telemetry",
    "has_permission",
    "hashlib",
    "index_advisory_opensearch",
    "ipaddress",
    "is_async_requested",
    "is_public_ip",
    "json",
    "list_all_rtr_scripts",
    "list_cases",
    "list_edr_agents",
    "list_iocs",
    "list_rtr_approvals",
    "list_rtr_history",
    "list_rtr_sessions",
    "list_skill_files",
    "load_config",
    "lookup_threat_intel",
    "mask_cfg_view",
    "mask_secret",
    "md_to_html",
    "nats_bus",
    "nats_or_ch_insert",
    "optimize_alert_packet",
    "os",
    "parse_ai_json",
    "parse_ioc_payload",
    "parse_sigma_yaml",
    "playbooks_engine",
    "pqc_engine",
    "preview_correlation_rule",
    "probe_sensor_rtr",
    "pull_from_seams",
    "pull_single_seam",
    "rag_web_engine",
    "rastro_auth",
    "re",
    "read_skill_content",
    "record_rtr_callback",
    "record_token_usage",
    "render_case_html_report",
    "render_executive_html_report",
    "render_unified_html_report",
    "reporting_artifacts",
    "request_rtr_approval",
    "requests",
    "require_auth",
    "resolve_model_slot",
    "resolve_tenant_governance",
    "resolve_time_interval",
    "resolve_user_rbac",
    "run_agentic_pipeline",
    "run_custom_agent",
    "run_ioc_sweep",
    "run_retrospection",
    "run_tiered_orchestration",
    "save_config",
    "scan_behavioral_ioas",
    "search_process_telemetry",
    "secrets",
    "send_telegram_hitl_card",
    "shlex",
    "soc_workflows",
    "socket",
    "sync_rtr_core_to_shared",
    "target_matches_protected",
    "threading",
    "time",
    "timedelta",
    "timezone",
    "update_case",
    "upsert_case",
    "utc_now_ms",
    "utc_str_to_wib",
    "uuid",
    "verify_mcp_or_user",
    "verify_user_request",
    "wraps",
]
