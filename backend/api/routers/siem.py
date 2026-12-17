#!/usr/bin/env python3
"""RastroSOC API Router: siem."""
from flask import Blueprint, Response, jsonify, request

from api.deps import (
    DEFAULT_CORRELATION_RULES,
    DEFAULT_TENANTS,
    _DEDUP_CACHE,
    _DEDUP_CACHE_LOCK,
    _cache_get,
    _cache_set,
    _collect_unified_report,
    _ensure_workflow_tables,
    _latest_alert_ip,
    _parse_report_days,
    add_iocs,
    append_audit,
    build_attack_graph,
    build_mitre_matrix,
    build_where_clause,
    build_wib_timeline,
    call_llm_metered,
    ch_insert,
    ch_query,
    compute_entity_risk_scores,
    connector_auth,
    delete_ioc,
    dispatch_notifications,
    evaluate_tenant_compliance,
    exec_search,
    get_case,
    has_permission,
    is_async_requested,
    json,
    list_iocs,
    load_config,
    lookup_threat_intel,
    mask_secret,
    md_to_html,
    nats_bus,
    parse_ioc_payload,
    parse_sigma_yaml,
    preview_correlation_rule,
    pull_from_seams,
    pull_single_seam,
    re,
    read_skill_content,
    record_token_usage,
    render_case_html_report,
    render_executive_html_report,
    render_unified_html_report,
    reporting_artifacts,
    require_auth,
    resolve_user_rbac,
    run_agentic_pipeline,
    run_ioc_sweep,
    run_retrospection,
    save_config,
    secrets,
    soc_workflows,
    time,
    utc_now_ms,
    utc_str_to_wib,
    uuid
)

bp = Blueprint("siem", __name__)

@bp.route("/rastro-api/search")
@require_auth(is_api=True)
def search_alerts():
    q = request.args.get("q", "")
    time_range = request.args.get("range", "24h")
    limit = max(1, min(200, int(request.args.get("limit", 50))))
    offset = max(0, int(request.args.get("offset", 0)))
    return jsonify(exec_search(q, time_range, limit, offset))


@bp.route("/rastro-api/advisories")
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


@bp.route("/rastro-api/ti/lookup")
@require_auth(is_api=True)
def ti_lookup():
    ind = request.args.get("indicator", "").strip()
    cfg = load_config()
    return jsonify(lookup_threat_intel(ind, cfg))


@bp.route("/rastro-api/harness/hunt", methods=["POST"])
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


@bp.route("/rastro-api/internal/alert-hook", methods=["POST"])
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


@bp.route("/rastro-api/mitre/matrix")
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


@bp.route("/rastro-api/seams", methods=["GET", "POST"])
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


@bp.route("/rastro-api/seams/<sid>/test-auth", methods=["POST"])
@require_auth(is_api=True)
def test_seam_auth(sid):
    cfg = load_config()
    seam = next((s for s in (cfg.get("seams") or []) if s.get("id") == sid), None)
    if not seam:
        return jsonify({"error": "Seam not found"}), 404
    return jsonify(connector_auth.test_auth_flow(seam))


@bp.route("/rastro-api/seams/<sid>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_seam(sid):
    cfg = load_config()
    before = len(cfg.get("seams") or [])
    cfg["seams"] = [s for s in (cfg.get("seams") or []) if s.get("id") != sid]
    save_config(cfg)
    append_audit("seam_registry", request.rastro_user, "human", "delete_seam", target=sid, policy_decision="ALLOW")
    return jsonify({"ok": True, "deleted": before - len(cfg["seams"])})


@bp.route("/rastro-api/seams/<sid>/test", methods=["POST"])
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


@bp.route("/rastro-api/seams/pull", methods=["POST"])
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


@bp.route("/rastro-api/correlations/rules", methods=["GET", "POST"])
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


@bp.route("/rastro-api/correlations/rules/<rid>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_correlation_rule(rid):
    cfg = load_config()
    rules = list(cfg.get("correlation_rules") or DEFAULT_CORRELATION_RULES)
    before = len(rules)
    cfg["correlation_rules"] = [r for r in rules if r.get("id") != rid]
    save_config(cfg)
    append_audit("correlation_rule", request.rastro_user, "human", "delete_correlation_rule", target=rid, policy_decision="ALLOW")
    return jsonify({"ok": True, "deleted": before - len(cfg["correlation_rules"])})


@bp.route("/rastro-api/correlations/retrospect", methods=["POST"])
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


@bp.route("/rastro-api/correlations/incidents")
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


@bp.route("/rastro-api/correlations/analyze-story", methods=["POST"])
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


@bp.route("/rastro-api/reports/executive.html", methods=["GET", "POST"])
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


@bp.route("/rastro-api/reports/case/<cid>.html")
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


@bp.route("/rastro-api/reports/unified.json")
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


@bp.route("/rastro-api/reports/unified.html")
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


@bp.route("/rastro-api/entities/risk")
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


@bp.route("/rastro-api/graph")
@require_auth(is_api=True)
def attack_graph_endpoint():
    eip = request.args.get("entity_ip", "")
    iid = request.args.get("incident_id", "")
    rng = request.args.get("range", "7d")
    theme = request.args.get("theme", "dark")
    return jsonify(build_attack_graph(ch_query, entity_ip=eip, incident_id=iid, time_range=rng, theme=theme))


@bp.route("/rastro-api/iocs", methods=["GET", "POST"])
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


@bp.route("/rastro-api/iocs/<path:val>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_ioc_endpoint(val):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    delete_ioc(ch_query, val)
    append_audit("ioc_watchlist", request.rastro_user, "human", "delete_ioc", target=val, policy_decision="ALLOW")
    return jsonify({"ok": True})


@bp.route("/rastro-api/iocs/sweep", methods=["POST"])
@require_auth(is_api=True)
def ioc_sweep_endpoint():
    body = request.get_json(silent=True) or {}
    rng = str(body.get("range") or "30d")
    tid = str(body.get("tenant_id") or "rastro-hq")
    vals = body.get("ioc_values")
    res = run_ioc_sweep(ch_query, ch_insert, ioc_values=vals, time_range=rng, tenant_id=tid)
    append_audit("ioc_sweep", request.rastro_user, "ioc_hunter", "retroactive_sweep", target=rng, policy_decision="ALLOW_TIER0_READ", details={"checked": res["iocs_checked"], "hits": res["total_hits"]})
    return jsonify(res)


@bp.route("/rastro-api/iocs/sweeps")
@require_auth(is_api=True)
def ioc_sweeps_history():
    rows = ch_query("SELECT toString(sw.ts) AS ts, sweep_id, tenant_id, range_used, iocs_checked, total_hits FROM rastrosoc.ioc_sweeps AS sw ORDER BY sw.ts DESC LIMIT 25").get("data") or []
    for r in rows:
        r["ts_wib"] = utc_str_to_wib(r.get("ts"))
    return jsonify({"sweeps": rows})


@bp.route("/rastro-api/sigma/parse", methods=["POST"])
@require_auth(is_api=True)
def sigma_parse_endpoint():
    yaml_txt = str((request.get_json(silent=True) or {}).get("yaml") or "")
    try:
        return jsonify(parse_sigma_yaml(yaml_txt))
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@bp.route("/rastro-api/correlations/backtest", methods=["POST"])
@require_auth(is_api=True)
def correlation_backtest_endpoint():
    body = request.get_json(silent=True) or {}
    rule = body.get("rule") or {}
    rng = str(body.get("range") or "30d")
    if not rule:
        return jsonify({"error": "rule object required"}), 400
    return jsonify(preview_correlation_rule(ch_query, rule, time_range=rng))


@bp.route("/rastro-api/hunt/run", methods=["POST"])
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


@bp.route("/rastro-api/hunt/deep", methods=["GET", "POST"])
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


@bp.route("/rastro-api/hunt/deep/<hid>")
@require_auth(is_api=True)
def hunt_deep_detail_endpoint(hid):
    _ensure_workflow_tables()
    h = soc_workflows.get_deep_hunt(ch_query, hid)
    if not h:
        return jsonify({"error": "Deep hunt not found"}), 404
    return jsonify({"ok": True, "hunt": h})


@bp.route("/rastro-api/hunt/compare", methods=["POST"])
@require_auth(is_api=True)
def hunt_compare_endpoint():
    _ensure_workflow_tables()
    body = request.get_json(silent=True) or {}
    scope = str(body.get("scope") or "").strip()
    pa = int(body.get("period_a_hours") or 24)
    pb = int(body.get("period_b_hours") or 24)
    approach = str(body.get("approach") or "volume_and_entities").strip()
    return jsonify(soc_workflows.run_metric_comparison(ch_query, scope=scope, period_a_hours=pa, period_b_hours=pb, approach=approach))


@bp.route("/rastro-api/context-graph")
@require_auth(is_api=True)
def context_graph_endpoint():
    _ensure_workflow_tables()
    tr = str(request.args.get("time_range") or "7d").strip()
    scope = str(request.args.get("scope") or "all").strip()
    etype = str(request.args.get("entity_type") or "all").strip()
    q = str(request.args.get("q") or "").strip()
    return jsonify(soc_workflows.build_context_graph(ch_query, time_range=tr, scope=scope, entity_type=etype, q=q))


@bp.route("/rastro-api/context-graph/path", methods=["POST"])
@require_auth(is_api=True)
def context_graph_path_endpoint():
    _ensure_workflow_tables()
    body = request.get_json(silent=True) or {}
    src_id = str(body.get("src_id") or "").strip()
    dst_id = str(body.get("dst_id") or "").strip()
    tr = str(body.get("time_range") or "7d").strip()
    graph = soc_workflows.build_context_graph(ch_query, time_range=tr)
    return jsonify(soc_workflows.find_context_path(graph, src_id, dst_id))


@bp.route("/rastro-api/reports/snapshots", methods=["GET", "POST"])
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
    if is_async_requested(body):
        try:
            job = nats_bus.publish_job("report_snapshot", {"report_type": rtype, "case_id": cid, "days": days, "tenant_id": tid}, actor=request.rastro_user, ch_insert_fn=ch_insert)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 503
        append_audit("report_snapshot", request.rastro_user, "human", "generate_report_snapshot_async", target=job["job_id"], policy_decision="ALLOW")
        return jsonify({"ok": True, "queued": True, "job_id": job["job_id"], "job": job}), 202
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


@bp.route("/rastro-api/reports/snapshots/<rid>")
@require_auth(is_api=True)
def report_snapshot_detail_endpoint(rid):
    _ensure_workflow_tables()
    cfg = load_config()
    snap = reporting_artifacts.get_report_snapshot_verified(ch_query, cfg, rid, case_ws_fn=soc_workflows.build_case_workspace)
    if not snap:
        return jsonify({"error": "Report snapshot not found"}), 404
    return jsonify({"ok": True, "report": snap})


@bp.route("/rastro-api/reports/snapshots/<rid>.html")
@require_auth(is_api=False)
def report_snapshot_html_endpoint(rid):
    _ensure_workflow_tables()
    cfg = load_config()
    snap = reporting_artifacts.get_report_snapshot_verified(ch_query, cfg, rid, case_ws_fn=soc_workflows.build_case_workspace)
    if not snap:
        return Response("Report snapshot not found", status=404, mimetype="text/plain")
    return Response(snap.get("html_content") or "", mimetype="text/html; charset=utf-8")


@bp.route("/rastro-api/slides", methods=["GET", "POST"])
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


@bp.route("/rastro-api/slides/<did>")
@require_auth(is_api=True)
def slide_deck_detail_endpoint(did):
    _ensure_workflow_tables()
    deck = reporting_artifacts.get_slide_deck(ch_query, did)
    if not deck:
        return jsonify({"error": "Slide deck not found"}), 404
    return jsonify({"ok": True, "deck": deck})


@bp.route("/rastro-api/slides/<did>.pptx")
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


@bp.route("/rastro-api/replay")
@require_auth(is_api=True)
def replay_endpoint():
    _ensure_workflow_tables()
    cid = str(request.args.get("case_id") or "").strip()
    lim = min(200, max(20, int(request.args.get("limit") or 120)))
    return jsonify(soc_workflows.build_replay_timeline(ch_query, case_id=cid, limit=lim))


