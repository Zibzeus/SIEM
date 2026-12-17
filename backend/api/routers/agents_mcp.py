#!/usr/bin/env python3
"""RastroSOC API Router: agents_mcp."""
from flask import Blueprint, jsonify, request

from api.deps import (
    DEFAULT_AGENTS,
    DEFAULT_CONFIG,
    DEFAULT_CORRELATION_RULES,
    DEFAULT_IOA_RULES,
    SKILLS_DIR,
    SKILL_TEMPLATES,
    _build_agent_tool_map,
    _collect_unified_report,
    _parse_report_days,
    _run_soar_for_event,
    ai_models,
    append_audit,
    build_mitre_matrix,
    build_where_clause,
    call_llm_metered,
    ch_insert,
    ch_query,
    check_budget_status,
    compute_entity_risk_scores,
    connector_auth,
    evaluate_policy_gate,
    evaluate_tenant_compliance,
    exec_search,
    exposure_engine,
    has_permission,
    is_async_requested,
    json,
    list_cases,
    list_edr_agents,
    list_skill_files,
    load_config,
    lookup_threat_intel,
    mask_secret,
    md_to_html,
    nats_bus,
    os,
    playbooks_engine,
    pqc_engine,
    pull_from_seams,
    rag_web_engine,
    re,
    read_skill_content,
    require_auth,
    resolve_tenant_governance,
    resolve_user_rbac,
    run_agentic_pipeline,
    run_custom_agent,
    run_ioc_sweep,
    run_retrospection,
    run_tiered_orchestration,
    save_config,
    scan_behavioral_ioas,
    search_process_telemetry,
    utc_str_to_wib,
    uuid,
    verify_mcp_or_user
)

bp = Blueprint("agents_mcp", __name__)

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


@bp.route("/rastro-api/ai/analyze-alert", methods=["POST"])
@bp.route("/rastro-api/harness/run-alert", methods=["POST"])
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


@bp.route("/rastro-api/ai/chat", methods=["POST"])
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


@bp.route("/rastro-api/ai/executive-report", methods=["POST"])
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


@bp.route("/rastro-api/skills", methods=["GET", "POST"])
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


@bp.route("/rastro-api/skills/<name>", methods=["GET", "POST", "DELETE"])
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


@bp.route("/rastro-api/agents", methods=["GET", "POST"])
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


@bp.route("/rastro-api/agents/<aid>", methods=["DELETE"])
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


@bp.route("/rastro-api/agents/<aid>/run", methods=["POST"])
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


@bp.route("/rastro-api/orchestrator/run", methods=["POST"])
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


@bp.route("/rastro-api/mcp-servers", methods=["GET", "POST"])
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


@bp.route("/rastro-api/mcp-servers/<sid>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_mcp_server_endpoint(sid):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    cfg["mcp_servers"] = [s for s in (cfg.get("mcp_servers") or []) if s.get("id") != sid]
    save_config(cfg)
    append_audit("mcp_registry", request.rastro_user, "human", "delete_mcp_server", target=sid, policy_decision="ALLOW")
    return jsonify({"ok": True})


@bp.route("/rastro-api/mcp-servers/<sid>/test", methods=["POST"])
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


@bp.route("/rastro-api/rag/docs", methods=["GET", "POST"])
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
        if is_async_requested(body):
            try:
                job = nats_bus.publish_job(
                    "rag_ingest",
                    {"title": title, "content": content, "category": category, "domain_tags": tags, "filename": fname, "source_type": src_type, "tenant_id": tid},
                    actor=request.rastro_user,
                    ch_insert_fn=ch_insert,
                )
            except Exception as exc:
                return jsonify({"ok": False, "error": str(exc)}), 503
            append_audit("rag_kb", request.rastro_user, "human", "ingest_rag_doc_async", target=job["job_id"], policy_decision="ALLOW")
            return jsonify({"ok": True, "queued": True, "job_id": job["job_id"], "job": job}), 202

    try:
        doc = rag_web_engine.ingest_rag_document(
            ch_query, ch_insert, title=title, content=content, category=category,
            domain_tags=tags, filename=fname, source_type=src_type, tenant_id=tid, uploaded_by=request.rastro_user,
        )
        append_audit("rag_kb", request.rastro_user, "human", "ingest_rag_doc", target=doc["doc_id"], policy_decision="ALLOW")
        return jsonify({"ok": True, "doc": doc})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/rastro-api/rag/docs/<doc_id>", methods=["GET", "DELETE"])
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


@bp.route("/rastro-api/rag/search", methods=["POST"])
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


@bp.route("/rastro-api/web-intel/search", methods=["POST"])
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


@bp.route("/rastro-api/playbooks", methods=["GET", "POST"])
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


@bp.route("/rastro-api/playbooks/<pb_id>", methods=["DELETE"])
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


@bp.route("/rastro-api/playbooks/<pb_id>/run", methods=["POST"])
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


@bp.route("/rastro-api/playbooks/runs")
@require_auth(is_api=True)
def playbook_runs_endpoint():
    lim = int(request.args.get("limit", 40))
    return jsonify({"runs": playbooks_engine.list_playbook_runs(ch_query, limit=lim)})


@bp.route("/rastro-mcp", methods=["POST"], strict_slashes=False)
def mcp_endpoint():
    return _handle_mcp_rpc(allowed_tools_filter=None, server_name="rastrosoc-mcp")


@bp.route("/rastro-mcp/<domain>", methods=["POST"], strict_slashes=False)
def scoped_mcp_endpoint(domain):
    d = str(domain or "").strip().lower()
    scope = rag_web_engine.MCP_DOMAIN_SCOPES.get(d)
    if not scope:
        return jsonify({"jsonrpc": "2.0", "id": None, "error": {"code": -32601, "message": f"Unknown MCP domain: {d}"}}), 404
    return _handle_mcp_rpc(allowed_tools_filter=scope["tools"], server_name=f"rastrosoc-mcp-{d}")


@bp.route("/rastro-api/ai/models", methods=["GET"])
@require_auth(is_api=True)
def ai_models_list():
    cfg = load_config()
    return jsonify({
        "endpoints": ai_models.build_connected_endpoints_view(cfg),
        "catalog": cfg.get("ai_model_catalog") or {},
    })


@bp.route("/rastro-api/ai/models/discover", methods=["POST"])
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


