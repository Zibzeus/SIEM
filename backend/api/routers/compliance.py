#!/usr/bin/env python3
"""RastroSOC API Router: compliance."""
from flask import Blueprint, jsonify, request

from api.deps import (
    DEFAULT_CONFIG,
    DEFAULT_POLICY_RULES,
    INDUSTRY_PRESETS,
    _cache_invalidate,
    append_audit,
    build_mitre_matrix,
    ch_query,
    check_budget_status,
    compute_audit_hash,
    evaluate_tenant_compliance,
    has_permission,
    json,
    load_config,
    re,
    require_auth,
    resolve_tenant_governance,
    resolve_user_rbac,
    save_config,
    utc_str_to_wib
)

bp = Blueprint("compliance", __name__)

@bp.route("/rastro-api/finops/summary")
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


@bp.route("/rastro-api/eval/summary")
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


@bp.route("/rastro-api/policy/safe-stop", methods=["POST"])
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


@bp.route("/rastro-api/compliance")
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


@bp.route("/rastro-api/governance/presets")
@require_auth(is_api=True)
def governance_presets_endpoint():
    return jsonify({"presets": INDUSTRY_PRESETS})


@bp.route("/rastro-api/tenants/<tid>/governance", methods=["GET", "POST"])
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


@bp.route("/rastro-api/policy/rules", methods=["GET", "POST"])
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


