#!/usr/bin/env python3
"""RastroSOC API Router: cases."""
from flask import Blueprint, jsonify, request

from api.deps import (
    _ensure_workflow_tables,
    append_audit,
    attach_detections_to_case,
    call_llm_metered,
    ch_insert,
    ch_query,
    create_case_from_incident,
    create_rtr_session,
    datetime,
    delete_case,
    detach_evidence_from_case,
    evaluate_policy_gate,
    execute_live_containment,
    execute_rtr_command,
    get_case,
    has_permission,
    json,
    list_cases,
    list_edr_agents,
    load_config,
    requests,
    require_auth,
    resolve_user_rbac,
    send_telegram_hitl_card,
    soc_workflows,
    timedelta,
    timezone,
    update_case,
    upsert_case,
    utc_now_ms,
    utc_str_to_wib,
    uuid
)
from api.schemas import (
    CaseCreateRequest,
    parse_payload
)

bp = Blueprint("cases", __name__)

@bp.route("/rastro-api/approvals")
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


@bp.route("/rastro-api/approvals/<aid>/decide", methods=["POST"])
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


@bp.route("/rastro-api/cases", methods=["GET", "POST"])
@require_auth(is_api=True)
def cases_endpoint():
    cfg = load_config()
    if request.method == "GET":
        tid = request.args.get("tenant_id") or None
        return jsonify(list_cases(ch_query, tenant_id=tid))
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden: requires analyst or approver role"}), 403
    body = request.get_json(silent=True) or {}
    parsed = parse_payload(CaseCreateRequest, body)
    cid = "CASE-" + datetime.now(timezone.utc).strftime("%Y%m%d-") + str(uuid.uuid4())[:6].upper()
    rec = {
        "case_id": cid,
        "tenant_id": parsed.tenant_id or "rastro-hq",
        "title": parsed.title or "Manual Security Case",
        "severity": (parsed.severity or "high").lower(),
        "status": str(body.get("status") or "OPEN").upper(),
        "assignee": parsed.assignee or request.rastro_user,
        "entity_ip": str(body.get("entity_ip") or ""),
        "sla_minutes": int(body.get("sla_minutes") or 60),
        "summary": parsed.summary,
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


@bp.route("/rastro-api/cases/from-incident", methods=["POST"])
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


@bp.route("/rastro-api/cases/<cid>", methods=["GET", "PATCH", "DELETE"])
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


@bp.route("/rastro-api/cases/<cid>/attach", methods=["POST"])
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


@bp.route("/rastro-api/cases/<cid>/detach", methods=["POST"])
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


@bp.route("/rastro-api/cases/<cid>/notes", methods=["POST"])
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


@bp.route("/rastro-api/mission-control")
@require_auth(is_api=True)
def mission_control_endpoint():
    _ensure_workflow_tables()
    cfg = load_config()
    tid = str(request.args.get("tenant_id") or "rastro-hq").strip()
    return jsonify(soc_workflows.build_mission_control(ch_query, cfg, list_edr_agents, tenant_id=tid))


@bp.route("/rastro-api/triage/devices")
@require_auth(is_api=True)
def triage_devices_endpoint():
    _ensure_workflow_tables()
    cfg = load_config()
    bucket = str(request.args.get("bucket") or "").strip()
    tr = str(request.args.get("time_range") or "24h").strip()
    return jsonify(soc_workflows.build_triage_devices(ch_query, cfg=cfg, bucket=bucket, time_range=tr))


@bp.route("/rastro-api/triage/queue")
@require_auth(is_api=True)
def triage_queue_endpoint():
    _ensure_workflow_tables()
    tr = str(request.args.get("time_range") or "24h").strip()
    lim = min(120, max(10, int(request.args.get("limit") or 60)))
    return jsonify(soc_workflows.build_triage_queue(ch_query, time_range=tr, limit=lim))


@bp.route("/rastro-api/triage/action", methods=["POST"])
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


@bp.route("/rastro-api/cases/<cid>/workspace")
@require_auth(is_api=True)
def case_workspace_endpoint(cid):
    _ensure_workflow_tables()
    cfg = load_config()
    ws = soc_workflows.build_case_workspace(ch_query, cfg, cid)
    if not ws:
        return jsonify({"error": "Case not found"}), 404
    return jsonify(ws)


@bp.route("/rastro-api/cases/<cid>/brief", methods=["POST"])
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


@bp.route("/rastro-api/cases/<cid>/ask", methods=["POST"])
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


@bp.route("/rastro-api/cases/<cid>/propose-hitl", methods=["POST"])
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


