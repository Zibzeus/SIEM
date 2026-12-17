#!/usr/bin/env python3
"""RastroSOC API Router: edr_rtr."""
from flask import Blueprint, jsonify, request

from api.deps import (
    DEFAULT_IOA_RULES,
    ThreadPoolExecutor,
    _cache_get,
    _cache_invalidate,
    _cache_set,
    _enqueue_and_wait_rust_agent,
    _get_agent_auth_token,
    _load_rust_agents_map,
    _run_soar_for_event,
    _update_rust_agents_file,
    _verify_rust_agent_req,
    append_audit,
    build_falcon_attack_graph,
    build_installer_instructions,
    build_rtr_deploy_snippet,
    ch_insert,
    ch_query,
    close_rtr_session,
    cloud_connectors,
    create_rtr_session,
    datetime,
    decide_rtr_approval,
    dispatch_notifications,
    evaluate_policy_gate,
    execute_rtr_command,
    exposure_engine,
    get_sensor_telemetry,
    has_permission,
    json,
    list_all_rtr_scripts,
    list_edr_agents,
    list_rtr_approvals,
    list_rtr_history,
    list_rtr_sessions,
    load_config,
    nats_or_ch_insert,
    os,
    probe_sensor_rtr,
    re,
    record_rtr_callback,
    require_auth,
    resolve_user_rbac,
    save_config,
    scan_behavioral_ioas,
    search_process_telemetry,
    send_telegram_hitl_card,
    sync_rtr_core_to_shared,
    time,
    timedelta,
    timezone,
    utc_str_to_wib,
    uuid
)
from api.schemas import (
    RtrApprovalDecisionRequest,
    RtrExecRequest,
    RtrSessionCreateRequest,
    parse_payload
)

bp = Blueprint("edr_rtr", __name__)

@bp.route("/rastro-api/edr/agents")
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


@bp.route("/rastro-api/edr/check-versions", methods=["POST"])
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


@bp.route("/rastro-api/edr/installer-command", methods=["POST"])
@require_auth(is_api=True)
def edr_installer_endpoint():
    body = request.get_json(silent=True) or {}
    os_type = str(body.get("os") or "windows")
    server_ip = str(body.get("server_ip") or "10.100.31.111").strip()
    sensor_name = str(body.get("sensor_name") or "").strip()
    group = str(body.get("group") or "default").strip()
    cmd_cap = bool(body.get("include_cmd_capture", True))
    return jsonify(build_installer_instructions(os_type, server_ip, sensor_name, group, cmd_cap))


@bp.route("/rastro-api/edr/agents/<aid>/isolate", methods=["POST"])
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


@bp.route("/rastro-api/edr/processes")
@require_auth(is_api=True)
def edr_processes_endpoint():
    q = request.args.get("q", "")
    host = request.args.get("host", "")
    rng = request.args.get("range", "24h")
    limit = max(1, min(200, int(request.args.get("limit", 80))))
    return jsonify(search_process_telemetry(ch_query, q=q, host=host, time_range=rng, limit=limit))


@bp.route("/rastro-api/edr/agents/<path:aid>/telemetry")
@require_auth(is_api=True)
def edr_agent_telemetry_endpoint(aid):
    cfg = load_config()
    q = request.args.get("q", "")
    rng = request.args.get("range", "24h")
    limit = max(1, min(250, int(request.args.get("limit", 120))))
    return jsonify(get_sensor_telemetry(cfg, ch_query, aid, q=q, time_range=rng, limit=limit))


@bp.route("/rastro-api/edr/process-tree")
@require_auth(is_api=True)
def edr_process_tree_endpoint():
    host = request.args.get("host", "")
    entity_ip = request.args.get("entity_ip", "")
    incident_id = request.args.get("incident_id", "")
    rng = request.args.get("range", "30d")
    return jsonify(build_falcon_attack_graph(ch_query, host=host, entity_ip=entity_ip, incident_id=incident_id, time_range=rng))


@bp.route("/rastro-api/rtr/sessions", methods=["GET", "POST"])
@require_auth(is_api=True)
def rtr_sessions_endpoint():
    cfg = load_config()
    if request.method == "GET":
        return jsonify({"sessions": list_rtr_sessions(ch_query)})
    body = request.get_json(silent=True) or {}
    parsed = parse_payload(RtrSessionCreateRequest, body)
    sid = parsed.sensor_id or "000"
    sess = create_rtr_session(cfg, ch_insert, sid, request.rastro_user)
    append_audit("rtr_session", request.rastro_user, "rastro_rtr", "open_session", target=f"{sess['sensor_id']}:{sess['sensor_name']}", policy_decision="ALLOW")
    return jsonify({"ok": True, "session": sess})


@bp.route("/rastro-api/rtr/sessions/<sid>/close", methods=["POST"])
@require_auth(is_api=True)
def rtr_close_session_endpoint(sid):
    sess = close_rtr_session(sid)
    if not sess:
        return jsonify({"error": "Session not found"}), 404
    append_audit("rtr_session", request.rastro_user, "rastro_rtr", "close_session", target=sid, policy_decision="ALLOW")
    return jsonify({"ok": True, "session": sess})


@bp.route("/rastro-api/rtr/exec", methods=["POST"])
@require_auth(is_api=True)
def rtr_exec_endpoint():
    cfg = load_config()
    rbac = resolve_user_rbac(request.rastro_user, cfg)
    body = request.get_json(silent=True) or {}
    parsed = parse_payload(RtrExecRequest, body)
    session_id = parsed.session_id
    sensor_id = parsed.sensor_id or "000"
    command = parsed.command
    approval_id = parsed.approval_id
    out = execute_rtr_command(cfg, ch_query, ch_insert, evaluate_policy_gate, append_audit, session_id, sensor_id, command, request.rastro_user, rbac, approval_id=approval_id)
    if not out.get("ok"):
        return jsonify(out), 400
    return jsonify(out)


@bp.route("/rastro-api/rtr/history")
@require_auth(is_api=True)
def rtr_history_endpoint():
    sid = request.args.get("sensor_id", "")
    sess = request.args.get("session_id", "")
    lim = int(request.args.get("limit", 80))
    return jsonify({"commands": list_rtr_history(ch_query, sensor_id=sid, session_id=sess, limit=lim)})


@bp.route("/rastro-api/rtr/approvals")
@require_auth(is_api=True)
def rtr_approvals_endpoint():
    status = request.args.get("status", "").strip()
    lim = int(request.args.get("limit", 100))
    return jsonify({"approvals": list_rtr_approvals(status=status, limit=lim)})


@bp.route("/rastro-api/rtr/approvals/<approval_id>/decide", methods=["POST"])
@require_auth(is_api=True)
def rtr_approvals_decide_endpoint(approval_id):
    cfg = load_config()
    rbac = resolve_user_rbac(request.rastro_user, cfg)
    role = (rbac or {}).get("role") or ""
    body = request.get_json(silent=True) or {}
    parsed = parse_payload(RtrApprovalDecisionRequest, body)
    ok, res = decide_rtr_approval(
        approval_id,
        request.rastro_user,
        role,
        parsed.decision,
        note=parsed.note,
    )
    if not ok:
        append_audit(
            "rtr_four_eyes",
            request.rastro_user,
            "rastro_rtr",
            f"decide:{parsed.decision}",
            target=approval_id,
            policy_decision="BLOCKED_FOUR_EYES",
            details={"reason": str(res)},
        )
        return jsonify({"ok": False, "error": res}), 403
    append_audit(
        "rtr_four_eyes",
        request.rastro_user,
        "rastro_rtr",
        f"decide:{parsed.decision}",
        target=approval_id,
        policy_decision=res.get("status", "DECIDED"),
        details=res,
    )
    return jsonify({"ok": True, "approval": res})


@bp.route("/rastro-api/rtr/scripts", methods=["GET", "POST"])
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


@bp.route("/rastro-api/rtr/scripts/<name>", methods=["DELETE"])
@require_auth(is_api=True)
def rtr_delete_script_endpoint(name):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    before = len(cfg.get("rtr_scripts") or [])
    cfg["rtr_scripts"] = [s for s in (cfg.get("rtr_scripts") or []) if s.get("name") != name]
    save_config(cfg)
    return jsonify({"ok": True, "deleted": before - len(cfg["rtr_scripts"])})


@bp.route("/rastro-api/rtr/deploy-snippet", methods=["POST"])
@require_auth(is_api=True)
def rtr_deploy_snippet_endpoint():
    body = request.get_json(silent=True) or {}
    return jsonify(build_rtr_deploy_snippet(body.get("os", "windows"), body.get("server_ip", "10.100.31.111")))


@bp.route("/rastro-api/rtr/callback", methods=["POST"])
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


@bp.route("/rastro-api/rtr/probe/<path:aid>", methods=["POST"])
@require_auth(is_api=True)
def rtr_probe_endpoint(aid):
    cfg = load_config()
    res = probe_sensor_rtr(cfg, aid)
    append_audit("rtr_probe", request.rastro_user, "rastro_rtr", "probe_rtr", target=str(aid), policy_decision="ALLOW" if res.get("rtr_ready") else "TELEMETRY_ONLY")
    return jsonify(res)


@bp.route("/rastro-api/rtr/sync-core", methods=["POST"])
@require_auth(is_api=True)
def rtr_sync_core_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    res = sync_rtr_core_to_shared(cfg)
    _cache_invalidate("agents:")
    append_audit("rtr_sync", request.rastro_user, "rastro_rtr", "sync_core_shared", target="shared/default", policy_decision="ALLOW", details=res)
    return jsonify(res)


@bp.route("/rastro-api/agent/register", methods=["POST"])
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


@bp.route("/rastro-api/agent/poll")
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


@bp.route("/rastro-api/agent/result", methods=["POST"])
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


@bp.route("/rastro-api/agent/installer-command", methods=["POST"])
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


@bp.route("/rastro-api/ioa/rules", methods=["GET", "POST"])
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


@bp.route("/rastro-api/ioa/rules/<rid>", methods=["DELETE"])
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


@bp.route("/rastro-api/ioa/scan", methods=["POST"])
@require_auth(is_api=True)
def ioa_scan_endpoint():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    rng = str(body.get("range") or "30d")
    rules = cfg.get("ioa_rules") or DEFAULT_IOA_RULES
    res = scan_behavioral_ioas(ch_query, rules, time_range=rng)
    append_audit("ioa_scan", request.rastro_user, "edr_ioa_engine", "scan_ioa", target=rng, policy_decision="ALLOW_TIER0_READ", details={"detections": res["total_detections"]})
    return jsonify(res)


@bp.route("/rastro-api/agent/exposure", methods=["POST"])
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


@bp.route("/rastro-api/agent/events", methods=["POST"])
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
        ingest_via = nats_or_ch_insert("rastrosoc.alerts", alerts, subject="rastro.telemetry.agent")
        cfg = load_config()
        for a in alerts:
            if int(a.get("rule_level") or 0) >= 8:
                _run_soar_for_event(a, cfg, actor=f"agent:{sid}")
        _cache_invalidate("health:")
        return jsonify({"ok": True, "events_ingested": len(alerts), "pipeline": ingest_via})
    return jsonify({"ok": True, "events_ingested": 0})


@bp.route("/rastro-api/agent/self-update", methods=["POST"])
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
        res = _enqueue_and_wait_rust_agent(aid, "self-update", cmd, "/", timeout_sec=18.0)
        results.append({"agent_id": aid, "sensor_id": info.get("sensor_id", aid), "ok": bool(res and res.get("exit_code") == 0), "stdout": (res or {}).get("stdout", ""), "stderr": (res or {}).get("stderr", "")})
    if not results:
        return jsonify({"ok": False, "error": "No online Rust agent matched"}), 404
    append_audit("agent_self_update", request.rastro_user, "human", "self_update", target=",".join(r["agent_id"] for r in results), policy_decision="ALLOW")
    return jsonify({"ok": any(r["ok"] for r in results), "results": results})


