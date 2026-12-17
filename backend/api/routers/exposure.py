#!/usr/bin/env python3
"""RastroSOC API Router: exposure."""
from flask import Blueprint, Response, jsonify, request

from api.deps import (
    DEFAULT_CONNECTORS,
    DEFAULT_CORRELATION_RULES,
    _cache_get,
    _cache_invalidate,
    _cache_set,
    _enqueue_and_wait_rust_agent,
    _ensure_workflow_tables,
    _get_agent_auth_token,
    _get_cloud_ingest_token,
    _load_rust_agents_map,
    _run_soar_for_event,
    _verify_ingest_or_user,
    append_audit,
    ch_insert,
    ch_query,
    check_sensor_heartbeats,
    cloud_connectors,
    connector_auth,
    datetime,
    dispatch_notifications,
    execute_live_containment,
    exposure_engine,
    has_permission,
    is_async_requested,
    json,
    load_config,
    mask_secret,
    nats_bus,
    nats_or_ch_insert,
    os,
    playbooks_engine,
    require_auth,
    resolve_user_rbac,
    run_retrospection,
    save_config,
    secrets,
    soc_workflows,
    time,
    timedelta,
    timezone,
    utc_now_ms,
    utc_str_to_wib,
    uuid
)
from api.schemas import (
    ExposureScanRequest,
    parse_payload
)

bp = Blueprint("exposure", __name__)

@bp.route("/rastro-api/automation/status")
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


@bp.route("/rastro-api/automation/run-heartbeat", methods=["POST"])
@require_auth(is_api=True)
def automation_heartbeat_now():
    cfg = load_config()
    sil = int((cfg.get("automation") or {}).get("silence_threshold_minutes") or 30)
    res = check_sensor_heartbeats(ch_query, ch_insert, silence_threshold_minutes=sil)
    return jsonify(res)


@bp.route("/rastro-api/automation/run-retrospect-now", methods=["POST"])
@require_auth(is_api=True)
def automation_retrospect_now():
    cfg = load_config()
    rules = cfg.get("correlation_rules") or DEFAULT_CORRELATION_RULES
    out = run_retrospection(ch_query, ch_insert, rules, time_range="24h", save=True)
    append_audit("auto_retrospection", request.rastro_user, "correlation_engine", "manual_trigger", target="24h", policy_decision="ALLOW_TIER0_READ", details={"incidents": out["incidents_found"]})
    return jsonify(out)


@bp.route("/rastro-api/connectors", methods=["GET", "POST"])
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


@bp.route("/rastro-api/connectors/<cid>/test", methods=["POST"])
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


@bp.route("/rastro-api/integrations/telegram/webhook", methods=["POST"])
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


@bp.route("/rastro-api/exposure/summary")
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


@bp.route("/rastro-api/exposure/assets")
@require_auth(is_api=True)
def exposure_assets_endpoint():
    lim = int(request.args.get("limit", 100))
    return jsonify({"assets": exposure_engine.list_exposure_assets(ch_query, limit=lim)})


@bp.route("/rastro-api/exposure/findings")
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


@bp.route("/rastro-api/exposure/findings/status", methods=["POST"])
@bp.route("/rastro-api/exposure/findings/<path:finding_id>/status", methods=["POST"])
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


@bp.route("/rastro-api/exposure/scan/agent", methods=["POST"])
@require_auth(is_api=True)
def exposure_scan_agent_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    parsed = parse_payload(ExposureScanRequest, body)
    req_aid = parsed.agent_id
    req_sid = parsed.sensor_id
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

    if is_async_requested(body):
        try:
            job = nats_bus.publish_job("exposure_agent_scan", {"agent_id": req_aid, "sensor_id": req_sid}, actor=request.rastro_user, ch_insert_fn=ch_insert)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 503
        append_audit("exposure_scan", request.rastro_user, "human", "agent_scan_async", target=",".join(a for a, _ in targets), policy_decision="ALLOW_TIER0_READ")
        return jsonify({"ok": True, "queued": True, "job_id": job["job_id"], "job": job}), 202

    results = []
    for aid, info in targets:
        res = _enqueue_and_wait_rust_agent(aid, "exposure-on-demand", "exposure_scan", "/", timeout_sec=22.0)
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


@bp.route("/rastro-api/exposure/scan/network", methods=["POST"])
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
    if is_async_requested(body):
        try:
            job = nats_bus.publish_job("exposure_network_scan", {"target": target, "ports": ports}, actor=request.rastro_user, ch_insert_fn=ch_insert)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 503
        append_audit("exposure_probe", request.rastro_user, "exposure_engine", "network_probe_async", target=target, policy_decision="ALLOW_TIER0_READ")
        return jsonify({"ok": True, "queued": True, "job_id": job["job_id"], "job": job}), 202
    try:
        res = exposure_engine.run_network_exposure_probe(target, ports=ports, actor=request.rastro_user, cfg=cfg, ch_query=ch_query, ch_insert=ch_insert, notify_fn=dispatch_notifications)
        _cache_invalidate("exposure:")
        append_audit("exposure_probe", request.rastro_user, "exposure_engine", "network_probe", target=target, policy_decision="ALLOW_TIER0_READ", details={"assets": res["assets_discovered"], "findings": res["findings_total"]})
        return jsonify(res)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/rastro-api/exposure/feeds/sync", methods=["POST"])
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


@bp.route("/rastro-api/exposure/import", methods=["POST"])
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


@bp.route("/rastro-api/exposure/scans")
@require_auth(is_api=True)
def exposure_scans_endpoint():
    lim = int(request.args.get("limit", 40))
    return jsonify({"scans": exposure_engine.list_exposure_scans(ch_query, limit=lim)})


@bp.route("/rastro-api/exposure/remediate", methods=["POST"])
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


@bp.route("/rastro-api/exposure/drifts")
@require_auth(is_api=True)
def exposure_drifts_endpoint():
    lim = int(request.args.get("limit", 60))
    return jsonify({"drifts": exposure_engine.list_exposure_drifts(ch_query, limit=lim)})


@bp.route("/rastro-api/exposure/drifts/check", methods=["POST"])
@require_auth(is_api=True)
def exposure_drifts_check_endpoint():
    cfg = load_config()
    res = exposure_engine.run_scheduled_drift_check(ch_query, ch_insert, cfg=cfg, notify_fn=dispatch_notifications)
    for d in res.get("drifts") or []:
        _run_soar_for_event({"alert_id": d["drift_id"], "source": "exposure_drift", "rule_level": 12 if d["severity"] == "critical" else 10, "det_title": d["title"], "src_ip": d["ip"], "agent_id": d["asset_id"], "is_kev": d["drift_type"] == "new_kev_cve"}, cfg)
    _cache_invalidate("exposure:")
    return jsonify(res)


@bp.route("/rastro-api/cwpp/workloads")
@require_auth(is_api=True)
def cwpp_workloads_endpoint():
    lim = int(request.args.get("limit", 120))
    return jsonify(exposure_engine.list_cwpp_workloads(ch_query, limit=lim))


@bp.route("/rastro-api/cwpp/k8s-daemonset")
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


@bp.route("/rastro-api/ingest/k8s-audit", methods=["POST"])
def ingest_k8s_audit_endpoint():
    actor = _verify_ingest_or_user()
    if not actor:
        return jsonify({"error": "Unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    try:
        res = cloud_connectors.ingest_k8s_audit(body, lambda tbl, rows: nats_or_ch_insert(tbl, rows, subject="rastro.telemetry.k8s"))
        cfg = load_config()
        soar_runs = 0
        for a in res.get("alerts") or []:
            if int(a.get("rule_level") or 0) >= 10:
                soar_runs += len(_run_soar_for_event(a, cfg, actor=actor))
        append_audit("k8s_ingest", actor, "cloud_connectors", "ingest_k8s_audit", target=f"events={res['events_received']}", policy_decision="ALLOW", details={"alerts": res["alerts_created"], "soar_runs": soar_runs})
        return jsonify({"ok": True, "events_received": res["events_received"], "alerts_created": res["alerts_created"], "soar_runs": soar_runs})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/rastro-api/ingest/serverless", methods=["POST"])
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
        res = cloud_connectors.ingest_serverless_events(raw, provider=prov, ch_insert=lambda tbl, rows: nats_or_ch_insert(tbl, rows, subject="rastro.telemetry.serverless"))
        cfg = load_config()
        soar_runs = 0
        for a in res.get("alerts") or []:
            if int(a.get("rule_level") or 0) >= 10:
                soar_runs += len(_run_soar_for_event(a, cfg, actor=actor))
        append_audit("serverless_ingest", actor, "cloud_connectors", "ingest_serverless", target=res["provider"], policy_decision="ALLOW", details={"alerts": res["alerts_created"], "soar_runs": soar_runs})
        return jsonify({"ok": True, "provider": res["provider"], "events_received": res["events_received"], "alerts_created": res["alerts_created"], "soar_runs": soar_runs})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/rastro-api/ingest/cloud-identity", methods=["POST"])
def ingest_cloud_identity_endpoint():
    actor = _verify_ingest_or_user()
    if not actor:
        return jsonify({"error": "Unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    prov = request.args.get("provider") or (body.get("provider") if isinstance(body, dict) else None) or "entra_id"
    payload = body.get("events", body) if isinstance(body, dict) and "events" in body else body
    try:
        res = cloud_connectors.ingest_cloud_identity_events(payload, provider=prov, ch_insert=lambda tbl, rows: nats_or_ch_insert(tbl, rows, subject="rastro.telemetry.cloud"))
        append_audit("cloud_identity_ingest", actor, "cloud_connectors", f"ingest_{res['provider']}", target=res["provider"], policy_decision="ALLOW", details={"alerts": res["alerts_created"]})
        return jsonify({"ok": True, "provider": res["provider"], "events_received": res["events_received"], "alerts_created": res["alerts_created"]})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/rastro-api/cloud/config", methods=["GET", "POST"])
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


@bp.route("/rastro-api/cloud/poll-now", methods=["POST"])
@require_auth(is_api=True)
def cloud_poll_now_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    res = cloud_connectors.poll_cloud_identity_sources(cfg, ch_insert)
    return jsonify(res)


@bp.route("/rastro-api/ticketing/config", methods=["GET", "POST"])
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


@bp.route("/rastro-api/posture/check", methods=["POST"])
@require_auth(is_api=True)
def posture_check_endpoint():
    _ensure_workflow_tables()
    body = request.get_json(silent=True) or {}
    ctype = str(body.get("check_type") or "certificates").strip()
    append_audit("posture_check", request.rastro_user, "human", f"posture_{ctype}", target=ctype, policy_decision="ALLOW_TIER0_READ")
    return jsonify(soc_workflows.run_posture_check(ch_query, check_type=ctype))


