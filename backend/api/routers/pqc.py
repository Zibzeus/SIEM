#!/usr/bin/env python3
"""RastroSOC API Router: pqc."""
from flask import Blueprint, Response, jsonify, request

from api.deps import (
    _cache_get,
    _cache_invalidate,
    _cache_set,
    append_audit,
    ch_insert,
    ch_query,
    dispatch_notifications,
    is_async_requested,
    json,
    load_config,
    nats_bus,
    pqc_engine,
    require_auth
)
from api.schemas import (
    PqcScanRequest,
    parse_payload
)

bp = Blueprint("pqc", __name__)

@bp.route("/rastro-api/pqc/summary")
@require_auth(is_api=True)
def pqc_summary_endpoint():
    cached = _cache_get("exposure:pqc_summary", 6.0)
    if cached is not None:
        return jsonify(cached)
    res = pqc_engine.get_pqc_summary(ch_query)
    _cache_set("exposure:pqc_summary", res)
    return jsonify(res)


@bp.route("/rastro-api/pqc/audits")
@require_auth(is_api=True)
def pqc_audits_endpoint():
    grade = str(request.args.get("grade") or "").strip()
    kind = str(request.args.get("audit_kind") or "").strip()
    lim = int(request.args.get("limit", 150))
    return jsonify({"audits": pqc_engine.list_pqc_audits(ch_query, grade=grade, audit_kind=kind, limit=lim)})


@bp.route("/rastro-api/pqc/scan", methods=["POST"])
@require_auth(is_api=True)
def pqc_scan_endpoint():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    parsed = parse_payload(PqcScanRequest, body)
    target = parsed.target or "10.100.31.111"
    ports_raw = str(parsed.ports or "").strip()
    ports = [int(p.strip()) for p in ports_raw.split(",") if p.strip().isdigit()] if ports_raw else None
    if is_async_requested(body):
        try:
            job = nats_bus.publish_job("pqc_network_scan", {"target": target, "ports": ports}, actor=request.rastro_user, ch_insert_fn=ch_insert)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 503
        append_audit("pqc_audit", request.rastro_user, "pqc_engine", "network_pqc_audit_async", target=target, policy_decision="ALLOW_TIER0_READ")
        return jsonify({"ok": True, "queued": True, "job_id": job["job_id"], "job": job}), 202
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


@bp.route("/rastro-api/pqc/cbom")
@require_auth(is_api=True)
def pqc_cbom_export_endpoint():
    cbom = pqc_engine.export_cyclonedx_cbom(ch_query)
    append_audit("pqc_cbom_export", request.rastro_user, "human", "export_cyclonedx_cbom", target="cyclonedx-1.6", policy_decision="ALLOW")
    return Response(
        json.dumps(cbom, indent=2, ensure_ascii=False),
        mimetype="application/json",
        headers={"Content-Disposition": 'attachment; filename="rastrosoc-cbom-cyclonedx-1.6.json"'},
    )


