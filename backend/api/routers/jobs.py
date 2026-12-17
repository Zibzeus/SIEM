#!/usr/bin/env python3
"""RastroSOC API Router: async background jobs via NATS JetStream."""
from flask import Blueprint, jsonify, request

import nats_bus
from api.deps import (
    append_audit,
    ch_insert,
    has_permission,
    load_config,
    require_auth,
    resolve_user_rbac,
)
from api.schemas import JobEnqueueRequest, parse_payload

bp = Blueprint("jobs", __name__)


@bp.route("/rastro-api/jobs")
@require_auth(is_api=True)
def list_jobs_endpoint():
    st = str(request.args.get("status") or "").strip()
    jt = str(request.args.get("job_type") or "").strip()
    lim = int(request.args.get("limit") or 50)
    return jsonify({
        "ok": True,
        "nats": nats_bus.nats_health(),
        "jobs": nats_bus.list_jobs(status=st, job_type=jt, limit=lim),
    })


@bp.route("/rastro-api/jobs/<job_id>")
@require_auth(is_api=True)
def get_job_endpoint(job_id):
    job = nats_bus.get_job(job_id)
    if not job:
        return jsonify({"ok": False, "error": "Job not found"}), 404
    return jsonify({"ok": True, "job": job})


@bp.route("/rastro-api/jobs/enqueue", methods=["POST"])
@require_auth(is_api=True)
def enqueue_job_endpoint():
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "write_case"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    parsed = parse_payload(JobEnqueueRequest, body)
    allowed = {"exposure_network_scan", "exposure_agent_scan", "pqc_network_scan", "report_snapshot", "rag_ingest"}
    if parsed.job_type not in allowed:
        return jsonify({"ok": False, "error": f"Unsupported job_type '{parsed.job_type}'"}), 400
    try:
        job = nats_bus.publish_job(parsed.job_type, parsed.payload, actor=request.rastro_user, ch_insert_fn=ch_insert)
        append_audit("async_job", request.rastro_user, "human", f"enqueue:{parsed.job_type}", target=job["job_id"], policy_decision="ALLOW")
        return jsonify({"ok": True, "queued": True, "job": job}), 202
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 503
