#!/usr/bin/env python3
"""RastroSOC Async Background Worker Daemon: pulls heavy tasks from NATS JetStream RASTRO_JOBS."""
import json
import os
import signal
import sys
import time
from datetime import datetime, timezone

if os.path.isdir("/opt/rastrosoc") and "/opt/rastrosoc" not in sys.path:
    sys.path.insert(0, "/opt/rastrosoc")

from api.deps import (  # noqa: E402
    _cache_invalidate,
    _collect_unified_report,
    append_audit,
    ch_insert,
    ch_query,
    dispatch_notifications,
    load_config,
)
import exposure_engine  # noqa: E402
import nats_bus  # noqa: E402
import pqc_engine  # noqa: E402
import rag_web_engine  # noqa: E402
import reporting_artifacts  # noqa: E402
import rtr_engine  # noqa: E402
import soc_workflows  # noqa: E402
from edr_ioa import _load_rust_agents_map  # noqa: E402

RUNNING = True


def _stop_handler(_signum, _frame):
    global RUNNING
    RUNNING = False


signal.signal(signal.SIGTERM, _stop_handler)
signal.signal(signal.SIGINT, _stop_handler)


def execute_job(job_msg: dict, attempt: int = 1) -> dict:
    """Execute one offloaded heavy task cleanly outside Gunicorn web workers."""
    t0 = time.time()
    job_id = str(job_msg.get("job_id") or "")
    job_type = str(job_msg.get("job_type") or "")
    actor = str(job_msg.get("actor") or "worker")
    payload = job_msg.get("payload") or {}
    cfg = load_config()

    nats_bus.update_job_status(job_id, "RUNNING", attempts=attempt, ch_insert_fn=ch_insert)

    try:
        if job_type == "exposure_network_scan":
            target = str(payload.get("target") or "").strip()
            raw_ports = payload.get("ports")
            ports = None
            if isinstance(raw_ports, str) and raw_ports.strip():
                ports = [int(p.strip()) for p in raw_ports.split(",") if p.strip().isdigit()]
            elif isinstance(raw_ports, list):
                ports = [int(p) for p in raw_ports if str(p).isdigit()]
            res = exposure_engine.run_network_exposure_probe(
                target, ports=ports, actor=actor, cfg=cfg,
                ch_query=ch_query, ch_insert=ch_insert, notify_fn=dispatch_notifications,
            )
            _cache_invalidate("exposure:")
            append_audit("exposure_probe", actor, "rastro_worker", "network_probe_async", target=target, policy_decision="ALLOW_TIER0_READ", details={"job_id": job_id, "findings": res.get("findings_total")})
        elif job_type == "exposure_agent_scan":
            req_aid = str(payload.get("agent_id") or "").strip()
            req_sid = str(payload.get("sensor_id") or "").strip()
            agents_map = _load_rust_agents_map()
            now_ts = time.time()
            targets = [
                (aid, info)
                for aid, info in agents_map.items()
                if (now_ts - float(info.get("last_seen_ts") or 0) <= 120)
                and (not req_aid or aid == req_aid)
                and (not req_sid or str(info.get("sensor_id") or "") == req_sid)
            ]
            if not targets:
                raise ValueError("No online Rust agent matched target")
            scan_results = []
            for aid, info in targets:
                r = rtr_engine._enqueue_and_wait_rust_agent(aid, "exposure-async", "exposure_scan", "/", timeout_sec=22.0)
                scan_results.append({
                    "agent_id": aid,
                    "sensor_id": info.get("sensor_id", aid),
                    "ok": bool(r and int(r.get("exit_code", 1)) == 0),
                    "duration_ms": (r or {}).get("duration_ms", 0),
                })
            _cache_invalidate("exposure:")
            res = {"ok": any(x["ok"] for x in scan_results), "scanned": len(scan_results), "results": scan_results}
        elif job_type == "pqc_network_scan":
            target = str(payload.get("target") or "10.100.31.111").strip()
            raw_ports = payload.get("ports")
            ports = None
            if isinstance(raw_ports, list):
                ports = [int(p) for p in raw_ports if str(p).strip().isdigit()]
            elif isinstance(raw_ports, str) and raw_ports.strip():
                ports = [int(p.strip()) for p in raw_ports.split(",") if p.strip().isdigit()]
            res = pqc_engine.run_network_pqc_audit(
                target, ports=ports, actor=actor,
                ch_query=ch_query, ch_insert=ch_insert, cfg=cfg, notify_fn=dispatch_notifications,
            )
            _cache_invalidate("exposure:")
            append_audit("pqc_audit", actor, "rastro_worker", "network_pqc_audit_async", target=target, policy_decision="ALLOW_TIER0_READ", details={"job_id": job_id, "items": res.get("pqc_items_audited")})
        elif job_type == "report_snapshot":
            soc_workflows.ensure_workflow_tables(ch_query)
            rtype = str(payload.get("report_type") or "unified").strip()
            cid = str(payload.get("case_id") or "").strip()
            days = max(1, min(90, int(payload.get("days") or 7)))
            tid = str(payload.get("tenant_id") or "rastro-hq").strip()
            snap = reporting_artifacts.create_report_snapshot(
                ch_query, ch_insert, cfg,
                report_type=rtype, case_id=cid, days=days, tenant_id=tid,
                actor=actor, unified_collector_fn=_collect_unified_report,
                case_ws_fn=soc_workflows.build_case_workspace,
            )
            append_audit("report_snapshot", actor, "rastro_worker", "generate_report_snapshot_async", target=snap["report_id"], policy_decision="ALLOW", details={"job_id": job_id})
            res = {"ok": True, "report_id": snap["report_id"], "title": snap.get("title")}
        elif job_type == "rag_ingest":
            doc = rag_web_engine.ingest_rag_document(
                ch_query, ch_insert,
                title=str(payload.get("title") or ""),
                content=str(payload.get("content") or ""),
                category=str(payload.get("category") or "sop_playbook"),
                domain_tags=list(payload.get("domain_tags") or ["siem"]),
                filename=str(payload.get("filename") or ""),
                source_type=str(payload.get("source_type") or "markdown"),
                tenant_id=str(payload.get("tenant_id") or "rastro-hq"),
                uploaded_by=actor,
            )
            append_audit("rag_kb", actor, "rastro_worker", "ingest_rag_doc_async", target=doc["doc_id"], policy_decision="ALLOW", details={"job_id": job_id})
            res = {"ok": True, "doc": doc}
        else:
            raise ValueError(f"Unsupported async job_type: {job_type}")

        dur_ms = int((time.time() - t0) * 1000)
        return nats_bus.update_job_status(
            job_id, "COMPLETED", result=res, duration_ms=dur_ms, attempts=attempt, ch_insert_fn=ch_insert
        ) or {"job_id": job_id, "status": "COMPLETED", "result": res}
    except Exception as exc:
        dur_ms = int((time.time() - t0) * 1000)
        nats_bus.update_job_status(
            job_id, "FAILED", error=str(exc), duration_ms=dur_ms, attempts=attempt, ch_insert_fn=ch_insert
        )
        raise


def main() -> int:
    print("[rastro-worker] Starting RastroSOC NATS JetStream Async Worker...", flush=True)
    backoff = 1
    while RUNNING:
        try:
            with nats_bus.NatsJsClient.connect(client_name="rastro-worker", timeout=4.0) as client:
                client.ensure_stream(nats_bus.STREAM_JOBS, ["rastro.jobs.>"], workqueue=True, max_bytes=256 * 1024 * 1024)
                client.ensure_stream(nats_bus.STREAM_DLQ, ["rastro.dlq.>"], workqueue=False, max_bytes=512 * 1024 * 1024)
                client.ensure_pull_consumer(nats_bus.STREAM_JOBS, nats_bus.CONSUMER_WORKER, max_deliver=4)
                backoff = 1
                print("[rastro-worker] Subscribed to RASTRO_JOBS / rastro_worker", flush=True)

                while RUNNING:
                    msgs = client.fetch_batch(nats_bus.STREAM_JOBS, nats_bus.CONSUMER_WORKER, batch=2, expires_ms=1500)
                    for subj, reply, raw in msgs:
                        try:
                            job_msg = json.loads(raw.decode("utf-8"))
                        except Exception as dec_err:
                            dlq_body = json.dumps({"ts_utc": datetime.now(timezone.utc).isoformat(), "orig_subject": subj, "reason": str(dec_err), "raw": raw[:2048].decode("utf-8", "replace")}).encode("utf-8")
                            client.publish_js("rastro.dlq.jobs", dlq_body)
                            client.term(reply)
                            continue

                        job_id = str(job_msg.get("job_id") or "")
                        cur = nats_bus.get_job(job_id) or {}
                        attempt = int(cur.get("attempts") or 0) + 1
                        try:
                            execute_job(job_msg, attempt=attempt)
                            client.ack(reply)
                        except ValueError as val_err:
                            dlq_body = json.dumps({"ts_utc": datetime.now(timezone.utc).isoformat(), "orig_subject": subj, "job_id": job_id, "reason": str(val_err), "payload": job_msg}).encode("utf-8")
                            client.publish_js("rastro.dlq.jobs", dlq_body)
                            client.term(reply)
                        except Exception as run_err:
                            if attempt >= 3:
                                dlq_body = json.dumps({"ts_utc": datetime.now(timezone.utc).isoformat(), "orig_subject": subj, "job_id": job_id, "reason": str(run_err), "payload": job_msg}).encode("utf-8")
                                client.publish_js("rastro.dlq.jobs", dlq_body)
                                client.term(reply)
                            else:
                                client.nak_with_delay(reply, delay_ms=min(5000, 500 * (2 ** attempt)))
        except Exception as conn_err:
            if not RUNNING:
                break
            print(f"[rastro-worker] NATS loop reconnect in {backoff}s: {conn_err}", flush=True)
            time.sleep(backoff)
            backoff = min(15, backoff * 2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
