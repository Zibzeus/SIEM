#!/usr/bin/env python3
"""RastroSOC Lightweight SOAR Playbook Engine & Ticketing Integration."""
import json
import time
import uuid
from datetime import datetime, timedelta, timezone

import requests
import yaml

from correlation_engine import utc_str_to_wib
from soc_platform import upsert_case

DEFAULT_PLAYBOOKS = [
    {
        "id": "PB-KEV-HIGH-RISK",
        "name": "CISA KEV / Exposure Drift Auto-Triage & Case",
        "description": "Automatically opens an incident case, notifies SOC channels, files an external ticket, and queues HITL containment on critical KEV or exposure drift alerts.",
        "enabled": True,
        "trigger_sources": ["exposure_drift", "exposure"],
        "min_level": 10,
        "require_kev": False,
        "actions": ["open_case", "notify_channels", "create_ticket", "queue_hitl_containment"],
    },
    {
        "id": "PB-FIM-TAMPER",
        "name": "Critical File Integrity / Persistence Modification",
        "description": "Opens a case, collects live read-only process/socket triage via Rust RTR, and notifies SOC when critical OS files or persistence keys change.",
        "enabled": True,
        "trigger_sources": ["rastro_fim"],
        "min_level": 8,
        "require_kev": False,
        "actions": ["open_case", "rtr_triage_readonly", "notify_channels"],
    },
    {
        "id": "PB-K8S-PRIV-ESC",
        "name": "Kubernetes Privileged / RBAC Escalation Response",
        "description": "Opens an incident case, notifies SOC, and creates a ticket for Kubernetes privileged pods, cluster-admin bindings, or secret access anomalies.",
        "enabled": True,
        "trigger_sources": ["kubernetes"],
        "min_level": 10,
        "require_kev": False,
        "actions": ["open_case", "notify_channels", "create_ticket"],
    },
    {
        "id": "PB-SERVERLESS-ABUSE",
        "name": "Serverless Code Tamper / IMDS Access Response",
        "description": "Opens an incident case, notifies SOC, and creates a ticket on serverless function tampering or runtime IMDS/shell abuse.",
        "enabled": True,
        "trigger_sources": ["serverless"],
        "min_level": 10,
        "require_kev": False,
        "actions": ["open_case", "notify_channels", "create_ticket"],
    },
]

DEFAULT_TICKETING = {
    "enabled": False,
    "provider": "jira",
    "mode": "dry_run",
    "base_url": "",
    "project_key": "SEC",
    "username": "",
    "api_token": "",
}


def _utc_ms_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def parse_playbook_yaml(raw_yaml):
    obj = yaml.safe_load(raw_yaml or "")
    if not isinstance(obj, dict) or not obj.get("name"):
        raise ValueError("YAML must define at least a 'name' field")
    pb_id = str(obj.get("id") or "PB-" + uuid.uuid4().hex[:6].upper()).strip()
    actions = obj.get("actions") or ["open_case", "notify_channels"]
    if isinstance(actions, str):
        actions = [a.strip() for a in actions.split(",") if a.strip()]
    sources = obj.get("trigger_sources") or obj.get("sources") or []
    if isinstance(sources, str):
        sources = [s.strip() for s in sources.split(",") if s.strip()]
    return {
        "id": pb_id,
        "name": str(obj["name"]).strip(),
        "description": str(obj.get("description") or "").strip(),
        "enabled": bool(obj.get("enabled", True)),
        "trigger_sources": sources,
        "min_level": int(obj.get("min_level") or 8),
        "require_kev": bool(obj.get("require_kev", False)),
        "actions": actions,
    }


def dispatch_ticket(ticket_cfg, case_data):
    tcfg = ticket_cfg or DEFAULT_TICKETING
    provider = str(tcfg.get("provider") or "jira").lower()
    mode = str(tcfg.get("mode") or "dry_run").lower()
    base_url = str(tcfg.get("base_url") or "").strip().rstrip("/")
    proj = str(tcfg.get("project_key") or "SEC").strip()
    title = str(case_data.get("title") or "RastroSOC Security Incident")
    summary = str(case_data.get("summary") or title)

    if mode != "live" or not base_url or not tcfg.get("enabled"):
        fake_id = f"{proj}-{uuid.uuid4().hex[:4].upper()}"
        return {
            "ok": True,
            "mode": "dry_run",
            "provider": provider,
            "ticket_id": fake_id,
            "note": f"[dry_run] Simulated {provider} ticket {fake_id} for {title[:80]}",
        }

    headers = {"Content-Type": "application/json"}
    tok = str(tcfg.get("api_token") or "")
    user = str(tcfg.get("username") or "")
    try:
        if provider == "jira":
            payload = {
                "fields": {
                    "project": {"key": proj},
                    "summary": title[:200],
                    "description": summary[:2000],
                    "issuetype": {"name": "Task"},
                }
            }
            auth = (user, tok) if user and tok else None
            if not auth and tok:
                headers["Authorization"] = f"Bearer {tok}"
            r = requests.post(f"{base_url}/rest/api/2/issue", json=payload, headers=headers, auth=auth, timeout=10)
            return {"ok": r.status_code < 400, "provider": "jira", "status": r.status_code, "response": r.text[:200]}
        if provider == "servicenow":
            payload = {"short_description": title[:160], "description": summary[:2000], "urgency": "1"}
            auth = (user, tok) if user and tok else None
            r = requests.post(f"{base_url}/api/now/table/incident", json=payload, headers=headers, auth=auth, timeout=10)
            return {"ok": r.status_code < 400, "provider": "servicenow", "status": r.status_code, "response": r.text[:200]}
        if provider == "thehive":
            if tok:
                headers["Authorization"] = f"Bearer {tok}"
            payload = {"title": title[:200], "description": summary[:2000], "severity": 3, "tlp": 2}
            r = requests.post(f"{base_url}/api/case", json=payload, headers=headers, timeout=10)
            return {"ok": r.status_code < 400, "provider": "thehive", "status": r.status_code, "response": r.text[:200]}
        # generic webhook
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        r = requests.post(base_url, json={"title": title, "summary": summary, "case": case_data}, headers=headers, timeout=10)
        return {"ok": r.status_code < 400, "provider": "webhook", "status": r.status_code, "response": r.text[:200]}
    except Exception as e:
        return {"ok": False, "provider": provider, "error": str(e)[:200]}


def _playbook_matches(pb, event):
    if not pb.get("enabled", True):
        return False
    min_lvl = int(pb.get("min_level") or 0)
    ev_lvl = int(event.get("rule_level") or 0)
    if ev_lvl < min_lvl:
        return False
    srcs = [str(s).lower() for s in (pb.get("trigger_sources") or [])]
    ev_src = str(event.get("source") or "").lower()
    if srcs and ev_src not in srcs:
        return False
    if pb.get("require_kev") and not bool(event.get("is_kev")):
        return False
    return True


def evaluate_and_run_playbooks(
    event,
    cfg,
    ch_query,
    ch_insert,
    append_audit,
    rtr_fn=None,
    notify_fn=None,
    actor="soar-engine",
    force_pb_id="",
    dry_run=False,
):
    playbooks = list((cfg or {}).get("playbooks") or DEFAULT_PLAYBOOKS)
    matched = [pb for pb in playbooks if (pb.get("id") == force_pb_id if force_pb_id else _playbook_matches(pb, event))]
    runs = []
    ev_title = str(event.get("det_title") or event.get("rule_description") or event.get("title") or "SOAR Trigger Event")
    ev_src = str(event.get("source") or "siem")
    ev_ip = str(event.get("src_ip") or event.get("source_ip") or "-")
    ev_agent = str(event.get("agent_id") or event.get("sensor_id") or ev_ip)
    ev_lvl = int(event.get("rule_level") or 8)
    sev_str = "critical" if ev_lvl >= 12 else ("high" if ev_lvl >= 10 else ("medium" if ev_lvl >= 7 else "low"))

    for pb in matched:
        t0 = time.time()
        run_id = "run_" + uuid.uuid4().hex[:12]
        action_results = []
        case_obj = {
            "case_id": "CASE-" + uuid.uuid4().hex[:8].upper(),
            "title": f"[{pb['id']}] {ev_title[:140]}",
            "severity": sev_str,
            "sources": [ev_src],
            "entity_ip": ev_ip,
            "mitre_techniques": list(event.get("mitre_ids") or []),
            "summary": f"Triggered by playbook {pb['name']} on event {event.get('alert_id', '-')}: {ev_title}",
        }

        for act in (pb.get("actions") or []):
            if act == "open_case":
                if dry_run:
                    action_results.append({"action": act, "ok": True, "dry_run": True, "case_id": case_obj["case_id"]})
                else:
                    try:
                        upsert_case(ch_insert, case_obj)
                        action_results.append({"action": act, "ok": True, "case_id": case_obj["case_id"]})
                    except Exception as e:
                        action_results.append({"action": act, "ok": False, "error": str(e)[:160]})
            elif act == "rtr_triage_readonly":
                if dry_run or not rtr_fn:
                    action_results.append({"action": act, "ok": True, "dry_run": True, "commands": ["ps", "netstat"]})
                else:
                    try:
                        rtr_out = rtr_fn(ev_agent, ev_ip)
                        action_results.append({"action": act, "ok": True, "details": rtr_out})
                    except Exception as e:
                        action_results.append({"action": act, "ok": False, "error": str(e)[:160]})
            elif act == "notify_channels":
                if dry_run or not notify_fn:
                    action_results.append({"action": act, "ok": True, "dry_run": True, "message": ev_title[:120]})
                else:
                    try:
                        notify_fn(
                            {"rule_id": pb["id"], "rule_level": ev_lvl, "det_title": ev_title, "src_ip": ev_ip, "dst_ip": "RastroSOC"},
                            {"verdict": f"Playbook {pb['id']}", "confidence": 100, "summary": case_obj["summary"]},
                            cfg,
                        )
                        action_results.append({"action": act, "ok": True})
                    except Exception as e:
                        action_results.append({"action": act, "ok": False, "error": str(e)[:160]})
            elif act == "create_ticket":
                tcfg = (cfg or {}).get("ticketing") or DEFAULT_TICKETING
                if dry_run:
                    tcfg = dict(tcfg, mode="dry_run")
                tres = dispatch_ticket(tcfg, case_obj)
                action_results.append({"action": act, **tres})
            elif act == "queue_hitl_containment":
                app_id = "apr-" + uuid.uuid4().hex[:10]
                if dry_run:
                    action_results.append({"action": act, "ok": True, "dry_run": True, "approval_id": app_id})
                else:
                    now_dt = datetime.now(timezone.utc)
                    exp_dt = now_dt + timedelta(hours=4)
                    ch_insert("rastrosoc.approval_queue", [{
                        "id": app_id,
                        "created_at": now_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                        "expires_at": exp_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                        "alert_id": str(event.get("alert_id") or run_id),
                        "detection_id": pb["id"],
                        "title": f"[SOAR {pb['id']}] {ev_title[:120]}",
                        "src_ip": ev_ip,
                        "dst_ip": "10.100.31.111",
                        "action_tier": 2,
                        "action_type": "isolate_host" if ev_agent else "block_ip",
                        "target": ev_ip if ev_ip not in ("-", "") else ev_agent,
                        "proposed_params": json.dumps({"playbook": pb["id"], "run_id": run_id}),
                        "ai_verdict": "True Positive",
                        "ai_confidence": 92,
                        "ai_summary": case_obj["summary"],
                        "cited_evidence": f"playbook={pb['id']} alert={event.get('alert_id', '-')}",
                        "status": "PENDING",
                        "decided_by": "",
                        "decided_at": now_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                        "decision_note": "",
                        "human_verdict": "",
                        "execution_result": "",
                    }])
                    action_results.append({"action": act, "ok": True, "approval_id": app_id, "status": "PENDING"})

        dur_ms = int((time.time() - t0) * 1000)
        run_row = {
            "run_id": run_id,
            "ts": _utc_ms_now(),
            "playbook_id": pb["id"],
            "playbook_name": pb["name"],
            "trigger_source": ev_src,
            "trigger_ref": str(event.get("alert_id") or "-"),
            "status": "dry_run" if dry_run else "completed",
            "actions_executed": len(action_results),
            "results_json": json.dumps(action_results, ensure_ascii=False),
            "duration_ms": dur_ms,
            "actor": str(actor),
        }
        if ch_insert:
            ch_insert("rastrosoc.playbook_runs", [run_row])
        if append_audit:
            append_audit(
                "soar_playbook", str(actor), "playbooks_engine",
                f"run:{pb['id']}", target=run_row["trigger_ref"],
                policy_decision="DRY_RUN" if dry_run else "ALLOW",
                details={"run_id": run_id, "actions": len(action_results)},
            )
        runs.append(run_row)
    return runs


def list_playbook_runs(ch_query, limit=50):
    lim = max(1, min(200, int(limit or 50)))
    rows = ch_query(
        f"SELECT run_id, ts, playbook_id, playbook_name, trigger_source, trigger_ref, status, actions_executed, results_json, duration_ms, actor "
        f"FROM rastrosoc.playbook_runs ORDER BY ts DESC LIMIT {lim}"
    ).get("data") or []
    for r in rows:
        r["ts_wib"] = utc_str_to_wib(r.get("ts"))
        try:
            r["results"] = json.loads(r.get("results_json") or "[]")
        except Exception:
            r["results"] = []
    return rows
