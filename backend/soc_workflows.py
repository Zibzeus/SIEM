#!/usr/bin/env python3
"""Agentic SOC workflows: Mission Control, Dual-Mode Triage, 3-Column Forensic Case Workspace,
Standard & Deep Hunt, On-Demand Posture/PQC/Coverage Checks, Context Graph, and Replay."""
from collections import deque
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import statistics
import uuid

from correlation_engine import parse_utc_ts, utc_str_to_wib
from mitre_seams import resolve_time_interval

KILL_CHAIN_STAGES = [
    ("Recon", ("TA0043", "T1595", "T1592", "recon", "scan")),
    ("Exploit", ("TA0001", "TA0002", "T1190", "T1059", "exploit", "exec", "webshell")),
    ("Credential", ("TA0006", "T1110", "T1003", "T1555", "T1558", "credential", "lsass", "shadow", "brute")),
    ("Lateral", ("TA0008", "T1021", "T1570", "T1550", "lateral", "psexec", "winrm", "smb")),
    ("C2", ("TA0011", "T1071", "T1571", "T1572", "T1573", "T1568", "sec.c2", "beacon", "telegram")),
    ("Exfil", ("TA0010", "T1041", "T1048", "T1567", "exfil", "upload")),
    ("Impact", ("TA0040", "T1486", "T1490", "T1498", "ransom", "dos")),
]

MISSING_EVIDENCE_CHECKS = [
    ("ndr", "Full NDR wire / flow telemetry (ExtraHop PCAP or Suricata DNS/TLS metadata)"),
    ("endpoint", "EDR endpoint process tree & Linux auditd / Sysmon command-line events"),
    ("exposure", "Host CVE / KEV & CIS posture scan baseline"),
    ("identity", "Cloud / Identity sign-in & privilege audit events (Entra / Okta / PAM)"),
]


def _utc_ms_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _wib_now():
    return utc_str_to_wib(_utc_ms_now())


def ensure_workflow_tables(ch_query):
    """Idempotently create Agentic SOC workflow ClickHouse tables and columns."""
    ddls = [
        "ALTER TABLE rastrosoc.cases ADD COLUMN IF NOT EXISTS `brief_json` String DEFAULT ''",
        """
        CREATE TABLE IF NOT EXISTS rastrosoc.triage_state (
            `entity_key` String,
            `bucket` LowCardinality(String),
            `snooze_until` Nullable(DateTime64(3, 'UTC')),
            `case_id` String DEFAULT '',
            `updated_by` String DEFAULT 'admin',
            `note` String DEFAULT '',
            `updated_at` DateTime64(3, 'UTC') DEFAULT now64(3)
        ) ENGINE = ReplacingMergeTree(updated_at) ORDER BY (entity_key)
        """,
        """
        CREATE TABLE IF NOT EXISTS rastrosoc.deep_hunts (
            `hunt_id` String,
            `created_at` DateTime64(3, 'UTC') DEFAULT now64(3),
            `updated_at` DateTime64(3, 'UTC') DEFAULT now64(3),
            `title` String,
            `request_text` String,
            `time_range` LowCardinality(String) DEFAULT '7d',
            `max_rounds` UInt8 DEFAULT 3,
            `rounds_completed` UInt8 DEFAULT 0,
            `budget_usd` Float64 DEFAULT 1.0,
            `cost_usd` Float64 DEFAULT 0.0,
            `status` LowCardinality(String) DEFAULT 'completed',
            `queries_run` UInt16 DEFAULT 0,
            `queries_failed` UInt16 DEFAULT 0,
            `indicators_count` UInt16 DEFAULT 0,
            `payload_json` String CODEC(ZSTD(3)),
            `actor` String DEFAULT 'admin'
        ) ENGINE = ReplacingMergeTree(updated_at) ORDER BY (hunt_id)
        """,
        """
        CREATE TABLE IF NOT EXISTS rastrosoc.report_snapshots (
            `report_id` String,
            `created_at` DateTime64(3, 'UTC') DEFAULT now64(3),
            `title` String,
            `report_type` LowCardinality(String),
            `case_id` String DEFAULT '',
            `tenant_id` LowCardinality(String) DEFAULT 'rastro-hq',
            `days` UInt16 DEFAULT 7,
            `status` LowCardinality(String) DEFAULT 'ready',
            `source_checksum` String,
            `document_checksum` String,
            `author` String DEFAULT 'admin',
            `summary_json` String CODEC(ZSTD(3)),
            `html_content` String CODEC(ZSTD(6))
        ) ENGINE = ReplacingMergeTree(created_at) ORDER BY (report_id)
        """,
        """
        CREATE TABLE IF NOT EXISTS rastrosoc.slide_decks (
            `deck_id` String,
            `created_at` DateTime64(3, 'UTC') DEFAULT now64(3),
            `title` String,
            `audience` String DEFAULT 'Board & Executive Leadership',
            `case_ids_json` String DEFAULT '[]',
            `source_checksum` String,
            `slides_json` String CODEC(ZSTD(3)),
            `author` String DEFAULT 'admin'
        ) ENGINE = ReplacingMergeTree(created_at) ORDER BY (deck_id)
        """,
    ]
    for sql in ddls:
        try:
            ch_query(sql, fmt=None)
        except Exception:
            pass


def _safe_rows(ch_query, sql, params=None):
    try:
        return (ch_query(sql, params).get("data") or [])
    except Exception:
        return []


def _classify_kill_chain(titles, categories, mitres):
    hay = " ".join([*(titles or []), *(categories or []), *(mitres or [])]).lower()
    active = []
    for label, markers in KILL_CHAIN_STAGES:
        hit = any(m.lower() in hay for m in markers)
        active.append({"stage": label, "active": hit})
    return active


def _load_triage_state_map(ch_query):
    rows = _safe_rows(
        ch_query,
        "SELECT entity_key, bucket, if(isNull(snooze_until), '', toString(assumeNotNull(snooze_until))) AS snooze_until, "
        "case_id, updated_by, note, toString(updated_at) AS updated_at "
        "FROM rastrosoc.triage_state FINAL",
    )
    now_dt = datetime.now(timezone.utc)
    out = {}
    for r in rows:
        b = str(r.get("bucket") or "").lower()
        sn = parse_utc_ts(r.get("snooze_until")) if r.get("snooze_until") else None
        if b == "not_a_concern" and sn and sn <= now_dt:
            continue
        out[r["entity_key"]] = {
            "bucket": b,
            "snooze_until": r.get("snooze_until") or "",
            "snooze_until_wib": utc_str_to_wib(r.get("snooze_until")) if r.get("snooze_until") else "",
            "case_id": r.get("case_id") or "",
            "updated_by": r.get("updated_by") or "",
            "note": r.get("note") or "",
            "updated_at_wib": utc_str_to_wib(r.get("updated_at")),
        }
    return out


# ------------------------------------------------------------------ 1. Dual-Mode Triage (Device-Grouped & Single Queue)
def build_triage_devices(ch_query, cfg=None, bucket="", time_range="24h"):
    """Group live alerts by device/entity, highlight 'What is new', kill chain stage & bucket."""
    interval = resolve_time_interval(time_range) or "24 HOUR"
    rows = _safe_rows(
        ch_query,
        f"""
        SELECT
            coalesce(nullIf(src_ip, ''), nullIf(source_ip, ''), nullIf(agent_name, ''), 'unknown') AS entity_key,
            any(agent_name) AS hostname,
            count() AS sightings,
            max(rule_level) AS peak_level,
            max(det_risk_score) AS peak_risk,
            toString(min(a.ts)) AS first_seen,
            toString(max(a.ts)) AS last_seen,
            groupUniqArray(20)(if(det_title != '', det_title, rule_description)) AS titles,
            groupUniqArray(12)(lower(source)) AS sources,
            groupUniqArray(15)(det_category) AS categories,
            arrayDistinct(arrayFlatten(groupArray(mitre_ids))) AS mitres,
            groupUniqArray(15)(rule_id) AS rule_ids
        FROM rastrosoc.alerts AS a
        WHERE a.ts >= now('UTC') - INTERVAL {interval}
        GROUP BY entity_key
        HAVING entity_key != '' AND entity_key != 'unknown'
        ORDER BY peak_risk DESC, peak_level DESC, sightings DESC
        LIMIT 80
        """,
    )

    # Prior 7d -> 24h baseline per entity to accurately identify "What is new"
    prev_rows = _safe_rows(
        ch_query,
        """
        SELECT
            coalesce(nullIf(src_ip, ''), nullIf(source_ip, ''), nullIf(agent_name, ''), 'unknown') AS entity_key,
            groupUniqArray(60)(rule_id) AS prev_rules
        FROM rastrosoc.alerts AS a
        WHERE a.ts >= now('UTC') - INTERVAL 7 DAY AND a.ts < now('UTC') - INTERVAL 1 DAY
        GROUP BY entity_key
        """,
    )
    prev_by_ent = {r["entity_key"]: set(r.get("prev_rules") or []) for r in prev_rows}

    active_cases = _safe_rows(
        ch_query,
        "SELECT case_id, entity_ip, status FROM rastrosoc.cases FINAL WHERE status IN ('OPEN', 'INVESTIGATING', 'CONTAINED')",
    )
    case_by_ent = {}
    for c in active_cases:
        for part in str(c.get("entity_ip") or "").split("<->"):
            p = part.strip()
            if p:
                case_by_ent[p] = c["case_id"]

    state_map = _load_triage_state_map(ch_query)

    devices = []
    counts = {"recommended": 0, "needs_look": 0, "watching": 0, "not_a_concern": 0, "investigating": 0}
    for r in rows:
        ekey = str(r["entity_key"])
        lvl = int(r.get("peak_level") or 0)
        risk = int(r.get("peak_risk") or 0)
        sightings = int(r.get("sightings") or 0)
        titles = [str(t) for t in (r.get("titles") or []) if t]
        srcs = sorted({str(s) for s in (r.get("sources") or []) if s})
        cats = [str(c) for c in (r.get("categories") or []) if c]
        mitres = sorted({str(m) for m in (r.get("mitres") or []) if m})
        rids = [str(x) for x in (r.get("rule_ids") or []) if x]

        prev_rules = prev_by_ent.get(ekey, set())
        new_rules = [rid for rid in rids if rid not in prev_rules]

        st_rec = state_map.get(ekey) or {}
        if ekey in case_by_ent:
            eff_bucket = "investigating"
        elif st_rec.get("bucket") in counts:
            eff_bucket = st_rec["bucket"]
        elif risk >= 75 or lvl >= 11 or (len(srcs) >= 2 and lvl >= 8):
            eff_bucket = "recommended"
        else:
            eff_bucket = "needs_look"

        counts[eff_bucket] += 1
        if bucket and bucket != "all" and eff_bucket != bucket:
            continue

        what_is_new = (
            f"{len(new_rules)} newly seen rule ID(s) in current window ({', '.join(new_rules[:4])})"
            if new_rules
            else f"{titles[0][:90]}" if titles else "Recurring baseline activity"
        )
        kc = _classify_kill_chain(titles, cats, mitres)
        kc_hit_cnt = sum(1 for k in kc if k["active"])

        devices.append({
            "entity_key": ekey,
            "hostname": r.get("hostname") or ekey,
            "bucket": eff_bucket,
            "case_id": case_by_ent.get(ekey) or st_rec.get("case_id") or "",
            "sightings": sightings,
            "peak_level": lvl,
            "peak_risk": risk,
            "first_seen_wib": utc_str_to_wib(r.get("first_seen")),
            "last_seen_wib": utc_str_to_wib(r.get("last_seen")),
            "sources": srcs,
            "mitres": mitres[:10],
            "sample_titles": titles[:5],
            "new_rules": new_rules[:6],
            "what_is_new": what_is_new,
            "kill_chain": kc,
            "kill_chain_depth": kc_hit_cnt,
            "snooze_until_wib": st_rec.get("snooze_until_wib") or "",
            "note": st_rec.get("note") or "",
        })

    return {"range": time_range, "counts": counts, "devices": devices}


def build_triage_queue(ch_query, time_range="24h", limit=60):
    """Ranked single-detection queue with structured Why Surfaced / Scope / Entities card."""
    interval = resolve_time_interval(time_range) or "24 HOUR"
    lim = max(1, min(150, int(limit or 60)))
    rows = _safe_rows(
        ch_query,
        f"""
        SELECT
            alert_id, toString(a.ts) AS ts, source, source_ip, src_ip, dst_ip,
            agent_name, rule_id, rule_level, rule_description, det_title, det_category,
            det_risk_score, mitre_ids, proc_name, proc_cmd, ioa_id
        FROM rastrosoc.alerts AS a
        WHERE a.ts >= now('UTC') - INTERVAL {interval} AND rule_level >= 5
        ORDER BY det_risk_score DESC, rule_level DESC, a.ts DESC
        LIMIT {lim}
        """,
    )
    items = []
    for r in rows:
        lvl = int(r.get("rule_level") or 0)
        risk = int(r.get("det_risk_score") or 0)
        title = str(r.get("det_title") or r.get("rule_description") or f"Rule {r.get('rule_id')}")
        src_ip = r.get("src_ip") or r.get("source_ip") or r.get("agent_name") or "-"
        dst_ip = r.get("dst_ip") or "-"
        mids = r.get("mitre_ids") or []
        reasons = []
        if risk >= 70:
            reasons.append(f"NDR risk score {risk}/100")
        if lvl >= 10:
            reasons.append(f"Severity level {lvl}")
        if r.get("ioa_id"):
            reasons.append(f"Matched Behavioral {r['ioa_id']}")
        if mids:
            reasons.append(f"MITRE {', '.join(mids[:3])}")
        if not reasons:
            reasons.append(f"Rule {r.get('rule_id')} triggered telemetry")

        items.append({
            "alert_id": r["alert_id"],
            "ts_wib": utc_str_to_wib(r.get("ts")),
            "source": r.get("source") or "siem",
            "rule_id": r.get("rule_id") or "",
            "rule_level": lvl,
            "risk_score": risk,
            "title": title,
            "category": r.get("det_category") or "-",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "agent_name": r.get("agent_name") or "-",
            "mitre_ids": mids,
            "why_surfaced": " · ".join(reasons),
            "scope": f"Host {r.get('agent_name') or src_ip} ({r.get('source') or 'siem'})",
            "signals_behind_it": [
                x for x in [title, f"Proc: {r.get('proc_cmd')}" if r.get("proc_cmd") else "", f"Category: {r.get('det_category')}" if r.get("det_category") else ""] if x
            ],
            "entities_involved": [x for x in {src_ip, dst_ip, r.get("agent_name")} if x and x != "-"],
        })
    return {"range": time_range, "items": items}


def apply_triage_action(ch_query, ch_insert, entity_key, action, actor="admin", note="", days=30, create_case_fn=None):
    """Persist analyst triage action (investigate | watch | not_a_concern | recommended | needs_look)."""
    ekey = str(entity_key or "").strip()
    act = str(action or "").strip().lower()
    if not ekey or act not in ("investigate", "watch", "not_a_concern", "recommended", "needs_look"):
        raise ValueError("Valid entity_key and triage action are required")

    now_dt = datetime.now(timezone.utc)
    now_s = now_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    bucket_map = {
        "investigate": "investigating",
        "watch": "watching",
        "not_a_concern": "not_a_concern",
        "recommended": "recommended",
        "needs_look": "needs_look",
    }
    bucket = bucket_map[act]
    snooze_until = (now_dt + timedelta(days=max(1, int(days or 30)))).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if act == "not_a_concern" else None

    case_id = ""
    if act == "investigate" and create_case_fn:
        al_rows = _safe_rows(
            ch_query,
            """
            SELECT alert_id, toString(ts) AS ts, source, rule_id, rule_level, rule_description, det_title, det_risk_score, src_ip, mitre_ids
            FROM rastrosoc.alerts
            WHERE src_ip = {k:String} OR source_ip = {k:String} OR agent_name = {k:String}
            ORDER BY ts DESC LIMIT 20
            """,
            {"k": ekey},
        )
        max_lvl = max([int(a.get("rule_level") or 0) for a in al_rows] or [8])
        sev = "critical" if max_lvl >= 12 else ("high" if max_lvl >= 8 else "medium")
        evidence = [{
            "alert_id": a["alert_id"],
            "ts": a.get("ts") or "",
            "ts_wib": utc_str_to_wib(a.get("ts")),
            "source": a.get("source") or "siem",
            "rule_level": int(a.get("rule_level") or 0),
            "title": a.get("det_title") or a.get("rule_description") or a["alert_id"],
            "entity_ip": ekey,
            "mitre_ids": a.get("mitre_ids") or [],
            "rule_id": a.get("rule_id") or "",
            "origin": "triage_escalation",
        } for a in al_rows]
        case_obj = create_case_fn(ekey, sev, evidence, actor)
        case_id = (case_obj or {}).get("case_id") or ""

    ch_insert("rastrosoc.triage_state", [{
        "entity_key": ekey,
        "bucket": bucket,
        "snooze_until": snooze_until,
        "case_id": case_id,
        "updated_by": str(actor),
        "note": str(note or f"Triage action: {act}"),
        "updated_at": now_s,
    }])
    return {"ok": True, "entity_key": ekey, "bucket": bucket, "case_id": case_id, "snooze_until_wib": utc_str_to_wib(snooze_until) if snooze_until else ""}


# ------------------------------------------------------------------ 2. Mission Control
def build_mission_control(ch_query, cfg, list_edr_agents_fn, tenant_id="rastro-hq"):
    """Build operational Mission Control view backed exclusively by live ClickHouse & sensor state."""
    from soc_platform import list_cases  # local import avoids cycles

    waiting_rows = _safe_rows(
        ch_query,
        "SELECT id, toString(created_at) AS created_at, toString(expires_at) AS expires_at, action_tier, action_type, target, title, ai_verdict, ai_confidence "
        "FROM rastrosoc.approval_queue FINAL WHERE status = 'PENDING' AND expires_at > now('UTC') ORDER BY created_at DESC LIMIT 20",
    )
    for w in waiting_rows:
        w["created_at_wib"] = utc_str_to_wib(w.get("created_at"))
        w["expires_at_wib"] = utc_str_to_wib(w.get("expires_at"))

    cases_data = list_cases(ch_query, tenant_id=tenant_id if tenant_id != "rastro-hq" else None)
    all_cases = cases_data.get("cases") or []
    running_cases = [c for c in all_cases if c.get("status") in ("OPEN", "INVESTIGATING", "CONTAINED")][:15]
    ended_cases = [c for c in all_cases if c.get("status") in ("RESOLVED", "CLOSED")][:12]

    triage_rec = build_triage_devices(ch_query, cfg, bucket="recommended", time_range="24h")
    recommended = triage_rec.get("devices") or []

    # Recent Verdicts from ai_advisories + resolved eval_shadow
    adv_rows = _safe_rows(
        ch_query,
        "SELECT alert_id, toString(ts) AS ts, title, src_ip, verdict, confidence, model_used, status "
        "FROM rastrosoc.ai_advisories ORDER BY ts DESC LIMIT 12",
    )
    recent_verdicts = []
    for a in adv_rows:
        raw_v = str(a.get("verdict") or "Suspicious")
        mapped = (
            "Malicious" if raw_v == "True Positive" else
            ("Benign" if raw_v in ("Likely Benign", "Benign", "False Positive") else "Confirmed problem")
        )
        recent_verdicts.append({
            "alert_id": a.get("alert_id") or "",
            "ts_wib": utc_str_to_wib(a.get("ts")),
            "title": a.get("title") or a.get("alert_id") or "-",
            "entity_ip": a.get("src_ip") or "-",
            "verdict_label": mapped,
            "raw_verdict": raw_v,
            "confidence": int(a.get("confidence") or 0),
            "model_used": a.get("model_used") or "-",
        })

    # Runs That Stopped With an Error (failed RTR / SOAR playbook runs / audit denials)
    failed_rtr = _safe_rows(
        ch_query,
        "SELECT cmd_id AS run_id, toString(ts) AS ts, sensor_name AS target, command AS detail, exit_code, stderr AS error_msg "
        "FROM rastrosoc.rtr_commands WHERE exit_code != 0 ORDER BY ts DESC LIMIT 8",
    )
    failed_pb = _safe_rows(
        ch_query,
        "SELECT run_id, toString(ts) AS ts, playbook_id AS target, status AS detail, results_json AS error_msg "
        "FROM rastrosoc.playbook_runs WHERE lower(status) NOT IN ('completed', 'ok', 'success') ORDER BY ts DESC LIMIT 8",
    )
    failed_runs = []
    for r in failed_rtr:
        failed_runs.append({
            "kind": "RTR Command",
            "run_id": r["run_id"],
            "ts_wib": utc_str_to_wib(r.get("ts")),
            "target": r.get("target") or "-",
            "detail": str(r.get("detail") or "")[:90],
            "error": f"exit={r.get('exit_code')} {str(r.get('error_msg') or '')[:100]}",
        })
    for p in failed_pb:
        failed_runs.append({
            "kind": "SOAR Playbook",
            "run_id": p["run_id"],
            "ts_wib": utc_str_to_wib(p.get("ts")),
            "target": p.get("target") or "-",
            "detail": str(p.get("detail") or ""),
            "error": str(p.get("error_msg") or "")[:100],
        })

    # Right Rail: Agents, Connections, Estate, Today Stats
    fleet = list_edr_agents_fn(cfg)
    sensors = fleet.get("sensors") or []
    seams = [s for s in (cfg.get("seams") or []) if s.get("enabled")]
    mcp_remote = [m for m in (cfg.get("mcp_servers") or []) if m.get("enabled")]
    conns = [c for c in (cfg.get("response_connectors") or []) if c.get("enabled")]

    today_alerts = (_safe_rows(
        ch_query,
        "SELECT count() AS total, countIf(rule_level >= 12) AS crit, countIf(rule_level >= 8 AND rule_level < 12) AS high, "
        "countIf(lower(source) IN ('ndr', 'extrahop')) AS ndr FROM rastrosoc.alerts WHERE ts >= now('UTC') - INTERVAL 24 HOUR",
    ) or [{}])[0]
    today_fin = (_safe_rows(
        ch_query,
        "SELECT count() AS calls, coalesce(sum(total_tokens), 0) AS tokens, coalesce(sum(estimated_cost_usd), 0.0) AS cost "
        "FROM rastrosoc.token_usage WHERE ts >= toStartOfDay(now('UTC'))",
    ) or [{}])[0]
    exp_tot = (_safe_rows(ch_query, "SELECT count() AS assets FROM rastrosoc.exposure_assets FINAL") or [{}])[0]

    mttas = [c["mtta_minutes"] for c in all_cases if c.get("mtta_minutes") is not None]
    median_to_verdict = round(statistics.median(mttas), 1) if mttas else None

    return {
        "generated_wib": _wib_now(),
        "triage_notice": (
            f"{len(recommended)} device(s) recommended by Triage — nothing starts until you approve."
            if recommended else ""
        ),
        "counts": {
            "waiting_for_you": len(waiting_rows),
            "running": len(running_cases),
            "recommended": len(recommended),
            "triage_buckets": triage_rec.get("counts") or {},
        },
        "waiting_for_you": waiting_rows,
        "running_cases": running_cases,
        "recommended_by_triage": recommended[:12],
        "recent_verdicts": recent_verdicts,
        "recently_ended_cases": ended_cases,
        "failed_runs": failed_runs[:10],
        "right_rail": {
            "agents": {
                "total": len(sensors),
                "active": sum(1 for s in sensors if str(s.get("status", "")).lower() == "active"),
                "disconnected": sum(1 for s in sensors if str(s.get("status", "")).lower() != "active"),
                "custom_ai_agents": len(cfg.get("agents") or []),
            },
            "connections": {
                "seams_enabled": len(seams),
                "remote_mcp_enabled": len(mcp_remote),
                "containment_enabled": len(conns),
                "native_mcp_domains": 5,
            },
            "estate": {
                "exposure_assets": int(exp_tot.get("assets") or 0),
                "alerts_24h": int(today_alerts.get("total") or 0),
                "crit_high_24h": int(today_alerts.get("crit") or 0) + int(today_alerts.get("high") or 0),
                "ndr_24h": int(today_alerts.get("ndr") or 0),
            },
            "today_stats": {
                "timezone": "Asia/Jakarta (UTC+7 / WIB)",
                "now_wib": _wib_now(),
                "model_cost_usd": round(float(today_fin.get("cost") or 0.0), 6),
                "tokens_today": int(today_fin.get("tokens") or 0),
                "llm_calls_today": int(today_fin.get("calls") or 0),
                "median_to_verdict_min": median_to_verdict,
            },
        },
    }


# ------------------------------------------------------------------ 3. 3-Column Forensic Case Workspace
def _compute_case_epistemic_brief(case_obj, related_approvals, related_advs, entity_ports, ch_query):
    """Build or merge structured forensic brief directly grounded in ClickHouse evidence."""
    stored = dict(case_obj.get("brief") or {})
    ev = case_obj.get("evidence") or []
    sources = {str(s).lower() for s in (case_obj.get("sources") or []) if s}
    for e in ev:
        if e.get("source"):
            sources.add(str(e["source"]).lower())

    supporting = sum(1 for e in ev if int(e.get("rule_level") or 0) >= 8)
    contradicting = sum(1 for e in ev if int(e.get("rule_level") or 0) <= 4)
    adv_tp = sum(1 for a in related_advs if str(a.get("verdict") or "") == "True Positive")
    adv_fp = sum(1 for a in related_advs if str(a.get("verdict") or "") in ("Likely Benign", "False Positive"))
    supporting += adv_tp
    contradicting += adv_fp

    total_signals = supporting + contradicting
    base_conf = int(round((supporting / max(1, total_signals)) * 85 + min(15, len(ev) * 2))) if ev else 0
    if contradicting > 0:
        base_conf = max(15, base_conf - min(25, contradicting * 8))

    default_verdict = (
        related_advs[0]["verdict"] if related_advs else
        ("Malicious" if case_obj.get("severity") == "critical" and supporting > 0 else ("Pending Verification" if ev else "Unverified"))
    )

    # Lifecycle stage
    st = str(case_obj.get("status") or "OPEN").upper()
    if st in ("RESOLVED", "CLOSED", "CONTAINED") or (stored.get("verdict") and stored.get("verdict") != "Unverified"):
        stage = "Verdict"
    elif st == "INVESTIGATING" or len(ev) > 0:
        stage = "Investigating"
    else:
        stage = "Planned"

    # Method steps grounded from actual case evidence
    sorted_ev = sorted(ev, key=lambda x: str(x.get("ts") or ""))
    first_ev = sorted_ev[0] if sorted_ev else {}
    last_ev = sorted_ev[-1] if sorted_ev else {}
    method_steps = stored.get("method_steps") or {
        "initial_access": f"{first_ev.get('title', 'No initial event attached')} ({first_ev.get('ts_wib', '-')})" if first_ev else "Not recorded in attached evidence",
        "scope": f"{len(ev)} evidence event(s) across {', '.join(sorted(sources)) or 'no sources'} touching {case_obj.get('entity_ip') or 'unknown entity'}",
        "attribution": f"Techniques: {', '.join(case_obj.get('mitre_techniques') or []) or 'None mapped yet'}",
        "impact": f"Peak severity {str(case_obj.get('severity') or 'high').upper()}; SLA target {case_obj.get('sla_minutes', 60)}m ({case_obj.get('sla_status', 'ON_TRACK')})",
        "peer_identity": case_obj.get("entity_ip") or "No peer/host IP attached",
        "what_changed_before": f"Exposed ports/services observed: {len(entity_ports)}" if entity_ports else "Not recorded — check Exposure drift & FIM logs",
    }

    # What would settle it (honest gap list)
    would_settle = []
    has_ndr = any(k in srcs_str for srcs_str in sources for k in ("ndr", "extrahop"))
    has_edr = any(k in srcs_str for srcs_str in sources for k in ("endpoint", "edr", "rastro_fim", "wazuh"))
    if not has_ndr:
        would_settle.append("Missing NDR / Wire flow telemetry for entity lateral & C2 verification")
    if not has_edr:
        would_settle.append("Missing EDR process command-line / kernel syscall trace (execve/Sysmon)")
    if not entity_ports:
        would_settle.append("Missing recent Exposure / CIS posture snapshot for affected host")
    if not related_approvals and case_obj.get("severity") in ("critical", "high"):
        would_settle.append("No HITL containment decision recorded yet for high-severity target")

    # Hypotheses
    default_hyps = stored.get("hypotheses") or [
        {
            "title": "Confirmed multi-signal security incident on target entity" if supporting >= 2 else "Suspicious single-source trigger requiring cross-verification",
            "status": "Confirmed" if supporting >= 2 else "Investigating",
            "evidence": f"{supporting} supporting signal(s), {contradicting} benign/contradicting signal(s)",
            "falsification": "Ruled out if activity matches authorized scanner/admin window and zero lateral/C2 follow-on occurs.",
        },
        {
            "title": "Benign scanner / baseline service noise",
            "status": "Ruled out" if (supporting >= 2 and contradicting == 0) else "Open",
            "evidence": f"{contradicting} low-level signal(s) attached",
            "falsification": "Confirmed if asset owner validates scheduled job.",
        },
    ]

    # Claims verification
    default_claims = stored.get("claim_verification") or [
        {
            "claim": f"Activity observed on {e.get('entity_ip') or case_obj.get('entity_ip') or 'host'}: {str(e.get('title') or '')[:90]}",
            "verified": bool(e.get("alert_id") or e.get("ts")),
            "source_ref": f"{e.get('source', 'siem')} · {e.get('alert_id') or e.get('ts_wib', '-')}",
        }
        for e in sorted_ev[:8]
    ]

    # Next steps (wired to HITL)
    ent_ip = str(case_obj.get("entity_ip") or "").split("<->")[0].strip()
    default_next_steps = stored.get("next_steps") or (
        [
            {"tag": "CONTAIN", "title": f"Propose host containment or IP block on {ent_ip}", "owner": case_obj.get("assignee") or "admin", "target": ent_ip, "action_type": "block_ip"},
            {"tag": "REMEDIATE", "title": f"Run RTR live inspection (ps/netstat) or patch checks on {ent_ip}", "owner": case_obj.get("assignee") or "admin", "target": ent_ip, "action_type": "isolate_host"},
        ]
        if ent_ip else []
    )

    # Multi-agent status ("Ran" vs "Didn't run" honesty)
    agents_on_case = [
        {"role": "Lead Agent", "status": "Ran" if (case_obj.get("ai_report_md") or stored.get("verdict")) else "Didn't run", "detail": "Case synthesis & narrative"},
        {"role": "Detection Triage", "status": "Ran" if related_advs else ("Ran (Attached)" if ev else "Didn't run"), "detail": f"{len(related_advs)} AI advisory, {len(ev)} evidence row(s)"},
        {"role": "EDR Analyst", "status": "Ran" if has_edr else "Didn't run", "detail": "Process/kernel telemetry attached" if has_edr else "No EDR evidence attached"},
        {"role": "NDR / Wire Analyst", "status": "Ran" if has_ndr else "Didn't run", "detail": "ExtraHop/wire detections attached" if has_ndr else "No NDR detections attached"},
        {"role": "Posture / Exposure", "status": "Ran" if entity_ports else "Didn't run", "detail": f"{len(entity_ports)} host asset record(s)" if entity_ports else "No host exposure scan match"},
    ]

    return {
        "stage": stage,
        "verdict": stored.get("verdict") or default_verdict,
        "confidence_pct": int(stored.get("confidence_pct") if stored.get("confidence_pct") is not None else base_conf),
        "supporting_count": int(stored.get("supporting_count") if stored.get("supporting_count") is not None else supporting),
        "contradicting_count": int(stored.get("contradicting_count") if stored.get("contradicting_count") is not None else contradicting),
        "next_steps": default_next_steps,
        "measured_telemetry": {
            "attached_events": len(ev),
            "peak_level": max([int(e.get("rule_level") or 0) for e in ev] or [0]),
            "unique_sources": len(sources),
            "mitre_techniques": len(case_obj.get("mitre_techniques") or []),
            "open_ports_observed": sum(int(p.get("open_ports_count") or 0) for p in entity_ports),
            "last_event_wib": last_ev.get("ts_wib") or "-",
        },
        "hypotheses": default_hyps,
        "claim_verification": default_claims,
        "method_steps": method_steps,
        "agents_on_case": agents_on_case,
        "would_settle_it": would_settle,
        "transcript": list(stored.get("transcript") or []),
    }


def build_case_workspace(ch_query, cfg, case_id):
    """Assemble full 3-column forensic Investigation Workspace from real ClickHouse records."""
    from soc_platform import get_case

    c = get_case(ch_query, case_id)
    if not c:
        return None

    ips = [p.strip() for p in str(c.get("entity_ip") or "").split("<->") if p.strip()]
    alert_ids = [str(e.get("alert_id") or "").strip() for e in (c.get("evidence") or []) if e.get("alert_id")]

    related_approvals = []
    if ips or alert_ids:
        conds = []
        if ips:
            ip_list = ",".join("'" + x.replace("'", "") + "'" for x in ips[:4])
            conds.append(f"src_ip IN ({ip_list}) OR target IN ({ip_list})")
        if alert_ids:
            aid_list = ",".join("'" + x.replace("'", "") + "'" for x in alert_ids[:20])
            conds.append(f"alert_id IN ({aid_list})")
        related_approvals = _safe_rows(
            ch_query,
            f"SELECT id, toString(created_at) AS created_at, action_tier, action_type, target, status, decided_by, human_verdict, execution_result "
            f"FROM rastrosoc.approval_queue FINAL WHERE ({' OR '.join(conds)}) ORDER BY created_at DESC LIMIT 20",
        )
        for a in related_approvals:
            a["created_at_wib"] = utc_str_to_wib(a.get("created_at"))

    related_advs = []
    if alert_ids:
        aid_list = ",".join("'" + x.replace("'", "") + "'" for x in alert_ids[:20])
        related_advs = _safe_rows(
            ch_query,
            f"SELECT alert_id, verdict, confidence, summary, model_used, toString(ts) AS ts FROM rastrosoc.ai_advisories WHERE alert_id IN ({aid_list}) ORDER BY ts DESC LIMIT 15",
        )

    entity_ports = []
    if ips:
        ip_list = ",".join("'" + x.replace("'", "") + "'" for x in ips[:4])
        entity_ports = _safe_rows(
            ch_query,
            f"SELECT asset_id, hostname, ip, open_ports_count, posture_score, exposure_score, kev_count FROM rastrosoc.exposure_assets FINAL WHERE ip IN ({ip_list}) OR hostname IN ({ip_list}) LIMIT 10",
        )

    brief = _compute_case_epistemic_brief(c, related_approvals, related_advs, entity_ports, ch_query)

    # Cost rows linked to case/alerts
    cost_rows = _safe_rows(
        ch_query,
        "SELECT agent_name, model, total_tokens, estimated_cost_usd, latency_ms, toString(ts) AS ts "
        "FROM rastrosoc.token_usage WHERE alert_id = {cid:String} ORDER BY ts DESC LIMIT 30",
        {"cid": case_id},
    )
    if not cost_rows and alert_ids:
        aid_list = ",".join("'" + x.replace("'", "") + "'" for x in alert_ids[:15])
        cost_rows = _safe_rows(
            ch_query,
            f"SELECT agent_name, model, total_tokens, estimated_cost_usd, latency_ms, toString(ts) AS ts "
            f"FROM rastrosoc.token_usage WHERE alert_id IN ({aid_list}) ORDER BY ts DESC LIMIT 30",
        )
    for cr in cost_rows:
        cr["ts_wib"] = utc_str_to_wib(cr.get("ts"))

    # Activity feed combining notes + approvals + evidence + audit
    audit_rows = _safe_rows(
        ch_query,
        "SELECT toString(ts) AS ts, event_type, actor, agent_name, action, target, policy_decision "
        "FROM rastrosoc.audit_ledger WHERE target = {cid:String} ORDER BY seq DESC LIMIT 25",
        {"cid": case_id},
    )
    activity = []
    for n in (c.get("notes") or []):
        activity.append({"ts_wib": n.get("ts_wib") or "-", "kind": "Note", "actor": n.get("author") or "analyst", "detail": n.get("note") or ""})
    for ap in related_approvals:
        activity.append({"ts_wib": ap.get("created_at_wib") or "-", "kind": f"HITL ({ap['status']})", "actor": ap.get("decided_by") or "pending", "detail": f"{ap['action_type']} -> {ap['target']}"})
    for au in audit_rows:
        activity.append({"ts_wib": utc_str_to_wib(au.get("ts")), "kind": au.get("event_type") or "Audit", "actor": au.get("actor") or "-", "detail": f"{au.get('action')} ({au.get('policy_decision')})"})
    activity.sort(key=lambda x: str(x.get("ts_wib") or ""), reverse=True)

    # Hourly histogram buckets from case evidence
    hist_buckets = {}
    for e in (c.get("evidence") or []):
        lbl = str(e.get("ts_wib") or "")[:13] or "unknown"
        hist_buckets[lbl] = hist_buckets.get(lbl, 0) + 1
    timeline_chart = [{"bucket": k, "count": hist_buckets[k]} for k in sorted(hist_buckets.keys())]

    return {
        "case": c,
        "brief": brief,
        "approvals": related_approvals,
        "advisories": related_advs,
        "assets": entity_ports,
        "activity": activity,
        "cost": {
            "total_usd": round(sum(float(x.get("estimated_cost_usd") or 0.0) for x in cost_rows), 6),
            "total_tokens": sum(int(x.get("total_tokens") or 0) for x in cost_rows),
            "calls": cost_rows,
        },
        "timeline_chart": timeline_chart,
        "checksum": hashlib.sha256(json.dumps({"case_id": c["case_id"], "updated_at": c["updated_at"], "evidence": c["evidence"], "status": c["status"], "verdict": brief["verdict"]}, sort_keys=True, ensure_ascii=False).encode()).hexdigest(),
    }


def save_case_brief(ch_query, ch_insert, case_id, brief_patch, actor="admin"):
    from soc_platform import get_case, upsert_case

    c = get_case(ch_query, case_id)
    if not c:
        return None
    merged = dict(c.get("brief") or {})
    for k, v in (brief_patch or {}).items():
        if v is not None:
            merged[k] = v
    c["brief"] = merged
    c["notes"] = list(c.get("notes") or []) + [{"ts_wib": _wib_now(), "author": actor, "note": f"Updated forensic brief ({', '.join((brief_patch or {}).keys())})"}]
    upsert_case(ch_insert, c)
    return merged


def ask_case_agent(ch_query, ch_insert, cfg, case_id, question, call_llm_fn=None, actor="admin"):
    """Answer analyst question strictly grounded in the active Investigation's ClickHouse context & append to Transcript."""
    ws = build_case_workspace(ch_query, cfg, case_id)
    if not ws:
        return None
    q = str(question or "").strip()
    if not q:
        raise ValueError("question is required")

    c = ws["case"]
    brief = ws["brief"]
    ai_cfg = (cfg or {}).get("ai") or {}
    model_used = "deterministic-grounding"
    usage = {"total_tokens": 0, "cost_usd": 0.0}

    if call_llm_fn and ai_cfg.get("enabled"):
        ctx_blob = json.dumps({
            "case_id": c["case_id"],
            "title": c["title"],
            "entity_ip": c["entity_ip"],
            "verdict": brief["verdict"],
            "confidence_pct": brief["confidence_pct"],
            "evidence": (c.get("evidence") or [])[:15],
            "would_settle_it": brief["would_settle_it"],
        }, ensure_ascii=False)[:4200]
        reply, _lat, model_used, usage = call_llm_fn(
            "investigation",
            f"case_{c['case_id']}",
            [
                {"role": "system", "content": "You are Rastro Forensic Lead Agent. Answer ONLY from attached case evidence and ClickHouse facts. State clearly if something is Not recorded."},
                {"role": "user", "content": f"Case Context:\n{ctx_blob}\n\nAnalyst Question: {q}"},
            ],
            cfg,
            json_mode=False,
            alert_id=c["case_id"],
            actor=actor,
        )
    else:
        reply = (
            f"Grounded case summary for {c['case_id']} ({c['title']}):\n"
            f"- Verdict: {brief['verdict']} ({brief['confidence_pct']}% confidence; {brief['supporting_count']} supporting, {brief['contradicting_count']} contradicting).\n"
            f"- Attached detections: {len(c.get('evidence') or [])} across sources {', '.join(c.get('sources') or ['none'])}.\n"
            f"- Gaps (Would Settle It): {'; '.join(brief['would_settle_it']) or 'None identified'}."
        )

    now_wib = _wib_now()
    tr = list(brief.get("transcript") or [])
    tr.append({"ts_wib": now_wib, "role": "analyst", "author": actor, "text": q})
    tr.append({"ts_wib": now_wib, "role": "agent", "author": model_used, "text": reply, "usage": usage})
    save_case_brief(ch_query, ch_insert, case_id, {"transcript": tr[-40:]}, actor=actor)
    return {"ok": True, "reply": reply, "model": model_used, "usage": usage, "transcript": tr[-40:]}


# ------------------------------------------------------------------ 4. Standard Hunt, Deep Hunt & Metric Comparison
def run_standard_hunt(ch_query, hunt_type="indicators", query="", time_range="24h"):
    """On-demand ClickHouse hunts with explicit 'What this checks / What it cannot see' disclosure."""
    ht = str(hunt_type or "indicators").strip().lower()
    interval = resolve_time_interval(time_range) or "24 HOUR"
    q_trim = str(query or "").strip()

    disclosures = {
        "indicators": (
            ["Scans ClickHouse alerts for high-severity IOC/IOA triggers, MITRE IDs, and command lines across EDR/NDR/Cloud"],
            ["Does not perform full packet payload PCAP inspection beyond logged metadata", "Cannot inspect un-instrumented hosts without an enrolled agent or NDR mirror"],
        ),
        "attack_map": (
            ["Aggregates multi-stage entity activity across MITRE ATT&CK tactics and techniques observed in telemetry"],
            ["Only maps rules with MITRE tags; custom rules without MITRE annotations appear as untagged telemetry"],
        ),
        "shadow_ai": (
            ["Searches DNS/HTTP logs, URLs, and process command lines for unapproved LLM API endpoints (OpenAI, Anthropic, HuggingFace, DeepSeek, Ollama, OpenRouter)"],
            ["TLS SNI visibility depends on ExtraHop/NDR HTTP/TLS telemetry; split-tunnel traffic outside sensors is not visible"],
        ),
        "new_rare_connections": (
            ["Compares dst_ip / domain / source tuples seen in the active window against the previous 14-day baseline"],
            ["Ephemeral cloud CDN IP rotations inside AWS/Cloudflare can appear as newly observed destinations"],
        ),
        "top_10": (
            ["Ranks top-10 targeted hosts, offending IPs, rules, and high-risk executions by event frequency and risk score"],
            ["Volume does not always equal impact; low-volume targeted exploits should also be checked in Indicators"],
        ),
    }
    checks, blind = disclosures.get(ht, disclosures["indicators"])

    rows = []
    if ht == "shadow_ai":
        rows = _safe_rows(
            ch_query,
            f"""
            SELECT toString(a.ts) AS ts, alert_id, source, src_ip, dst_ip, agent_name, rule_level,
                   if(det_title != '', det_title, rule_description) AS title, proc_cmd
            FROM rastrosoc.alerts AS a
            WHERE a.ts >= now('UTC') - INTERVAL {interval}
              AND match(concat(full_log, ' ', det_title, ' ', proc_cmd), '(?i)(openai|anthropic|claude|deepseek|huggingface|openrouter|groq|mistral|ollama|chatgpt|gemini)')
            ORDER BY a.ts DESC LIMIT 60
            """,
        )
    elif ht == "new_rare_connections":
        rows = _safe_rows(
            ch_query,
            f"""
            SELECT src_ip, dst_ip, count() AS cnt, max(rule_level) AS max_lvl,
                   any(if(det_title != '', det_title, rule_description)) AS sample_title,
                   toString(max(a.ts)) AS last_seen
            FROM rastrosoc.alerts AS a
            WHERE a.ts >= now('UTC') - INTERVAL {interval} AND src_ip != '' AND dst_ip != ''
              AND concat(src_ip, '->', dst_ip) NOT IN (
                  SELECT DISTINCT concat(src_ip, '->', dst_ip)
                  FROM rastrosoc.alerts
                  WHERE ts >= now('UTC') - INTERVAL 14 DAY AND ts < now('UTC') - INTERVAL {interval}
              )
            GROUP BY src_ip, dst_ip
            ORDER BY max_lvl DESC, cnt ASC
            LIMIT 50
            """,
        )
    elif ht == "attack_map":
        rows = _safe_rows(
            ch_query,
            f"""
            SELECT arrayJoin(mitre_ids) AS mitre_id, count() AS cnt, uniqExact(src_ip) AS unique_hosts,
                   max(rule_level) AS max_lvl, any(if(det_title != '', det_title, rule_description)) AS sample_title
            FROM rastrosoc.alerts AS a
            WHERE a.ts >= now('UTC') - INTERVAL {interval} AND length(mitre_ids) > 0
            GROUP BY mitre_id ORDER BY cnt DESC LIMIT 40
            """,
        )
    elif ht == "top_10":
        rows = _safe_rows(
            ch_query,
            f"""
            SELECT coalesce(nullIf(src_ip, ''), agent_name, source_ip) AS entity,
                   count() AS hits, max(rule_level) AS max_lvl, max(det_risk_score) AS max_risk,
                   groupUniqArray(4)(lower(source)) AS sources, toString(max(a.ts)) AS last_seen
            FROM rastrosoc.alerts AS a
            WHERE a.ts >= now('UTC') - INTERVAL {interval}
            GROUP BY entity HAVING entity != ''
            ORDER BY hits DESC LIMIT 10
            """,
        )
    else:
        where_q = "AND positionCaseInsensitive(concat(det_title, ' ', rule_description, ' ', proc_cmd, ' ', full_log), {q:String}) > 0" if q_trim else ""
        rows = _safe_rows(
            ch_query,
            f"""
            SELECT toString(a.ts) AS ts, alert_id, source, src_ip, dst_ip, agent_name, rule_level,
                   det_risk_score, if(det_title != '', det_title, rule_description) AS title, proc_cmd, mitre_ids
            FROM rastrosoc.alerts AS a
            WHERE a.ts >= now('UTC') - INTERVAL {interval} AND (rule_level >= 7 OR ioa_id != '') {where_q}
            ORDER BY det_risk_score DESC, rule_level DESC, a.ts DESC LIMIT 60
            """,
            {"q": q_trim} if q_trim else None,
        )

    for r in rows:
        if r.get("ts"):
            r["ts_wib"] = utc_str_to_wib(r["ts"])
        if r.get("last_seen"):
            r["last_seen_wib"] = utc_str_to_wib(r["last_seen"])

    return {
        "hunt_type": ht,
        "range": time_range,
        "query": q_trim,
        "ran_at_wib": _wib_now(),
        "count": len(rows),
        "what_this_checks": checks,
        "what_it_cannot_see": blind,
        "results": rows,
    }


def list_deep_hunts(ch_query, limit=30):
    rows = _safe_rows(
        ch_query,
        f"SELECT hunt_id, toString(created_at) AS created_at, title, request_text, time_range, "
        f"max_rounds, rounds_completed, budget_usd, cost_usd, status, queries_run, queries_failed, indicators_count, actor "
        f"FROM rastrosoc.deep_hunts FINAL ORDER BY created_at DESC LIMIT {int(limit)}",
    )
    for r in rows:
        r["created_at_wib"] = utc_str_to_wib(r.get("created_at"))
    return rows


def get_deep_hunt(ch_query, hunt_id):
    rows = _safe_rows(
        ch_query,
        "SELECT hunt_id, toString(created_at) AS created_at, title, request_text, time_range, "
        "max_rounds, rounds_completed, budget_usd, cost_usd, status, queries_run, queries_failed, indicators_count, payload_json, actor "
        "FROM rastrosoc.deep_hunts FINAL WHERE hunt_id = {hid:String} LIMIT 1",
        {"hid": hunt_id},
    )
    if not rows:
        return None
    r = rows[0]
    try:
        payload = json.loads(r.pop("payload_json", "{}") or "{}")
    except Exception:
        payload = {}
    return {**r, "created_at_wib": utc_str_to_wib(r.get("created_at")), **payload}


def run_deep_hunt(ch_query, ch_insert, cfg, request_text, max_rounds=3, budget_usd=1.0, time_range="7d", actor="admin", call_llm_fn=None):
    """Execute bounded multi-round ClickHouse Deep Hunt respecting round and FinOps budget limits."""
    req = str(request_text or "").strip() or "Multi-round anomaly, lateral movement, credential access, and C2 hunt"
    max_r = max(1, min(6, int(max_rounds or 3)))
    cap_usd = max(0.05, min(20.0, float(budget_usd or 1.0)))
    interval = resolve_time_interval(time_range) or "7 DAY"

    hunt_id = "dh-" + uuid.uuid4().hex[:10]
    now_s = _utc_ms_now()
    queries_run = 0
    queries_failed = 0
    cost_usd = 0.0
    indicators = []
    did_not_meet = []
    waiting_to_check = []
    rounds_trace = []
    seen_sigs = set()
    repeats = 0

    round_probes = [
        ("Round 1: High-Risk Behavioral & Process Execution",
         f"SELECT toString(a.ts) AS ts, alert_id, source, src_ip, dst_ip, agent_name, rule_id, rule_level, det_risk_score, if(det_title!='',det_title,rule_description) AS title, proc_cmd, mitre_ids "
         f"FROM rastrosoc.alerts AS a WHERE a.ts >= now('UTC') - INTERVAL {interval} AND (rule_level >= 10 OR ioa_id != '' OR det_risk_score >= 70) ORDER BY det_risk_score DESC, rule_level DESC LIMIT 40"),
        ("Round 2: Cross-Entity Lateral / Credential & Persistence Signals",
         f"SELECT toString(a.ts) AS ts, alert_id, source, src_ip, dst_ip, agent_name, rule_id, rule_level, det_risk_score, if(det_title!='',det_title,rule_description) AS title, proc_cmd, mitre_ids "
         f"FROM rastrosoc.alerts AS a WHERE a.ts >= now('UTC') - INTERVAL {interval} AND (hasAny(mitre_ids, ['T1003','T1003.001','T1021','T1053','T1543','T1078','T1548']) OR positionCaseInsensitive(proc_cmd, 'sudo') > 0) ORDER BY a.ts DESC LIMIT 40"),
        ("Round 3: Network C2 / Exfil & Correlated Kill Chains",
         f"SELECT toString(a.ts) AS ts, alert_id, source, src_ip, dst_ip, agent_name, rule_id, rule_level, det_risk_score, if(det_title!='',det_title,rule_description) AS title, proc_cmd, mitre_ids "
         f"FROM rastrosoc.alerts AS a WHERE a.ts >= now('UTC') - INTERVAL {interval} AND (lower(det_category) LIKE '%c2%' OR lower(det_category) LIKE '%exfil%' OR lower(source) IN ('ndr','extrahop')) AND rule_level >= 6 ORDER BY det_risk_score DESC, a.ts DESC LIMIT 40"),
    ]

    # Add keyword filter round if analyst specified IP/term
    tokens = [t for t in re.findall(r"[A-Za-z0-9_.:-]{4,}", req) if t.lower() not in ("hunt", "find", "check", "across", "round", "rounds", "from", "with", "logs")]
    if tokens and len(round_probes) < max_r:
        round_probes.append((
            f"Round 4: Analyst Request Focus ({tokens[0]})",
            f"SELECT toString(a.ts) AS ts, alert_id, source, src_ip, dst_ip, agent_name, rule_id, rule_level, det_risk_score, if(det_title!='',det_title,rule_description) AS title, proc_cmd, mitre_ids "
            f"FROM rastrosoc.alerts AS a WHERE a.ts >= now('UTC') - INTERVAL {interval} AND positionCaseInsensitive(concat(det_title,' ',full_log,' ',proc_cmd,' ',src_ip), '{tokens[0].replace(chr(39),'')}') > 0 ORDER BY a.ts DESC LIMIT 40",
        ))

    rounds_done = 0
    for r_idx, (r_label, sql) in enumerate(round_probes[:max_r], start=1):
        if cost_usd >= cap_usd:
            waiting_to_check.append({"stage": r_label, "reason": f"Paused by FinOps budget cap (${cost_usd:.4f} >= ${cap_usd:.2f})"})
            break
        rounds_done = r_idx
        queries_run += 1
        try:
            r_rows = ch_query(sql).get("data") or []
        except Exception as e:
            queries_failed += 1
            rounds_trace.append({"round": r_idx, "label": r_label, "status": "failed", "error": str(e)[:120], "rows": 0})
            continue

        added_here = 0
        for row in r_rows:
            sig = f"{row.get('rule_id')}|{row.get('src_ip') or row.get('agent_name')}|{row.get('title')}"
            if sig in seen_sigs:
                repeats += 1
                continue
            seen_sigs.add(sig)
            lvl = int(row.get("rule_level") or 0)
            risk = int(row.get("det_risk_score") or 0)
            if lvl >= 8 or risk >= 65 or row.get("proc_cmd"):
                added_here += 1
                indicators.append({
                    "indicator_id": "ind-" + hashlib.sha256(sig.encode()).hexdigest()[:10],
                    "stage": r_label,
                    "ts_wib": utc_str_to_wib(row.get("ts")),
                    "what_happened": row.get("title") or row.get("rule_id"),
                    "host_or_ip": row.get("src_ip") or row.get("agent_name") or "-",
                    "protocol_or_source": row.get("source") or "siem",
                    "raw_artifact": row.get("proc_cmd") or f"Rule {row.get('rule_id')} (Lvl {lvl}, Risk {risk}) -> {row.get('dst_ip') or '-'}",
                    "reasoning": f"Observed at level {lvl}, risk {risk} with MITRE {', '.join(row.get('mitre_ids') or []) or 'unmapped'}",
                    "evidence": row,
                })
            else:
                did_not_meet.append({
                    "title": row.get("title"),
                    "host": row.get("src_ip") or row.get("agent_name"),
                    "reason": f"Below Deep Hunt threshold (lvl={lvl}, risk={risk})",
                })
        rounds_trace.append({"round": r_idx, "label": r_label, "status": "completed", "rows": len(r_rows), "new_indicators": added_here})

    # Optional LLM synthesis within budget cap
    if call_llm_fn and (cfg or {}).get("ai", {}).get("enabled") and indicators and cost_usd < cap_usd:
        try:
            _rep, _lat, _mdl, u = call_llm_fn(
                "investigation",
                "deep_hunt_agent",
                [
                    {"role": "system", "content": "Summarize top confirmed hunt indicators concisely without inventing events."},
                    {"role": "user", "content": json.dumps(indicators[:10], ensure_ascii=False)[:3000]},
                ],
                cfg,
                json_mode=False,
                actor=actor,
            )
            cost_usd += float((u or {}).get("cost_usd") or 0.0)
        except Exception:
            pass

    coverage_sources = _safe_rows(
        ch_query,
        f"SELECT lower(source) AS source, count() AS cnt FROM rastrosoc.alerts WHERE ts >= now('UTC') - INTERVAL {interval} GROUP BY source",
    )

    payload = {
        "indicators": indicators[:80],
        "waiting_to_check": waiting_to_check,
        "did_not_meet_tests": did_not_meet[:40],
        "repeats_suppressed": repeats,
        "coverage": coverage_sources,
        "rounds": rounds_trace,
        "request": req,
    }
    rec = {
        "hunt_id": hunt_id,
        "created_at": now_s,
        "updated_at": _utc_ms_now(),
        "title": req[:80],
        "request_text": req,
        "time_range": time_range,
        "max_rounds": max_r,
        "rounds_completed": rounds_done,
        "budget_usd": cap_usd,
        "cost_usd": round(cost_usd, 6),
        "status": "completed" if queries_failed == 0 else "partial",
        "queries_run": queries_run,
        "queries_failed": queries_failed,
        "indicators_count": len(indicators[:80]),
        "payload_json": json.dumps(payload, ensure_ascii=False),
        "actor": str(actor),
    }
    ch_insert("rastrosoc.deep_hunts", [rec])
    return get_deep_hunt(ch_query, hunt_id)


def run_metric_comparison(ch_query, scope="", period_a_hours=24, period_b_hours=24, approach="volume_and_entities"):
    """3-step on-demand comparison reporting empirical deltas across Period A (current) vs Period B (prior)."""
    pa = max(1, min(168, int(period_a_hours or 24)))
    pb = max(1, min(168, int(period_b_hours or 24)))
    scope_trim = str(scope or "").strip()
    sc_sql = "AND (lower(source) = {sc:String} OR src_ip = {sc:String} OR agent_name = {sc:String})" if scope_trim else ""
    params = {"sc": scope_trim.lower()} if scope_trim else None

    cur = (_safe_rows(
        ch_query,
        f"SELECT count() AS total, countIf(rule_level>=12) AS crit, countIf(rule_level>=8 AND rule_level<12) AS high, "
        f"uniqExact(src_ip) AS unique_ips FROM rastrosoc.alerts WHERE ts >= now('UTC') - INTERVAL {pa} HOUR {sc_sql}",
        params,
    ) or [{}])[0]
    prev = (_safe_rows(
        ch_query,
        f"SELECT count() AS total, countIf(rule_level>=12) AS crit, countIf(rule_level>=8 AND rule_level<12) AS high, "
        f"uniqExact(src_ip) AS unique_ips FROM rastrosoc.alerts WHERE ts >= now('UTC') - INTERVAL {pa + pb} HOUR AND ts < now('UTC') - INTERVAL {pa} HOUR {sc_sql}",
        params,
    ) or [{}])[0]

    def _delta(key):
        c_v = int(cur.get(key) or 0)
        p_v = int(prev.get(key) or 0)
        diff = c_v - p_v
        pct = round((diff / p_v) * 100.0, 1) if p_v > 0 else (100.0 if c_v > 0 else 0.0)
        return {"current": c_v, "prior": p_v, "delta": diff, "delta_pct": pct}

    return {
        "scope": scope_trim or "all_telemetry",
        "approach": approach,
        "period_a_hours": pa,
        "period_b_hours": pb,
        "ran_at_wib": _wib_now(),
        "metrics": {
            "total_alerts": _delta("total"),
            "critical_alerts": _delta("crit"),
            "high_alerts": _delta("high"),
            "unique_source_ips": _delta("unique_ips"),
        },
        "note": "Observed telemetry count deltas only; verify underlying detections before attributing root cause.",
    }


# ------------------------------------------------------------------ 5. On-Demand Posture & Coverage Checks
def run_posture_check(ch_query, check_type="certificates"):
    """On-demand Posture check across Certificates, Cyber Hygiene, PQC Readiness, and Telemetry Coverage."""
    ct = str(check_type or "certificates").strip().lower()
    if ct == "certificates":
        rows = _safe_rows(
            ch_query,
            "SELECT hostname, ip, port, protocol, public_key_algo, public_key_bits, signature_algo, quantum_grade, readiness_score, nist_reference, remediation, toString(scanned_at) AS ts "
            "FROM rastrosoc.exposure_pqc_audit FINAL ORDER BY readiness_score ASC LIMIT 80",
        )
        for r in rows:
            r["ts_wib"] = utc_str_to_wib(r.get("ts"))
        return {
            "check_type": "certificates",
            "ran_at_wib": _wib_now(),
            "count": len(rows),
            "what_this_checks": ["Audited X.509 certificate metadata, key sizes, signature algorithms, and SSH public host keys from CBOM"],
            "what_it_cannot_see": ["Hosts not yet probed or running without rastro-agent", "Private keys (strictly never read by design)"],
            "items": rows,
        }
    if ct == "cyber_hygiene":
        rows = _safe_rows(
            ch_query,
            "SELECT asset_id, hostname, ip, os_name, open_ports_count, cve_critical, cve_high, kev_count, posture_pass, posture_fail, posture_score, exposure_score, toString(scanned_at) AS ts "
            "FROM rastrosoc.exposure_assets FINAL ORDER BY posture_score ASC, exposure_score DESC LIMIT 80",
        )
        for r in rows:
            r["ts_wib"] = utc_str_to_wib(r.get("ts"))
        return {
            "check_type": "cyber_hygiene",
            "ran_at_wib": _wib_now(),
            "count": len(rows),
            "what_this_checks": ["CIS Linux/Windows hardening pass/fail ratios, CISA KEV exposure, open ports, and critical/high CVEs per asset"],
            "what_it_cannot_see": ["Air-gapped subnets unreachable by rastro-agent or network probe", "Manual compensating firewall rules outside the host"],
            "items": rows,
        }
    if ct == "coverage":
        rows = _safe_rows(
            ch_query,
            "SELECT lower(source) AS source, count() AS events_24h, uniqExact(src_ip) AS unique_ips, toString(max(ts)) AS last_ts "
            "FROM rastrosoc.alerts WHERE ts >= now('UTC') - INTERVAL 24 HOUR GROUP BY source ORDER BY events_24h DESC",
        )
        for r in rows:
            r["last_ts_wib"] = utc_str_to_wib(r.get("last_ts"))
        return {
            "check_type": "coverage",
            "ran_at_wib": _wib_now(),
            "count": len(rows),
            "what_this_checks": ["Live 24h ClickHouse ingestion counts across SIEM, ExtraHop NDR, EDR/auditd, K8s, Serverless, and Cloud sources"],
            "what_it_cannot_see": ["Devices configured without syslog/agent forwarding or blocked by host firewall on 1514/443"],
            "items": rows,
        }
    # Default: pqc_readiness
    rows = _safe_rows(
        ch_query,
        "SELECT asset_id, target_key, hostname, ip, audit_kind, port, protocol, kex_algorithm, cipher_suite, quantum_grade, hndl_risk, readiness_score, nist_reference, remediation, toString(scanned_at) AS ts "
        "FROM rastrosoc.exposure_pqc_audit FINAL ORDER BY readiness_score ASC LIMIT 120",
    )
    for r in rows:
        r["ts_wib"] = utc_str_to_wib(r.get("ts"))
    return {
        "check_type": "pqc_readiness",
        "ran_at_wib": _wib_now(),
        "count": len(rows),
        "what_this_checks": ["TLS 1.3 ML-KEM hybrid groups (X25519MLKEM768), SSH KEXINIT post-quantum exchange, and host OpenSSL/OpenSSH versions"],
        "what_it_cannot_see": ["Encrypted internal tunnels behind TLS termination proxies not targeted by probe"],
        "items": rows,
    }


# ------------------------------------------------------------------ 6. Estate Context Graph + Path Analysis
def build_context_graph(ch_query, time_range="7d", scope="all", entity_type="all", q=""):
    """Build unified Estate Context Graph across Devices, IPs, Domains, Users, Workloads, Critical Assets."""
    interval = resolve_time_interval(time_range) or "7 DAY"
    nodes_map = {}
    edges_map = {}

    def add_node(nid, label, ntype, critical=False, new_sweep=False, meta="", events=0, risk=0):
        ev_cnt = int(events or 0)
        rk_val = int(risk or 0)
        if nid in nodes_map:
            if critical:
                nodes_map[nid]["critical"] = True
            if new_sweep:
                nodes_map[nid]["new_since_sweep"] = True
            nodes_map[nid]["events"] += ev_cnt
            nodes_map[nid]["risk"] = max(nodes_map[nid]["risk"], rk_val)
            return
        nodes_map[nid] = {
            "id": nid,
            "label": str(label)[:40],
            "type": ntype,
            "critical": critical,
            "new_since_sweep": new_sweep,
            "meta": meta,
            "events": ev_cnt,
            "risk": rk_val,
        }

    def add_edge(src, dst, rel="observed", count=1):
        if not src or not dst or src == dst:
            return
        k = (src, dst, rel)
        edges_map[k] = edges_map.get(k, 0) + count

    # 1. Devices & IPs from Exposure + Alerts
    if scope in ("all", "alerts", "network", "critical"):
        crit_sql = "AND rule_level >= 10" if scope == "critical" else ""
        al_rows = _safe_rows(
            ch_query,
            f"SELECT agent_name, src_ip, dst_ip, proc_user, count() AS cnt, max(rule_level) AS max_lvl, max(det_risk_score) AS max_risk "
            f"FROM rastrosoc.alerts WHERE ts >= now('UTC') - INTERVAL {interval} {crit_sql} "
            f"GROUP BY agent_name, src_ip, dst_ip, proc_user ORDER BY cnt DESC LIMIT 90",
        )
        for r in al_rows:
            max_lvl = int(r.get("max_lvl") or 0)
            rk = max(int(r.get("max_risk") or 0), min(100, max_lvl * 7))
            is_crit = max_lvl >= 12 or rk >= 80
            cnt = int(r.get("cnt") or 1)
            ag = str(r.get("agent_name") or "").strip()
            sip = str(r.get("src_ip") or "").strip()
            dip = str(r.get("dst_ip") or "").strip()
            usr = str(r.get("proc_user") or "").strip()

            ag_id = f"device:{ag}" if ag and ag != "-" else ""
            sip_id = f"ip:{sip}" if sip and sip != "-" else ""
            dip_id = f"ip:{dip}" if dip and dip != "-" else ""
            usr_id = f"user:{usr}" if usr and usr != "-" else ""

            if ag_id:
                add_node(ag_id, ag, "device", critical=is_crit, meta=f"Max L{max_lvl}", events=cnt, risk=rk)
            if sip_id:
                add_node(sip_id, sip, "ip", critical=is_crit, meta=f"{cnt} events", events=cnt, risk=rk)
            if dip_id:
                add_node(dip_id, dip, "ip", critical=is_crit, meta="Destination", events=cnt, risk=rk)
            if usr_id:
                add_node(usr_id, usr, "user", critical=False, meta="Process user", events=cnt, risk=min(70, rk))

            if ag_id and sip_id:
                add_edge(ag_id, sip_id, "binds_ip", cnt)
            if sip_id and dip_id:
                add_edge(sip_id, dip_id, "communicates", cnt)
            if ag_id and usr_id:
                add_edge(usr_id, ag_id, "executes_on", cnt)

    # 2. Assets & New Drifts ("New since last sweep")
    drifts = _safe_rows(ch_query, "SELECT hostname, ip, title FROM rastrosoc.exposure_drifts WHERE ts >= now('UTC') - INTERVAL 7 DAY LIMIT 30")
    drift_ips = {d.get("ip") for d in drifts if d.get("ip")}
    assets = _safe_rows(ch_query, "SELECT asset_id, hostname, ip, exposure_score, kev_count FROM rastrosoc.exposure_assets FINAL LIMIT 40")
    for a in assets:
        ip = str(a.get("ip") or "").strip()
        host = str(a.get("hostname") or ip or a["asset_id"])
        exp_sc = int(a.get("exposure_score") or 0)
        is_crit = int(a.get("kev_count") or 0) > 0 or exp_sc >= 70
        is_new = ip in drift_ips
        did = f"device:{host}"
        add_node(did, host, "device", critical=is_crit, new_sweep=is_new, meta=f"Exp {exp_sc}/100", events=0, risk=exp_sc)
        if ip and ip != "-":
            iid = f"ip:{ip}"
            add_node(iid, ip, "ip", critical=is_crit, new_sweep=is_new, meta="Scanned asset", events=0, risk=exp_sc)
            add_edge(did, iid, "asset_ip", 1)

    # 3. Workloads (CWPP)
    if scope in ("all", "cwpp"):
        wl_rows = _safe_rows(ch_query, "SELECT hostname, container_name, namespace, risk_score FROM rastrosoc.cwpp_workloads FINAL LIMIT 30")
        for w in wl_rows:
            wid = f"workload:{w['container_name']}"
            did = f"device:{w['hostname']}"
            w_rk = int(w.get("risk_score") or 0)
            add_node(wid, w["container_name"], "workload", critical=w_rk >= 60, meta=w.get("namespace") or "default", events=1, risk=w_rk)
            if w.get("hostname"):
                add_node(did, w["hostname"], "device")
                add_edge(did, wid, "hosts_workload", 1)

    # 4. IOC Domains
    iocs = _safe_rows(ch_query, "SELECT ioc_type, ioc_value, severity FROM rastrosoc.ioc_watchlist FINAL LIMIT 25")
    for i in iocs:
        if i.get("ioc_type") == "domain":
            add_node(f"domain:{i['ioc_value']}", i["ioc_value"], "domain", critical=i.get("severity") == "critical", meta="Watchlist")

    nodes = list(nodes_map.values())
    if scope == "critical":
        nodes = [n for n in nodes if n["critical"]]
    if entity_type and entity_type != "all":
        nodes = [n for n in nodes if (n["critical"] if entity_type == "critical" else (n["new_since_sweep"] if entity_type == "new_since_sweep" else n["type"] == entity_type))]
    if q:
        ql = q.strip().lower()
        nodes = [n for n in nodes if ql in n["label"].lower() or ql in n["id"].lower() or ql in n["meta"].lower()]

    keep_ids = {n["id"] for n in nodes}
    edges = [{"from": k[0], "to": k[1], "relation": k[2], "count": v} for k, v in edges_map.items() if k[0] in keep_ids and k[1] in keep_ids]

    by_type = {}
    for n in nodes:
        by_type[n["type"]] = by_type.get(n["type"], 0) + 1

    return {
        "range": time_range,
        "scope": scope,
        "entity_type": entity_type,
        "nodes": nodes[:100],
        "edges": edges[:180],
        "metrics": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "critical_nodes": sum(1 for n in nodes if n["critical"]),
            "new_since_sweep": sum(1 for n in nodes if n["new_since_sweep"]),
            "by_type": by_type,
        },
    }


def find_context_path(graph, src_id, dst_id):
    """Find shortest undirected path between two entities in Context Graph."""
    adj = {}
    for e in graph.get("edges") or []:
        adj.setdefault(e["from"], []).append((e["to"], e["relation"]))
        adj.setdefault(e["to"], []).append((e["from"], e["relation"]))
    if src_id == dst_id:
        return {"found": True, "path": [src_id], "hops": 0}
    q = deque([(src_id, [src_id])])
    seen = {src_id}
    while q:
        cur, path = q.popleft()
        for nxt, _rel in adj.get(cur, []):
            if nxt == dst_id:
                full = path + [nxt]
                return {"found": True, "path": full, "hops": len(full) - 1}
            if nxt not in seen:
                seen.add(nxt)
                q.append((nxt, path + [nxt]))
    return {"found": False, "path": [], "hops": 0, "reason": "No observed path between selected entities"}


# ------------------------------------------------------------------ 7. Step-by-Step Replay Timeline
def build_replay_timeline(ch_query, case_id="", limit=120):
    """Build chronological WIB tool-call & decision replay across audit_ledger, RTR, HITL, AI & SOAR."""
    lim = max(10, min(300, int(limit or 120)))
    cid_filter = str(case_id or "").strip()
    events = []

    au_where = "WHERE target = {cid:String} OR positionCaseInsensitive(details_json, {cid:String}) > 0" if cid_filter else ""
    for r in _safe_rows(
        ch_query,
        f"SELECT toString(ts) AS ts, seq, event_type, actor, agent_name, action, target, policy_decision, details_json "
        f"FROM rastrosoc.audit_ledger {au_where} ORDER BY seq DESC LIMIT {lim}",
        {"cid": cid_filter} if cid_filter else None,
    ):
        events.append({
            "ts_utc": r.get("ts") or "",
            "ts_wib": utc_str_to_wib(r.get("ts")),
            "source": "Audit Ledger",
            "actor": f"{r.get('actor')} / {r.get('agent_name')}",
            "step": f"{r.get('event_type')}: {r.get('action')}",
            "target": r.get("target") or "-",
            "status": r.get("policy_decision") or "ALLOW",
            "detail": str(r.get("details_json") or "")[:200],
        })

    if not cid_filter:
        for r in _safe_rows(
            ch_query,
            "SELECT toString(ts) AS ts, sensor_name, operator, command, tier, exit_code, duration_ms, transport "
            "FROM rastrosoc.rtr_commands ORDER BY ts DESC LIMIT 40",
        ):
            events.append({
                "ts_utc": r.get("ts") or "",
                "ts_wib": utc_str_to_wib(r.get("ts")),
                "source": "RTR Shell",
                "actor": r.get("operator") or "-",
                "step": f"RTR [{r.get('tier')}]: {r.get('command')}",
                "target": r.get("sensor_name") or "-",
                "status": f"exit={r.get('exit_code')} ({r.get('duration_ms')}ms)",
                "detail": r.get("transport") or "",
            })

    events.sort(key=lambda x: str(x.get("ts_utc") or ""), reverse=True)
    return {"case_id": cid_filter, "count": len(events[:lim]), "steps": events[:lim]}
