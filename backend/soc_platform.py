#!/usr/bin/env python3
"""RastroSOC Modules: Case Management/SLA, Attack Graph & RBA, IOC Sweep, Sigma DaC, Sensor Heartbeat, Containment Connectors, MSSP/RBAC."""
import csv
import hashlib
import io
import ipaddress
import json
import re
import uuid
from datetime import datetime, timedelta, timezone

import requests
import yaml

from connector_auth import authenticated_request
from correlation_engine import (
    DEFAULT_CORRELATION_RULES,
    parse_utc_ts,
    run_retrospection,
    utc_str_to_wib,
)
from mitre_seams import resolve_time_interval
from reports_engine import render_attack_graph_svg

# ------------------------------------------------------------------ #7 Multi-Tenant & RBAC Defaults
DEFAULT_TENANTS = [
    {
        "id": "rastro-hq",
        "name": "Rastro HQ (Default)",
        "cidrs": ["10.100.0.0/16"],
        "sla_minutes": 60,
        "contact_email": "soc@rastro.local",
    }
]

DEFAULT_RBAC = {
    "admin": {"role": "containment_approver", "tenants": ["*"]},
}

ROLE_PERMISSIONS = {
    "executive_readonly": {"read"},
    "tier1_analyst": {"read", "write_case", "run_hunt"},
    "containment_approver": {"read", "write_case", "run_hunt", "approve_containment", "manage_settings"},
}


def resolve_user_rbac(username, cfg):
    rbac = (cfg or {}).get("rbac") or DEFAULT_RBAC
    uname = str(username or "admin").strip()
    if uname in rbac:
        rec = dict(rbac[uname])
    elif uname == "admin":
        rec = {"role": "containment_approver", "tenants": ["*"]}
    else:
        rec = {"role": "tier1_analyst", "tenants": ["rastro-hq"]}
    rec["username"] = uname
    rec["permissions"] = sorted(ROLE_PERMISSIONS.get(rec.get("role", "tier1_analyst"), {"read"}))
    return rec


def has_permission(user_rbac, perm):
    return perm in (user_rbac or {}).get("permissions", [])


def _utc_ms_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _parse_dt_utc_str(val):
    dt = parse_utc_ts(val)
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if dt else None


# ------------------------------------------------------------------ #1 Case Management & SLA (MTTA / MTTR)
def _hydrate_case(r):
    try:
        sources = json.loads(r.get("sources") or "[]")
    except Exception:
        sources = []
    try:
        tactics = json.loads(r.get("mitre_tactics") or "[]")
    except Exception:
        tactics = []
    try:
        techs = json.loads(r.get("mitre_techniques") or "[]")
    except Exception:
        techs = []
    try:
        notes = json.loads(r.get("notes_json") or "[]")
    except Exception:
        notes = []
    try:
        evidence = json.loads(r.get("evidence_json") or "[]")
    except Exception:
        evidence = []
    try:
        brief = json.loads(r.get("brief_json") or "{}")
        if not isinstance(brief, dict):
            brief = {}
    except Exception:
        brief = {}

    c_dt = parse_utc_ts(r.get("created_at"))
    a_dt = parse_utc_ts(r.get("ack_ts"))
    r_dt = parse_utc_ts(r.get("resolved_ts"))
    now_dt = datetime.now(timezone.utc)
    sla_min = int(r.get("sla_minutes") or 60)

    mtta = round((a_dt - c_dt).total_seconds() / 60.0, 1) if (c_dt and a_dt and a_dt >= c_dt) else None
    mttr = round((r_dt - c_dt).total_seconds() / 60.0, 1) if (c_dt and r_dt and r_dt >= c_dt) else None

    st = str(r.get("status") or "OPEN").upper()
    if st in ("RESOLVED", "CLOSED"):
        sla_status = "MET" if (mttr is None or mttr <= sla_min * 4) else "BREACHED"
    elif mtta is not None:
        sla_status = "MET" if mtta <= sla_min else "BREACHED"
    elif c_dt:
        elapsed = (now_dt - c_dt).total_seconds() / 60.0
        sla_status = "BREACHED" if elapsed > sla_min else "ON_TRACK"
    else:
        sla_status = "ON_TRACK"

    return {
        "case_id": r.get("case_id"),
        "tenant_id": r.get("tenant_id") or "rastro-hq",
        "created_at": r.get("created_at"),
        "created_at_wib": utc_str_to_wib(r.get("created_at")),
        "updated_at": r.get("updated_at"),
        "updated_at_wib": utc_str_to_wib(r.get("updated_at")),
        "title": r.get("title") or "",
        "severity": r.get("severity") or "high",
        "status": st,
        "assignee": r.get("assignee") or "unassigned",
        "incident_id": r.get("incident_id") or "",
        "entity_ip": r.get("entity_ip") or "",
        "sources": sources,
        "mitre_tactics": tactics,
        "mitre_techniques": techs,
        "first_alert_ts": r.get("first_alert_ts"),
        "first_alert_wib": utc_str_to_wib(r.get("first_alert_ts")),
        "ack_ts": r.get("ack_ts"),
        "ack_ts_wib": utc_str_to_wib(r.get("ack_ts")) if r.get("ack_ts") else "",
        "resolved_ts": r.get("resolved_ts"),
        "resolved_ts_wib": utc_str_to_wib(r.get("resolved_ts")) if r.get("resolved_ts") else "",
        "sla_minutes": sla_min,
        "mtta_minutes": mtta,
        "mttr_minutes": mttr,
        "sla_status": sla_status,
        "summary": r.get("summary") or "",
        "ai_report_md": r.get("ai_report_md") or "",
        "notes": notes,
        "evidence": evidence,
        "brief": brief,
    }


def list_cases(ch_query, tenant_id=None):
    where = ""
    params = {}
    if tenant_id and tenant_id != "*":
        where = "WHERE c.tenant_id = {tid:String}"
        params["tid"] = tenant_id
    rows = (
        ch_query(
            f"""
            SELECT
                case_id, tenant_id, toString(c.created_at) AS created_at, toString(c.updated_at) AS updated_at,
                title, severity, status, assignee, incident_id, entity_ip, sources, mitre_tactics,
                mitre_techniques, toString(c.first_alert_ts) AS first_alert_ts,
                if(isNull(c.ack_ts), '', toString(assumeNotNull(c.ack_ts))) AS ack_ts,
                if(isNull(c.resolved_ts), '', toString(assumeNotNull(c.resolved_ts))) AS resolved_ts,
                sla_minutes, summary, ai_report_md, notes_json, evidence_json, brief_json
            FROM rastrosoc.cases AS c FINAL
            {where}
            ORDER BY c.updated_at DESC
            LIMIT 100
            """,
            params,
        ).get("data")
        or []
    )
    cases = [_hydrate_case(r) for r in rows]
    mttas = [c["mtta_minutes"] for c in cases if c["mtta_minutes"] is not None]
    mttrs = [c["mttr_minutes"] for c in cases if c["mttr_minutes"] is not None]
    return {
        "cases": cases,
        "kpis": {
            "total": len(cases),
            "open": sum(1 for c in cases if c["status"] in ("OPEN", "INVESTIGATING", "CONTAINED")),
            "resolved": sum(1 for c in cases if c["status"] in ("RESOLVED", "CLOSED")),
            "avg_mtta_min": round(sum(mttas) / len(mttas), 1) if mttas else 0.0,
            "avg_mttr_min": round(sum(mttrs) / len(mttrs), 1) if mttrs else 0.0,
        },
    }


def get_case(ch_query, case_id):
    rows = (
        ch_query(
            """
            SELECT
                case_id, tenant_id, toString(c.created_at) AS created_at, toString(c.updated_at) AS updated_at,
                title, severity, status, assignee, incident_id, entity_ip, sources, mitre_tactics,
                mitre_techniques, toString(c.first_alert_ts) AS first_alert_ts,
                if(isNull(c.ack_ts), '', toString(assumeNotNull(c.ack_ts))) AS ack_ts,
                if(isNull(c.resolved_ts), '', toString(assumeNotNull(c.resolved_ts))) AS resolved_ts,
                sla_minutes, summary, ai_report_md, notes_json, evidence_json, brief_json
            FROM rastrosoc.cases AS c FINAL
            WHERE case_id = {cid:String}
            LIMIT 1
            """,
            {"cid": case_id},
        ).get("data")
        or []
    )
    return _hydrate_case(rows[0]) if rows else None


def upsert_case(ch_insert, case_obj):
    now_s = _utc_ms_now()
    row = {
        "case_id": case_obj["case_id"],
        "tenant_id": case_obj.get("tenant_id") or "rastro-hq",
        "created_at": _parse_dt_utc_str(case_obj.get("created_at")) or now_s,
        "updated_at": now_s,
        "title": case_obj.get("title") or "Security Incident Case",
        "severity": (case_obj.get("severity") or "high").lower(),
        "status": (case_obj.get("status") or "OPEN").upper(),
        "assignee": case_obj.get("assignee") or "unassigned",
        "incident_id": case_obj.get("incident_id") or "",
        "entity_ip": case_obj.get("entity_ip") or "",
        "sources": json.dumps(case_obj.get("sources") or []),
        "mitre_tactics": json.dumps(case_obj.get("mitre_tactics") or []),
        "mitre_techniques": json.dumps(case_obj.get("mitre_techniques") or []),
        "first_alert_ts": _parse_dt_utc_str(case_obj.get("first_alert_ts")) or now_s,
        "ack_ts": _parse_dt_utc_str(case_obj.get("ack_ts")) if case_obj.get("ack_ts") else None,
        "resolved_ts": _parse_dt_utc_str(case_obj.get("resolved_ts")) if case_obj.get("resolved_ts") else None,
        "sla_minutes": int(case_obj.get("sla_minutes") or 60),
        "summary": case_obj.get("summary") or "",
        "ai_report_md": case_obj.get("ai_report_md") or "",
        "notes_json": json.dumps(case_obj.get("notes") or [], ensure_ascii=False),
        "evidence_json": json.dumps(case_obj.get("evidence") or [], ensure_ascii=False),
        "brief_json": json.dumps(case_obj.get("brief") or {}, ensure_ascii=False),
    }
    ch_insert("rastrosoc.cases", [row])
    return row


def create_case_from_incident(ch_query, ch_insert, incident_id, actor="admin", tenant_id="rastro-hq"):
    rows = (
        ch_query(
            """
            SELECT
                incident_id, rule_id, rule_name, severity, entity_ip, entity_host,
                sources, mitre_tactics, mitre_techniques, toString(ci.first_seen) AS first_seen,
                story_summary, timeline_json, ai_analysis
            FROM rastrosoc.correlated_incidents AS ci FINAL
            WHERE incident_id = {iid:String}
            LIMIT 1
            """,
            {"iid": incident_id},
        ).get("data")
        or []
    )
    if not rows:
        return None
    r = rows[0]
    cid = "CASE-" + datetime.now(timezone.utc).strftime("%Y%m%d-") + uuid.uuid4().hex[:6].upper()
    now_s = _utc_ms_now()
    sev = (r.get("severity") or "high").lower()
    sla = 30 if sev == "critical" else 60
    case_obj = {
        "case_id": cid,
        "tenant_id": tenant_id or "rastro-hq",
        "created_at": now_s,
        "updated_at": now_s,
        "title": f"[{r.get('rule_name')}] {r.get('entity_ip')}",
        "severity": sev,
        "status": "OPEN",
        "assignee": actor or "unassigned",
        "incident_id": incident_id,
        "entity_ip": r.get("entity_ip") or "",
        "sources": json.loads(r.get("sources") or "[]"),
        "mitre_tactics": json.loads(r.get("mitre_tactics") or "[]"),
        "mitre_techniques": json.loads(r.get("mitre_techniques") or "[]"),
        "first_alert_ts": r.get("first_seen") or now_s,
        "ack_ts": None,
        "resolved_ts": None,
        "sla_minutes": sla,
        "summary": r.get("story_summary") or "",
        "ai_report_md": r.get("ai_analysis") or r.get("story_summary") or "",
        "notes": [{"ts_wib": utc_str_to_wib(now_s), "author": actor, "note": f"Case escalated from correlated incident {incident_id}"}],
        "evidence": json.loads(r.get("timeline_json") or "[]"),
    }
    upsert_case(ch_insert, case_obj)
    return get_case(ch_query, cid)


def update_case(ch_query, ch_insert, case_id, patch, actor="admin"):
    cur = get_case(ch_query, case_id)
    if not cur:
        return None
    now_s = _utc_ms_now()
    if "status" in patch and patch["status"]:
        new_st = str(patch["status"]).upper().strip()
        cur["status"] = new_st
        if new_st in ("INVESTIGATING", "CONTAINED") and not cur.get("ack_ts"):
            cur["ack_ts"] = now_s
        if new_st in ("RESOLVED", "CLOSED"):
            if not cur.get("ack_ts"):
                cur["ack_ts"] = now_s
            if not cur.get("resolved_ts"):
                cur["resolved_ts"] = now_s
    for fld in ("title", "severity", "assignee", "summary", "ai_report_md", "entity_ip", "incident_id"):
        if fld in patch and patch[fld] is not None:
            cur[fld] = patch[fld]
    for lf in ("sources", "mitre_tactics", "mitre_techniques", "evidence"):
        if lf in patch and isinstance(patch[lf], list):
            cur[lf] = patch[lf]
    if "brief" in patch and isinstance(patch["brief"], dict):
        cur["brief"] = patch["brief"]
    if "sla_minutes" in patch and patch["sla_minutes"] is not None:
        cur["sla_minutes"] = int(patch["sla_minutes"])
    if patch.get("note"):
        cur["notes"] = list(cur.get("notes") or []) + [
            {"ts_wib": utc_str_to_wib(now_s), "author": actor, "note": str(patch["note"])}
        ]
    upsert_case(ch_insert, cur)
    return get_case(ch_query, case_id)


def attach_detections_to_case(ch_query, ch_insert, case_id, incident_ids=None, alert_ids=None, actor="admin"):
    """Collect and merge correlated/retrospective incidents or raw SIEM alerts into an investigation."""
    cur = get_case(ch_query, case_id)
    if not cur:
        return None
    now_s = _utc_ms_now()
    evidence = list(cur.get("evidence") or [])
    seen_keys = set()
    for ev in evidence:
        aid = str(ev.get("alert_id") or "").strip()
        if aid:
            seen_keys.add(("alert", aid))
        else:
            seen_keys.add(("ev", str(ev.get("ts") or ""), str(ev.get("title") or "")))

    sources = set(cur.get("sources") or [])
    tactics = set(cur.get("mitre_tactics") or [])
    techs = set(cur.get("mitre_techniques") or [])
    ips = [x.strip() for x in str(cur.get("entity_ip") or "").split("<->") if x.strip()]
    added = 0

    for iid in [str(x).strip() for x in (incident_ids or []) if str(x).strip()]:
        rows = (
            ch_query(
                """
                SELECT
                    incident_id, rule_id, rule_name, severity, entity_ip, entity_host,
                    sources, mitre_tactics, mitre_techniques, toString(ci.first_seen) AS first_seen,
                    story_summary, timeline_json
                FROM rastrosoc.correlated_incidents AS ci FINAL
                WHERE incident_id = {iid:String}
                LIMIT 1
                """,
                {"iid": iid},
            ).get("data")
            or []
        )
        if not rows:
            continue
        r = rows[0]
        try:
            r_srcs = json.loads(r.get("sources") or "[]")
            r_tacs = json.loads(r.get("mitre_tactics") or "[]")
            r_techs = json.loads(r.get("mitre_techniques") or "[]")
            tl = json.loads(r.get("timeline_json") or "[]")
        except Exception:
            r_srcs, r_tacs, r_techs, tl = [], [], [], []
        sources.update(r_srcs)
        tactics.update(r_tacs)
        techs.update(r_techs)
        for p in str(r.get("entity_ip") or "").split("<->"):
            p = p.strip()
            if p and p not in ips:
                ips.append(p)
        if not cur.get("incident_id"):
            cur["incident_id"] = iid

        if tl:
            for item in tl:
                aid = str(item.get("alert_id") or "").strip()
                k = ("alert", aid) if aid else ("ev", str(item.get("ts") or ""), str(item.get("title") or ""))
                if k in seen_keys:
                    continue
                seen_keys.add(k)
                entry = dict(item)
                entry["incident_id"] = iid
                entry["rule_id"] = r.get("rule_id") or ""
                entry["rule_name"] = r.get("rule_name") or ""
                entry["origin"] = "correlation_retrospection"
                if not entry.get("ts_wib") and entry.get("ts"):
                    entry["ts_wib"] = utc_str_to_wib(entry.get("ts"))
                evidence.append(entry)
                added += 1
        else:
            k = ("ev", str(r.get("first_seen") or ""), str(r.get("rule_name") or iid))
            if k not in seen_keys:
                seen_keys.add(k)
                evidence.append({
                    "ts": r.get("first_seen") or "",
                    "ts_wib": utc_str_to_wib(r.get("first_seen")),
                    "source": ",".join(r_srcs) or "correlation",
                    "rule_level": 12 if str(r.get("severity")).lower() == "critical" else 9,
                    "title": r.get("story_summary") or r.get("rule_name") or iid,
                    "entity_ip": r.get("entity_ip") or "",
                    "mitre_ids": r_techs,
                    "incident_id": iid,
                    "rule_id": r.get("rule_id") or "",
                    "rule_name": r.get("rule_name") or "",
                    "origin": "correlation_retrospection",
                })
                added += 1

    for aid in [str(x).strip() for x in (alert_ids or []) if str(x).strip()]:
        arows = (
            ch_query(
                """
                SELECT alert_id, toString(a.ts) AS ts, source, source_ip, src_ip, dst_ip,
                       rule_id, rule_level, rule_description, det_title, mitre_ids
                FROM rastrosoc.alerts AS a
                WHERE alert_id = {aid:String}
                LIMIT 1
                """,
                {"aid": aid},
            ).get("data")
            or []
        )
        if not arows:
            continue
        a = arows[0]
        k = ("alert", aid)
        if k in seen_keys:
            continue
        seen_keys.add(k)
        src_val = a.get("source") or "siem"
        sources.add(src_val)
        mids = a.get("mitre_ids") or []
        techs.update(mids)
        eip = a.get("src_ip") or a.get("source_ip") or ""
        if eip and eip not in ips:
            ips.append(eip)
        evidence.append({
            "alert_id": aid,
            "ts": a.get("ts") or "",
            "ts_wib": utc_str_to_wib(a.get("ts")),
            "source": src_val,
            "rule_level": int(a.get("rule_level") or 0),
            "title": a.get("det_title") or a.get("rule_description") or aid,
            "entity_ip": eip,
            "mitre_ids": mids,
            "rule_id": a.get("rule_id") or "",
            "origin": "siem_alert",
        })
        added += 1

    cur["evidence"] = evidence
    cur["sources"] = sorted(sources)
    cur["mitre_tactics"] = sorted(tactics)
    cur["mitre_techniques"] = sorted(techs)
    if ips:
        cur["entity_ip"] = " <-> ".join(ips[:6])
    cur["notes"] = list(cur.get("notes") or []) + [
        {"ts_wib": utc_str_to_wib(now_s), "author": actor, "note": f"Collected {added} detection(s) into investigation (total evidence: {len(evidence)})"}
    ]
    upsert_case(ch_insert, cur)
    return get_case(ch_query, case_id)


def detach_evidence_from_case(ch_query, ch_insert, case_id, index, actor="admin"):
    """Remove an attached detection item by list index from an investigation."""
    cur = get_case(ch_query, case_id)
    if not cur:
        return None
    evidence = list(cur.get("evidence") or [])
    idx = int(index)
    if idx < 0 or idx >= len(evidence):
        return cur
    removed = evidence.pop(idx)
    cur["evidence"] = evidence
    now_s = _utc_ms_now()
    cur["notes"] = list(cur.get("notes") or []) + [
        {"ts_wib": utc_str_to_wib(now_s), "author": actor, "note": f"Removed detection from investigation: {str(removed.get('title') or '')[:80]}"}
    ]
    upsert_case(ch_insert, cur)
    return get_case(ch_query, case_id)


def delete_case(ch_query, case_id):
    """Delete an investigation case synchronously from ClickHouse."""
    ch_query(
        "ALTER TABLE rastrosoc.cases DELETE WHERE case_id = {cid:String} SETTINGS mutations_sync = 1",
        {"cid": str(case_id)},
        fmt=None,
    )
    return True


# ------------------------------------------------------------------ #2 Attack Graph & Entity Risk Scoring (RBA)
def _ip_in_cidrs(ip_str, cidrs):
    if not cidrs:
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in ipaddress.ip_network(c, strict=False) for c in cidrs if c)
    except Exception:
        return True


def compute_entity_risk_scores(ch_query, time_range="24h", tenant_cidrs=None):
    interval = resolve_time_interval(time_range)
    where = f"WHERE a.ts >= now() - INTERVAL {interval}" if interval else ""
    rows = (
        ch_query(
            f"""
            SELECT
                coalesce(nullIf(src_ip, ''), nullIf(source_ip, ''), agent_name) AS entity_ip,
                count() AS alert_count,
                countIf(rule_level >= 12 OR det_risk_score >= 80) AS crit_cnt,
                countIf(rule_level >= 8 AND rule_level < 12) AS high_cnt,
                max(rule_level) AS max_level,
                max(det_risk_score) AS max_det_risk,
                groupUniqArray(lower(source)) AS sources,
                arrayDistinct(arrayFlatten(groupArray(mitre_ids))) AS mitre_ids,
                toString(max(a.ts)) AS last_seen
            FROM rastrosoc.alerts AS a
            {where}
            GROUP BY entity_ip
            HAVING entity_ip != ''
            ORDER BY alert_count DESC
            LIMIT 60
            """
        ).get("data")
        or []
    )
    entities = []
    for r in rows:
        eip = str(r.get("entity_ip") or "")
        if tenant_cidrs and re.match(r"^\d+\.\d+\.\d+\.\d+$", eip) and not _ip_in_cidrs(eip, tenant_cidrs):
            continue
        crit = int(r.get("crit_cnt") or 0)
        high = int(r.get("high_cnt") or 0)
        cnt = int(r.get("alert_count") or 0)
        max_lvl = int(r.get("max_level") or 0)
        max_det = int(r.get("max_det_risk") or 0)
        srcs = sorted({s for s in (r.get("sources") or []) if s})
        mids = sorted({m for m in (r.get("mitre_ids") or []) if m})
        rba = min(
            100,
            max(max_det, max_lvl * 5)
            + crit * 12
            + high * 5
            + len(mids) * 6
            + (15 if len(srcs) > 1 else 0)
            + min(15, cnt // 5),
        )
        tier = "CRITICAL" if rba >= 80 else ("HIGH" if rba >= 55 else ("MEDIUM" if rba >= 30 else "LOW"))
        entities.append(
            {
                "entity_ip": eip,
                "rba_score": int(rba),
                "risk_tier": tier,
                "alert_count": cnt,
                "critical_count": crit,
                "high_count": high,
                "max_level": max_lvl,
                "sources": srcs,
                "mitre_ids": mids[:12],
                "last_seen": r.get("last_seen"),
                "last_seen_wib": utc_str_to_wib(r.get("last_seen")),
            }
        )
    entities.sort(key=lambda x: (x["rba_score"], x["alert_count"]), reverse=True)
    return entities[:30]


def build_attack_graph(ch_query, entity_ip="", incident_id="", time_range="7d", theme="dark"):
    events = []
    if incident_id:
        rows = (
            ch_query(
                "SELECT timeline_json FROM rastrosoc.correlated_incidents AS ci FINAL WHERE incident_id = {iid:String} LIMIT 1",
                {"iid": incident_id},
            ).get("data")
            or []
        )
        if rows:
            try:
                events = json.loads(rows[0].get("timeline_json") or "[]")
            except Exception:
                events = []

    if not events:
        interval = resolve_time_interval(time_range)
        clauses = []
        params = {}
        if interval:
            clauses.append(f"a.ts >= now() - INTERVAL {interval}")
        if entity_ip:
            parts = [p.strip() for p in entity_ip.split("<->") if p.strip()]
            or_cl = []
            for idx, ip in enumerate(parts[:4]):
                k = f"ip{idx}"
                params[k] = ip
                or_cl.append(f"(src_ip = {{{k}:String}} OR dst_ip = {{{k}:String}} OR source_ip = {{{k}:String}})")
            if or_cl:
                clauses.append("(" + " OR ".join(or_cl) + ")")
        where = "WHERE " + " AND ".join(clauses) if clauses else ""
        events = (
            ch_query(
                f"""
                SELECT
                    toString(a.ts) AS ts, source, source_ip, src_ip, dst_ip, agent_name,
                    rule_id, rule_level, if(det_title != '', det_title, rule_description) AS title, mitre_ids
                FROM rastrosoc.alerts AS a
                {where}
                ORDER BY a.ts DESC
                LIMIT 120
                """,
                params,
            ).get("data")
            or []
        )

    nodes_map = {}
    edges_map = {}

    def add_node(nid, label, kind, sublabel=""):
        if nid not in nodes_map and len(nodes_map) < 40:
            nodes_map[nid] = {"id": nid, "label": label, "kind": kind, "sublabel": sublabel}

    def add_edge(src_id, dst_id):
        if src_id in nodes_map and dst_id in nodes_map:
            key = (src_id, dst_id)
            edges_map[key] = edges_map.get(key, 0) + 1

    for ev in events:
        src_type = str(ev.get("source") or "endpoint").lower()
        sens_ip = str(ev.get("source_ip") or ("10.100.31.101" if src_type == "ndr" else "10.100.31.111"))
        sens_id = f"sens:{src_type}:{sens_ip}"
        add_node(sens_id, f"{src_type.upper()} Sensor", "sensor", sens_ip)

        raw_agent = re.sub(r"\bwazuh\b", "rastro-core", str(ev.get("agent_name") or ""), flags=re.IGNORECASE)
        raw_title = re.sub(r"\bwazuh\b", "Rastro", str(ev.get("title") or ""), flags=re.IGNORECASE)
        s_ip = str(ev.get("src_ip") or ev.get("entity_ip") or raw_agent or sens_ip)
        s_ip = re.sub(r"\bwazuh\b", "rastro-core", s_ip, flags=re.IGNORECASE)
        d_ip = str(ev.get("dst_ip") or raw_agent or "internal-host")
        src_node_id = f"src:{s_ip}"
        dst_node_id = f"dst:{d_ip}"
        add_node(src_node_id, s_ip, "source", f"Max L{ev.get('rule_level', 0)}")
        add_node(dst_node_id, d_ip, "destination", raw_title[:24])

        add_edge(sens_id, src_node_id)
        add_edge(src_node_id, dst_node_id)

        mids = ev.get("mitre_ids") or []
        if mids:
            for mid in mids[:2]:
                mid_id = f"mitre:{mid}"
                add_node(mid_id, mid, "mitre", raw_title[:24])
                add_edge(dst_node_id, mid_id)
        else:
            rule_lbl = f"Rule {ev.get('rule_id', '')}"
            mid_id = f"mitre:{rule_lbl}"
            add_node(mid_id, rule_lbl, "mitre", raw_title[:24])
            add_edge(dst_node_id, mid_id)

    nodes = list(nodes_map.values())
    edges = [{"from": k[0], "to": k[1], "count": v} for k, v in edges_map.items()]
    svg = render_attack_graph_svg(nodes, edges, theme=theme)
    return {"nodes": nodes, "edges": edges, "svg": svg, "events_sampled": len(events)}


# ------------------------------------------------------------------ #3 IOC Watchlist & Retroactive Sweep
def _classify_ioc(val):
    v = val.strip()
    try:
        ipaddress.ip_address(v)
        return "ip"
    except Exception:
        pass
    if re.match(r"^[a-fA-F0-9]{32}$", v) or re.match(r"^[a-fA-F0-9]{40}$", v) or re.match(r"^[a-fA-F0-9]{64}$", v):
        return "hash"
    if re.match(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$", v):
        return "domain"
    return "keyword"


def parse_ioc_payload(raw_text, feed_source="manual", default_severity="high"):
    """Parse plain lines, CSV, STIX 2.1 bundle JSON, or MISP attribute JSON into IOC records."""
    items = []
    txt = str(raw_text or "").strip()
    if not txt:
        return items

    if txt.startswith("{") or txt.startswith("["):
        try:
            obj = json.loads(txt)
            # STIX 2.1 Bundle
            if isinstance(obj, dict) and isinstance(obj.get("objects"), list):
                for st in obj["objects"]:
                    if st.get("type") == "indicator":
                        pat = str(st.get("pattern") or "")
                        m = re.search(r"value\s*=\s*'([^']+)'", pat)
                        if m:
                            val = m.group(1).strip()
                            items.append({"ioc_value": val, "ioc_type": _classify_ioc(val), "feed_source": feed_source or "stix2", "severity": default_severity, "notes": str(st.get("name") or "")})
                return items
            # MISP JSON
            attrs = obj.get("Attribute") or (obj.get("Event") or {}).get("Attribute") if isinstance(obj, dict) else (obj if isinstance(obj, list) else [])
            if isinstance(attrs, list):
                for a in attrs:
                    val = str((a or {}).get("value") or (a or {}).get("ioc_value") or "").strip()
                    if val:
                        items.append({"ioc_value": val, "ioc_type": _classify_ioc(val), "feed_source": feed_source or "misp", "severity": str((a or {}).get("severity") or default_severity), "notes": str((a or {}).get("comment") or (a or {}).get("notes") or "")})
                return items
        except Exception:
            pass

    reader = csv.reader(io.StringIO(txt))
    for row in reader:
        if not row:
            continue
        first = row[0].strip()
        if not first or first.startswith("#") or first.lower() in ("ioc", "ioc_value", "indicator", "value"):
            continue
        itype = row[1].strip().lower() if len(row) > 1 and row[1].strip() else _classify_ioc(first)
        sev = row[2].strip().lower() if len(row) > 2 and row[2].strip() else default_severity
        notes = row[3].strip() if len(row) > 3 else ""
        items.append({"ioc_value": first, "ioc_type": itype, "feed_source": feed_source, "severity": sev, "notes": notes})
    return items


def list_iocs(ch_query, tenant_id=None):
    where = "WHERE w.tenant_id = {tid:String}" if (tenant_id and tenant_id != "*") else ""
    params = {"tid": tenant_id} if where else {}
    rows = (
        ch_query(
            f"""
            SELECT
                ioc_id, tenant_id, toString(w.added_at) AS added_at, ioc_type, ioc_value,
                feed_source, severity, confidence, tags, notes,
                if(isNull(w.last_swept_at), '', toString(assumeNotNull(w.last_swept_at))) AS last_swept_at,
                hit_count
            FROM rastrosoc.ioc_watchlist AS w FINAL
            {where}
            ORDER BY w.added_at DESC
            LIMIT 200
            """,
            params,
        ).get("data")
        or []
    )
    for r in rows:
        r["added_at_wib"] = utc_str_to_wib(r.get("added_at"))
        r["last_swept_wib"] = utc_str_to_wib(r.get("last_swept_at")) if r.get("last_swept_at") else ""
    return rows


def add_iocs(ch_insert, items, tenant_id="rastro-hq"):
    now_s = _utc_ms_now()
    rows = []
    for it in items:
        val = str(it.get("ioc_value") or "").strip()
        if not val:
            continue
        rows.append(
            {
                "ioc_id": "ioc-" + hashlib.sha1(val.encode()).hexdigest()[:12],
                "tenant_id": tenant_id or "rastro-hq",
                "added_at": now_s,
                "ioc_type": it.get("ioc_type") or _classify_ioc(val),
                "ioc_value": val,
                "feed_source": it.get("feed_source") or "manual",
                "severity": (it.get("severity") or "high").lower(),
                "confidence": int(it.get("confidence") or 85),
                "tags": json.dumps(it.get("tags") or []),
                "notes": str(it.get("notes") or "")[:300],
                "last_swept_at": None,
                "hit_count": int(it.get("hit_count") or 0),
            }
        )
    if rows:
        ch_insert("rastrosoc.ioc_watchlist", rows)
    return len(rows)


def delete_ioc(ch_query, ioc_value):
    ch_query(
        "ALTER TABLE rastrosoc.ioc_watchlist DELETE WHERE ioc_value = {val:String} SETTINGS mutations_sync = 1",
        {"val": ioc_value},
        fmt=None,
    )
    return True


def run_ioc_sweep(ch_query, ch_insert, ioc_values=None, time_range="30d", tenant_id="rastro-hq"):
    watchlist = list_iocs(ch_query, tenant_id=None)
    if ioc_values:
        targets = [{"ioc_value": v.strip(), "ioc_type": _classify_ioc(v)} for v in ioc_values if v.strip()]
    else:
        targets = watchlist

    if not targets:
        return {"sweep_id": "", "range": time_range, "iocs_checked": 0, "total_hits": 0, "matches": []}

    interval = resolve_time_interval(time_range)
    rng_sql = f"AND a.ts >= now() - INTERVAL {interval}" if interval else ""

    matches = []
    total_hits = 0
    now_s = _utc_ms_now()
    upd_rows = []

    wl_by_val = {w["ioc_value"]: w for w in watchlist}

    for t in targets[:50]:
        val = t["ioc_value"]
        res = (
            ch_query(
                f"""
                SELECT
                    toString(a.ts) AS ts, alert_id, source, source_ip, src_ip, dst_ip,
                    rule_id, rule_level, if(det_title != '', det_title, rule_description) AS title
                FROM rastrosoc.alerts AS a
                WHERE (
                    src_ip = {{val:String}} OR dst_ip = {{val:String}} OR source_ip = {{val:String}}
                    OR positionCaseInsensitive(full_log, {{val:String}}) > 0
                    OR positionCaseInsensitive(det_title, {{val:String}}) > 0
                ) {rng_sql}
                ORDER BY a.ts DESC
                LIMIT 25
                """,
                {"val": val},
            ).get("data")
            or []
        )
        cnt = len(res)
        if cnt > 0:
            total_hits += cnt
            for h in res:
                h["ts_wib"] = utc_str_to_wib(h.get("ts"))
            matches.append({"ioc_value": val, "ioc_type": t.get("ioc_type"), "hit_count": cnt, "sample_hits": res[:8]})

        if val in wl_by_val:
            orig = wl_by_val[val]
            upd_rows.append(
                {
                    "ioc_id": orig["ioc_id"],
                    "tenant_id": orig.get("tenant_id") or tenant_id,
                    "added_at": now_s,
                    "ioc_type": orig["ioc_type"],
                    "ioc_value": val,
                    "feed_source": orig.get("feed_source") or "manual",
                    "severity": orig.get("severity") or "high",
                    "confidence": int(orig.get("confidence") or 85),
                    "tags": orig.get("tags") or "[]",
                    "notes": orig.get("notes") or "",
                    "last_swept_at": now_s,
                    "hit_count": cnt,
                }
            )

    if upd_rows:
        ch_insert("rastrosoc.ioc_watchlist", upd_rows)

    sweep_id = "swp-" + uuid.uuid4().hex[:10]
    ch_insert(
        "rastrosoc.ioc_sweeps",
        [
            {
                "ts": now_s,
                "sweep_id": sweep_id,
                "tenant_id": tenant_id or "rastro-hq",
                "range_used": time_range,
                "iocs_checked": len(targets[:50]),
                "total_hits": total_hits,
                "matched_json": json.dumps(matches, ensure_ascii=False)[:15000],
            }
        ],
    )
    return {
        "sweep_id": sweep_id,
        "swept_at_wib": utc_str_to_wib(now_s),
        "range": time_range,
        "iocs_checked": len(targets[:50]),
        "total_hits": total_hits,
        "matches": matches,
    }


# ------------------------------------------------------------------ #4 Sigma YAML Importer & Historical Dry-Run
_SIGMA_TACTIC_MAP = {
    "reconnaissance": "TA0043",
    "resource_development": "TA0042",
    "initial_access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege_escalation": "TA0004",
    "defense_evasion": "TA0005",
    "credential_access": "TA0006",
    "discovery": "TA0007",
    "lateral_movement": "TA0008",
    "collection": "TA0009",
    "command_and_control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}


def parse_sigma_yaml(yaml_text):
    """Parse standard Sigma YAML rule into a RastroSOC correlation/retrospection rule + dry-run readiness."""
    doc = yaml.safe_load(yaml_text or "")
    if not isinstance(doc, dict):
        raise ValueError("Invalid Sigma YAML document (expected mapping).")

    title = str(doc.get("title") or "Imported Sigma Rule").strip()
    desc = str(doc.get("description") or "").strip()
    lvl_raw = str(doc.get("level") or "high").lower()
    sev = "critical" if lvl_raw == "critical" else ("high" if lvl_raw in ("high", "medium") else "medium")

    techniques = []
    tactics = []
    for tg in doc.get("tags") or []:
        t = str(tg).strip().lower()
        if t.startswith("attack.t"):
            techniques.append(t.replace("attack.", "").upper())
        elif t.startswith("attack."):
            slug = t.replace("attack.", "")
            if slug in _SIGMA_TACTIC_MAP:
                tactics.append(_SIGMA_TACTIC_MAP[slug])

    logsource = doc.get("logsource") or {}
    cat = str(logsource.get("category") or logsource.get("product") or "").lower()
    sources = ["ndr"] if any(x in cat for x in ("network", "firewall", "zeek", "extrahop", "dns")) else (["endpoint"] if any(x in cat for x in ("windows", "linux", "sysmon", "process")) else [])

    det = doc.get("detection") or {}
    keywords = []

    def _collect_vals(node):
        if isinstance(node, str) and node.strip():
            keywords.append(node.strip().strip("*"))
        elif isinstance(node, list):
            for x in node:
                _collect_vals(x)
        elif isinstance(node, dict):
            for k, v in node.items():
                if k != "condition":
                    _collect_vals(v)

    _collect_vals(det)
    query_kw = keywords[0] if keywords else ""

    rule = {
        "id": "sigma-" + re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:20] + "-" + uuid.uuid4().hex[:4],
        "name": f"[Sigma] {title}",
        "description": desc or f"Imported from Sigma (keywords: {', '.join(keywords[:4])})",
        "enabled": True,
        "rule_type": "threshold",
        "severity": sev,
        "window_minutes": 60,
        "min_events": 2,
        "min_distinct_tactics": 1,
        "min_distinct_sources": 1,
        "min_rule_level": 3,
        "match_sources": sources,
        "match_tactics": sorted(set(tactics)),
        "match_techniques": sorted(set(techniques)),
        "match_rule_ids": [],
        "match_query": query_kw,
    }
    return {"ok": True, "rule": rule, "extracted_keywords": keywords[:8]}


def preview_correlation_rule(ch_query, rule_dict, time_range="30d"):
    res = run_retrospection(ch_query, lambda *_a, **_kw: None, [rule_dict], time_range=time_range, save=False)
    cnt = int(res.get("incidents_found") or 0)
    noise = "HIGH (Likely noisy — tighten filters)" if cnt > 25 else ("MEDIUM (Moderate volume)" if cnt > 5 else "LOW (High signal precision)")
    return {**res, "preview": True, "noise_rating": noise}


# ------------------------------------------------------------------ #5 Sensor Heartbeat & Silence Watchdog
def check_sensor_heartbeats(ch_query, ch_insert, silence_threshold_minutes=30):
    rows = (
        ch_query(
            """
            SELECT
                if(source_ip != '', source_ip, agent_name) AS sip,
                any(lower(source)) AS stype,
                toString(max(a.ts)) AS last_ts,
                countIf(a.ts >= now() - INTERVAL 1 HOUR) AS cnt_1h,
                countIf(a.ts >= now() - INTERVAL 24 HOUR) AS cnt_24h,
                dateDiff('minute', max(a.ts), now()) AS silence_min
            FROM rastrosoc.alerts AS a
            GROUP BY sip
            HAVING sip != ''
            ORDER BY silence_min ASC
            LIMIT 50
            """
        ).get("data")
        or []
    )
    now_s = _utc_ms_now()
    sensors = []
    db_rows = []
    for r in rows:
        sil = max(0, int(r.get("silence_min") or 0))
        status = "ONLINE" if sil <= 15 else ("DEGRADED" if sil <= int(silence_threshold_minutes) else "SILENT")
        rec = {
            "source_ip": r["sip"],
            "source_type": r["stype"],
            "last_event_ts": r["last_ts"],
            "last_event_wib": utc_str_to_wib(r["last_ts"]),
            "events_1h": int(r.get("cnt_1h") or 0),
            "events_24h": int(r.get("cnt_24h") or 0),
            "silence_minutes": sil,
            "status": status,
        }
        sensors.append(rec)
        db_rows.append(
            {
                "checked_at": now_s,
                "source_ip": rec["source_ip"],
                "source_type": rec["source_type"],
                "last_event_ts": _parse_dt_utc_str(rec["last_event_ts"]) or now_s,
                "events_1h": rec["events_1h"],
                "events_24h": rec["events_24h"],
                "silence_minutes": sil,
                "status": status,
            }
        )
    if db_rows:
        ch_insert("rastrosoc.sensor_heartbeats", db_rows)
    return {
        "checked_at_wib": utc_str_to_wib(now_s),
        "threshold_minutes": int(silence_threshold_minutes),
        "online": sum(1 for s in sensors if s["status"] == "ONLINE"),
        "degraded": sum(1 for s in sensors if s["status"] == "DEGRADED"),
        "silent": sum(1 for s in sensors if s["status"] == "SILENT"),
        "sensors": sensors,
    }


# ------------------------------------------------------------------ #6 Live Containment Connectors & Telegram HITL
DEFAULT_CONNECTORS = [
    {"id": "fortigate-api", "name": "FortiGate Firewall REST", "type": "firewall_block", "base_url": "", "api_key": "", "enabled": False, "mode": "live", "notes": "Block malicious IP via FortiOS REST API"},
    {"id": "paloalto-api", "name": "Palo Alto NGFW XML/REST", "type": "firewall_block", "base_url": "", "api_key": "", "enabled": False, "mode": "live", "notes": "Dynamic Address Group containment"},
    {"id": "mikrotik-rest", "name": "MikroTik RouterOS v7 REST", "type": "firewall_block", "base_url": "", "api_key": "", "enabled": False, "mode": "live", "notes": "Add IP to /ip/firewall/address-list"},
    {"id": "endpoint-active-response", "name": "Rastro Endpoint Active Response", "type": "isolate_host", "base_url": "https://127.0.0.1:55000", "api_key": "", "enabled": True, "mode": "live", "notes": "Host containment via endpoint management API"},
    {"id": "generic-webhook", "name": "Generic SOAR / ITSM Webhook", "type": "webhook", "base_url": "", "api_key": "", "enabled": False, "mode": "live", "notes": "Forward approved actions to Jira / TheHive / webhook"},
]


def execute_live_containment(action_type, target, approval_id, actor, cfg):
    """Execute approved containment action across matching enabled connectors."""
    connectors = cfg.get("response_connectors") or DEFAULT_CONNECTORS
    global_mode = (cfg.get("policy") or {}).get("response_execution_mode", "live")
    if global_mode != "live":
        return f"paused: response execution set to {global_mode} ({action_type} -> {target})"
    want_types = (
        {"firewall_block", "webhook"}
        if "block" in action_type
        else ({"isolate_host", "webhook"} if "isolate" in action_type else {"webhook"})
    )
    results = []
    for c in connectors:
        if not c.get("enabled") or c.get("type") not in want_types:
            continue
        if c.get("mode") not in (None, "", "live"):
            results.append(f"{c['id']}: paused (mode={c.get('mode')})")
            continue
        if not c.get("base_url"):
            results.append(f"{c['id']}: skipped (no base_url configured)")
            continue
        try:
            payload = {"approval_id": approval_id, "action": action_type, "target": target, "approved_by": actor}
            r, auth_meta = authenticated_request(
                "POST",
                c["base_url"],
                c,
                headers={"Content-Type": "application/json"},
                json_body=payload,
                verify=bool(c.get("verify_tls", False)),
                timeout=8,
            )
            results.append(f"{c['id']}: live HTTP {r.status_code} ({auth_meta.get('auth_type','none')})")
        except Exception as e:
            results.append(f"{c['id']}: error {str(e)[:80]}")
    if not results:
        results.append(f"no enabled containment connector configured for {action_type} -> {target}")
    return " | ".join(results)


def send_telegram_hitl_card(approval_item, cfg):
    ncfg = cfg.get("notifications") or {}
    acfg = cfg.get("automation") or {}
    tok = (ncfg.get("telegram_bot_token") or "").strip()
    cid = (ncfg.get("telegram_chat_id") or "").strip()
    if not (tok and cid and acfg.get("telegram_interactive_hitl")):
        return False
    aid = approval_item.get("id", "")
    msg = (
        f"🚨 *RastroSOC — HITL Approval Required*\n"
        f"Action: `{approval_item.get('action_type')}` on `{approval_item.get('target')}`\n"
        f"Title: {approval_item.get('title')}\n"
        f"AI Verdict: {approval_item.get('ai_verdict')} ({approval_item.get('ai_confidence')}%)"
    )
    markup = {
        "inline_keyboard": [[
            {"text": "✅ Approve", "callback_data": f"hitl:approve:{aid}"},
            {"text": "❌ Reject", "callback_data": f"hitl:reject:{aid}"},
        ]]
    }
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{tok}/sendMessage",
            json={"chat_id": cid, "text": msg, "parse_mode": "Markdown", "reply_markup": markup},
            timeout=6,
        )
        return r.ok
    except Exception:
        return False
