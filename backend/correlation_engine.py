#!/usr/bin/env python3
"""RastroSOC: WIB Timezone Utilities, Stacked Timeline Builder & Retrospection Correlation Engine."""
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone

from mitre_seams import MITRE_TACTICS, resolve_time_interval

WIB_TZ = timezone(timedelta(hours=7))

# Reverse-map MITRE technique IDs -> [(tactic_id, tactic_name), ...]
TECHNIQUE_TO_TACTICS = {}
TACTIC_NAME_MAP = {}
for _tid, _tname, _techs in MITRE_TACTICS:
    if _tid:
        TACTIC_NAME_MAP[_tid] = _tname
    for _tech in _techs:
        _tech_id = _tech[0] if isinstance(_tech, (tuple, list)) else (_tech.get("id", "") if isinstance(_tech, dict) else str(_tech))
        if _tech_id:
            TECHNIQUE_TO_TACTICS.setdefault(_tech_id.upper(), []).append((_tid, _tname))

# ExtraHop category / Wazuh group -> fallback MITRE Tactic mapping when technique ID is absent
CATEGORY_TACTIC_HINTS = {
    "sec.recon": ["TA0043", "TA0007"],
    "recon": ["TA0043"],
    "sec.c2": ["TA0011"],
    "c2": ["TA0011"],
    "sec.exfil": ["TA0010"],
    "exfil": ["TA0010"],
    "sec.lateral": ["TA0008"],
    "lateral": ["TA0008"],
    "sec.credential": ["TA0006"],
    "credential": ["TA0006"],
    "sec.exploit": ["TA0001", "TA0002"],
    "exploit": ["TA0001", "TA0002"],
    "sec.ransomware": ["TA0040"],
    "sec.dos": ["TA0040"],
    "sec.ids": ["TA0011", "TA0001"],
    "authentication_failed": ["TA0006"],
    "authentication_success": ["TA0001", "TA0004"],
    "pam": ["TA0004", "TA0006"],
    "sudo": ["TA0004"],
    "syscheck": ["TA0003", "TA0005"],
}


DEFAULT_CORRELATION_RULES = [
    {
        "id": "corr-killchain-progression",
        "name": "Multi-Tactic Kill-Chain Progression",
        "description": "Same host/IP triggers alerts spanning 2+ distinct MITRE ATT&CK tactics within 2 hours.",
        "enabled": True,
        "rule_type": "mitre_chain",
        "severity": "critical",
        "window_minutes": 120,
        "min_events": 3,
        "min_distinct_tactics": 2,
        "min_distinct_sources": 1,
        "match_sources": [],
        "match_tactics": [],
        "match_techniques": [],
        "match_rule_ids": [],
        "match_query": "",
        "min_rule_level": 3,
    },
    {
        "id": "corr-ndr-endpoint-bridge",
        "name": "Cross-Source NDR & Endpoint Attack Bridge",
        "description": "Correlates ExtraHop NDR network detections with Endpoint/EDR alerts on the same asset or subnet.",
        "enabled": True,
        "rule_type": "cross_source",
        "severity": "critical",
        "window_minutes": 60,
        "min_events": 2,
        "min_distinct_tactics": 1,
        "min_distinct_sources": 2,
        "match_sources": ["ndr", "endpoint"],
        "match_tactics": [],
        "match_techniques": [],
        "match_rule_ids": [],
        "match_query": "",
        "min_rule_level": 3,
    },
    {
        "id": "corr-priv-esc-lateral",
        "name": "Credential Access / PrivEsc -> Lateral Movement",
        "description": "Retrospects Credential Access or Privilege Escalation (TA0006/TA0004) followed by Discovery or Lateral Movement (TA0007/TA0008).",
        "enabled": True,
        "rule_type": "sequence",
        "severity": "critical",
        "window_minutes": 90,
        "min_events": 2,
        "min_distinct_tactics": 2,
        "min_distinct_sources": 1,
        "stage_a_tactics": ["TA0006", "TA0004", "TA0001"],
        "stage_b_tactics": ["TA0008", "TA0007"],
        "match_sources": [],
        "match_tactics": [],
        "match_techniques": [],
        "match_rule_ids": [],
        "match_query": "",
        "min_rule_level": 3,
    },
    {
        "id": "corr-repeated-ndr-campaign",
        "name": "Repeated NDR Detection Burst",
        "description": "3+ ExtraHop NDR detections on the same entity IP within 3 hours.",
        "enabled": True,
        "rule_type": "threshold",
        "severity": "high",
        "window_minutes": 180,
        "min_events": 3,
        "min_distinct_tactics": 1,
        "min_distinct_sources": 1,
        "match_sources": ["ndr"],
        "match_tactics": [],
        "match_techniques": [],
        "match_rule_ids": [],
        "match_query": "",
        "min_rule_level": 5,
    },
    {
        "id": "corr-recon-c2-exfil",
        "name": "Recon / Initial Access -> C2 or Exfiltration",
        "description": "Reconnaissance or Initial Access (TA0043/TA0001) followed by Command & Control, Exfiltration, or Impact (TA0011/TA0010/TA0040).",
        "enabled": True,
        "rule_type": "sequence",
        "severity": "high",
        "window_minutes": 180,
        "min_events": 2,
        "min_distinct_tactics": 2,
        "min_distinct_sources": 1,
        "stage_a_tactics": ["TA0043", "TA0001"],
        "stage_b_tactics": ["TA0011", "TA0010", "TA0040"],
        "match_sources": [],
        "match_tactics": [],
        "match_techniques": [],
        "match_rule_ids": [],
        "match_query": "",
        "min_rule_level": 3,
    },
    {
        "id": "corr-high-sev-cluster",
        "name": "High & Critical Severity Alert Cluster",
        "description": "3+ High or Critical severity alerts (level >= 8) occurring within a 60-minute window.",
        "enabled": True,
        "rule_type": "threshold",
        "severity": "high",
        "window_minutes": 60,
        "min_events": 3,
        "min_distinct_tactics": 1,
        "min_distinct_sources": 1,
        "match_sources": [],
        "match_tactics": [],
        "match_techniques": [],
        "match_rule_ids": [],
        "match_query": "",
        "min_rule_level": 8,
    },
]


def parse_utc_ts(ts_str):
    """Parse common ClickHouse/ISO UTC timestamp strings into aware UTC datetime."""
    if not ts_str:
        return None
    if isinstance(ts_str, datetime):
        return ts_str.replace(tzinfo=timezone.utc) if ts_str.tzinfo is None else ts_str.astimezone(timezone.utc)
    s = str(ts_str).strip()
    if not s or s.startswith("1970-01-01"):
        return None
    if s.endswith(" WIB"):
        s = s[:-4].strip()
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
            try:
                return datetime.strptime(s, fmt).replace(tzinfo=WIB_TZ).astimezone(timezone.utc)
            except ValueError:
                pass
    s_norm = s.replace("T", " ").rstrip("Z")
    if "+" in s_norm and len(s_norm) > 19:
        try:
            return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
        except ValueError:
            pass
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(s_norm[:26], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    except Exception:
        return None


def utc_str_to_wib(ts_str, include_tz=True):
    """Convert a UTC timestamp string to WIB (Asia/Jakarta, UTC+7) formatted string."""
    if not ts_str:
        return ""
    s = str(ts_str).strip()
    if s.endswith(" WIB"):
        return s
    dt = parse_utc_ts(s)
    if not dt:
        return s
    if dt.year >= 9999:
        return "Always Online (Core)"
    try:
        wib_dt = dt.astimezone(WIB_TZ)
        formatted = wib_dt.strftime("%Y-%m-%d %H:%M:%S")
        return f"{formatted} WIB" if include_tz else formatted
    except OverflowError:
        return s


def _floor_wib(dt_wib, step_seconds):
    if step_seconds == 86400:
        return dt_wib.replace(hour=0, minute=0, second=0, microsecond=0)
    if step_seconds == 21600:
        h = (dt_wib.hour // 6) * 6
        return dt_wib.replace(hour=h, minute=0, second=0, microsecond=0)
    if step_seconds == 3600:
        return dt_wib.replace(minute=0, second=0, microsecond=0)
    if step_seconds == 900:
        m = (dt_wib.minute // 15) * 15
        return dt_wib.replace(minute=m, second=0, microsecond=0)
    if step_seconds == 300:
        m = (dt_wib.minute // 5) * 5
        return dt_wib.replace(minute=m, second=0, microsecond=0)
    if step_seconds == 60:
        return dt_wib.replace(second=0, microsecond=0)
    return dt_wib.replace(minute=0, second=0, microsecond=0)


def build_wib_timeline(ch_query, where_sql, params, time_range="24h"):
    """Build contiguous zero-filled WIB time buckets with severity stack counts."""
    now_wib = datetime.now(WIB_TZ)
    tr = (time_range or "24h").lower()
    m_days = re.match(r"^(\d{1,2})d$", tr)

    if tr == "15m":
        step_sec = 60
        slots = 15
        ch_bucket = "formatDateTime(toStartOfMinute(toTimeZone(a.ts, 'Asia/Jakarta')), '%Y-%m-%d %H:%i:%S')"
        label_fmt = "%H:%M"
    elif tr == "1h":
        step_sec = 300
        slots = 13
        ch_bucket = "formatDateTime(toStartOfFiveMinutes(toTimeZone(a.ts, 'Asia/Jakarta')), '%Y-%m-%d %H:%i:%S')"
        label_fmt = "%H:%M"
    elif tr == "6h":
        step_sec = 900
        slots = 25
        ch_bucket = "formatDateTime(toStartOfFifteenMinutes(toTimeZone(a.ts, 'Asia/Jakarta')), '%Y-%m-%d %H:%i:%S')"
        label_fmt = "%H:%M"
    elif tr == "7d":
        step_sec = 21600
        slots = 29
        ch_bucket = "formatDateTime(toStartOfInterval(toTimeZone(a.ts, 'Asia/Jakarta'), INTERVAL 6 HOUR), '%Y-%m-%d %H:%i:%S')"
        label_fmt = "%m-%d %H:%M"
    elif tr in ("14d", "21d", "30d", "all") or (m_days and 2 <= int(m_days.group(1)) <= 90):
        step_sec = 86400
        slots = int(m_days.group(1)) if m_days else 30
        ch_bucket = "formatDateTime(toStartOfDay(toTimeZone(a.ts, 'Asia/Jakarta')), '%Y-%m-%d %H:%i:%S')"
        label_fmt = "%m-%d"
    else:
        step_sec = 3600
        slots = 24
        ch_bucket = "formatDateTime(toStartOfHour(toTimeZone(a.ts, 'Asia/Jakarta')), '%Y-%m-%d %H:%i:%S')"
        label_fmt = "%H:00"

    sql = f"""
        SELECT
            {ch_bucket} AS bucket_key,
            count() AS total,
            countIf(a.rule_level >= 12) AS critical,
            countIf(a.rule_level >= 8 AND a.rule_level < 12) AS high,
            countIf(a.rule_level >= 5 AND a.rule_level < 8) AS medium,
            countIf(a.rule_level < 5) AS low
        FROM rastrosoc.alerts AS a
        {where_sql}
        GROUP BY bucket_key
        ORDER BY bucket_key ASC
        LIMIT 120
    """
    rows = ch_query(sql, params).get("data") or []
    by_key = {}
    for r in rows:
        k = str(r.get("bucket_key") or "").strip()
        if k:
            by_key[k] = {
                "total": int(r.get("total", 0)),
                "critical": int(r.get("critical", 0)),
                "high": int(r.get("high", 0)),
                "medium": int(r.get("medium", 0)),
                "low": int(r.get("low", 0)),
            }

    end_slot = _floor_wib(now_wib, step_sec)
    start_slot = end_slot - timedelta(seconds=step_sec * (slots - 1))

    # For 'all', expand range if older rows exist within reasonable display span (up to 60 days)
    if tr == "all" and by_key:
        try:
            earliest_dt = datetime.strptime(min(by_key.keys()), "%Y-%m-%d %H:%M:%S").replace(tzinfo=WIB_TZ)
            latest_dt = datetime.strptime(max(by_key.keys()), "%Y-%m-%d %H:%M:%S").replace(tzinfo=WIB_TZ)
            if latest_dt > end_slot:
                end_slot = latest_dt
            span_days = (end_slot - earliest_dt).days + 1
            if 1 <= span_days <= 60:
                start_slot = min(start_slot, earliest_dt)
                slots = max(slots, (end_slot - start_slot).days + 1)
        except Exception:
            pass

    timeline = []
    cur = start_slot
    for _ in range(slots):
        key = cur.strftime("%Y-%m-%d %H:%M:%S")
        counts = by_key.get(key, {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        timeline.append(
            {
                "bucket_wib": f"{key} WIB",
                "label": cur.strftime(label_fmt),
                "total": counts["total"],
                "critical": counts["critical"],
                "high": counts["high"],
                "medium": counts["medium"],
                "low": counts["low"],
            }
        )
        cur = cur + timedelta(seconds=step_sec)

    return timeline


def _extract_event_tactics(row):
    tactics = set()
    for mid in row.get("mitre_ids") or []:
        m_up = str(mid).strip().upper()
        if not m_up:
            continue
        hits = TECHNIQUE_TO_TACTICS.get(m_up) or TECHNIQUE_TO_TACTICS.get(m_up.split(".")[0]) or []
        for tid, _tname in hits:
            tactics.add(tid)
    cat = str(row.get("det_category") or "").lower()
    for key, tids in CATEGORY_TACTIC_HINTS.items():
        if key in cat:
            tactics.update(tids)
    for grp in row.get("rule_groups") or []:
        g = str(grp).lower()
        for key, tids in CATEGORY_TACTIC_HINTS.items():
            if key in g:
                tactics.update(tids)
    return sorted(tactics)


def _normalize_source(src):
    s = str(src or "endpoint").lower()
    if s in ("extrahop", "ndr"):
        return "ndr"
    if s in ("wazuh", "endpoint", "edr"):
        return "endpoint"
    return s


def _subnet24(ip):
    m = re.match(r"^(\d+\.\d+\.\d+)\.\d+$", str(ip or "").strip())
    return f"{m.group(1)}.0/24" if m else ""


def _enrich_events(raw_rows):
    events = []
    for r in raw_rows:
        dt = parse_utc_ts(r.get("ts"))
        if not dt:
            continue
        src_ip = str(r.get("src_ip") or "").strip()
        dst_ip = str(r.get("dst_ip") or "").strip()
        source_ip = str(r.get("source_ip") or "").strip()
        agent_name = str(r.get("agent_name") or "").strip()
        norm_src = _normalize_source(r.get("source"))
        entity_ip = src_ip or source_ip or dst_ip or agent_name or "unknown"
        tactics = _extract_event_tactics(r)
        title = str(r.get("det_title") or r.get("rule_description") or f"Rule {r.get('rule_id', '')}")
        events.append(
            {
                "dt": dt,
                "ts": str(r.get("ts") or ""),
                "ts_wib": utc_str_to_wib(r.get("ts")),
                "alert_id": str(r.get("alert_id") or ""),
                "source": norm_src,
                "source_ip": source_ip,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "agent_name": agent_name,
                "entity_ip": entity_ip,
                "subnet": _subnet24(entity_ip) or _subnet24(source_ip) or "local",
                "rule_id": str(r.get("rule_id") or ""),
                "rule_level": int(r.get("rule_level") or 0),
                "det_risk_score": int(r.get("det_risk_score") or 0),
                "det_category": str(r.get("det_category") or ""),
                "title": title,
                "mitre_ids": [str(x).upper() for x in (r.get("mitre_ids") or []) if x],
                "tactics": tactics,
                "full_log": str(r.get("full_log") or "")[:300],
            }
        )
    events.sort(key=lambda x: x["dt"])
    return events


def _matches_rule_filter(ev, rule):
    if int(ev["rule_level"]) < int(rule.get("min_rule_level") or 0):
        return False
    m_sources = [s.lower() for s in (rule.get("match_sources") or []) if s]
    if m_sources and ev["source"] not in m_sources:
        return False
    m_rids = [str(x).strip() for x in (rule.get("match_rule_ids") or []) if str(x).strip()]
    if m_rids and ev["rule_id"] not in m_rids:
        return False
    m_techs = [x.upper() for x in (rule.get("match_techniques") or []) if x]
    if m_techs and not any(any(m.startswith(t) for t in m_techs) for m in ev["mitre_ids"]):
        return False
    m_tactics = [x.upper() for x in (rule.get("match_tactics") or []) if x]
    if m_tactics and not (set(ev["tactics"]) & set(m_tactics)):
        return False
    mq = str(rule.get("match_query") or "").strip().lower()
    if mq:
        blob = f"{ev['title']} {ev['det_category']} {ev['full_log']} {ev['src_ip']} {ev['dst_ip']}".lower()
        if mq not in blob:
            return False
    return True


def _sample_timeline(window_events, max_items=20):
    if len(window_events) <= max_items:
        picked = window_events
    else:
        picked = [window_events[0]]
        seen_ids = {window_events[0]["alert_id"]}
        # Keep tactic transitions and highest severity alerts
        seen_tactic = set(window_events[0]["tactics"])
        seen_src = {window_events[0]["source"]}
        mid = sorted(
            window_events[1:-1],
            key=lambda e: (
                1 if (set(e["tactics"]) - seen_tactic or e["source"] not in seen_src) else 0,
                e["rule_level"],
                e["det_risk_score"],
            ),
            reverse=True,
        )
        for ev in mid:
            if len(picked) >= max_items - 1:
                break
            if ev["alert_id"] not in seen_ids:
                picked.append(ev)
                seen_ids.add(ev["alert_id"])
                seen_tactic.update(ev["tactics"])
                seen_src.add(ev["source"])
        if window_events[-1]["alert_id"] not in seen_ids:
            picked.append(window_events[-1])
        picked.sort(key=lambda e: e["dt"])

    return [
        {
            "alert_id": e["alert_id"],
            "ts": e["ts"],
            "ts_wib": e["ts_wib"],
            "source": e["source"],
            "entity_ip": e["entity_ip"],
            "src_ip": e["src_ip"],
            "dst_ip": e["dst_ip"],
            "agent_name": e["agent_name"],
            "rule_id": e["rule_id"],
            "rule_level": e["rule_level"],
            "det_risk_score": e["det_risk_score"],
            "title": e["title"],
            "mitre_ids": e["mitre_ids"],
            "tactics": e["tactics"],
        }
        for e in picked
    ]


def _build_incident(rule, entity_label, window_events):
    first_ev = window_events[0]
    last_ev = window_events[-1]
    span_seconds = max(0, int((last_ev["dt"] - first_ev["dt"]).total_seconds()))
    sources = sorted({e["source"] for e in window_events})
    hosts = sorted({e["agent_name"] for e in window_events if e["agent_name"]})
    ips = sorted({e["entity_ip"] for e in window_events if e["entity_ip"] and e["entity_ip"] != "unknown"})
    tactics = sorted({t for e in window_events for t in e["tactics"]})
    techniques = sorted({m for e in window_events for m in e["mitre_ids"]})
    max_lvl = max(e["rule_level"] for e in window_events)
    max_det_risk = max(e["det_risk_score"] for e in window_events)
    risk_score = min(
        100,
        max(max_det_risk, max_lvl * 6)
        + min(20, len(tactics) * 5)
        + (10 if len(sources) > 1 else 0),
    )

    rid = str(rule.get("id") or "custom-rule")
    sig = f"{rid}|{entity_label}|{first_ev['ts']}|{len(window_events)}"
    inc_id = "inc-" + hashlib.sha256(sig.encode()).hexdigest()[:14]

    tactic_labels = [f"{tid} ({TACTIC_NAME_MAP.get(tid, tid)})" for tid in tactics]
    top_titles = []
    for e in window_events:
        if e["title"] not in top_titles:
            top_titles.append(e["title"])
        if len(top_titles) >= 3:
            break

    story_summary = (
        f"[{rule['name']}] {len(window_events)} correlated events across {', '.join(s.upper() for s in sources)} "
        f"({', '.join(ips[:3]) or entity_label}) from {first_ev['ts_wib']} to {last_ev['ts_wib']} "
        f"(span {span_seconds}s). Key triggers: {' -> '.join(top_titles)}."
    )

    return {
        "incident_id": inc_id,
        "rule_id": str(rule.get("id") or "custom-rule"),
        "rule_name": rule.get("name") or "Custom Rule",
        "severity": rule.get("severity") or ("critical" if risk_score >= 80 else "high"),
        "entity_ip": entity_label,
        "entity_host": ", ".join(hosts[:3]) or entity_label,
        "sources": sources,
        "mitre_tactics": tactic_labels,
        "mitre_tactic_ids": tactics,
        "mitre_techniques": techniques,
        "event_count": len(window_events),
        "first_seen": first_ev["dt"].strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "last_seen": last_ev["dt"].strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "first_seen_wib": first_ev["ts_wib"],
        "last_seen_wib": last_ev["ts_wib"],
        "span_seconds": span_seconds,
        "risk_score": int(risk_score),
        "story_summary": story_summary,
        "timeline": _sample_timeline(window_events),
        "ai_analysis": "",
        "status": "open",
    }


def _evaluate_rule(rule, events):
    candidates = [e for e in events if _matches_rule_filter(e, rule)]
    if not candidates:
        return []

    rtype = (rule.get("rule_type") or "threshold").lower()
    win_td = timedelta(minutes=max(1, int(rule.get("window_minutes") or 60)))
    min_ev = max(2, int(rule.get("min_events") or 2))
    min_src = max(1, int(rule.get("min_distinct_sources") or 1))
    min_tac = max(1, int(rule.get("min_distinct_tactics") or 1))

    # Group by entity IP, or by subnet when cross_source spans multiple hosts in the same LAN
    groups = {}
    if rtype == "cross_source":
        for ev in candidates:
            groups.setdefault(ev["entity_ip"], []).append(ev)
        # Also evaluate subnet-level cross-source pairs if entity_ip groups have single source
        subnet_groups = {}
        for ev in candidates:
            subnet_groups.setdefault(f"subnet:{ev['subnet']}", []).append(ev)
        for k, v in subnet_groups.items():
            if len({e["source"] for e in v}) >= min_src:
                groups.setdefault(k, v)
    else:
        for ev in candidates:
            groups.setdefault(ev["entity_ip"], []).append(ev)

    incidents = []
    seen_spans = set()

    for grp_key, grp_events in groups.items():
        grp_events.sort(key=lambda e: e["dt"])
        i = 0
        n = len(grp_events)
        while i < n:
            start_dt = grp_events[i]["dt"]
            end_limit = start_dt + win_td
            j = i
            while j < n and grp_events[j]["dt"] <= end_limit:
                j += 1
            win = grp_events[i:j]

            matched = False
            if len(win) >= min_ev:
                distinct_sources = {e["source"] for e in win}
                distinct_tactics = {t for e in win for t in e["tactics"]}

                if rtype == "sequence":
                    st_a = {x.upper() for x in (rule.get("stage_a_tactics") or [])}
                    st_b = {x.upper() for x in (rule.get("stage_b_tactics") or [])}
                    first_a_idx = None
                    for idx, e in enumerate(win):
                        if not st_a or (set(e["tactics"]) & st_a):
                            first_a_idx = idx
                            break
                    if first_a_idx is not None:
                        for e2 in win[first_a_idx + 1:]:
                            if not st_b or (set(e2["tactics"]) & st_b):
                                if e2["dt"] >= win[first_a_idx]["dt"] and (
                                    not st_a or not st_b or e2["alert_id"] != win[first_a_idx]["alert_id"]
                                ):
                                    matched = True
                                    break
                elif rtype == "cross_source":
                    if len(distinct_sources) >= max(2, min_src) and len(distinct_tactics) >= min_tac:
                        matched = True
                elif rtype == "mitre_chain":
                    if len(distinct_tactics) >= max(2, min_tac) and len(distinct_sources) >= min_src:
                        matched = True
                else:
                    if len(distinct_sources) >= min_src and len(distinct_tactics) >= min_tac:
                        matched = True

            if matched:
                ips = sorted({e["entity_ip"] for e in win if e["entity_ip"] != "unknown"})
                entity_label = " <-> ".join(ips[:3]) if grp_key.startswith("subnet:") and ips else grp_key
                span_key = (str(rule.get("id") or "custom-rule"), entity_label, win[0]["ts"], win[-1]["ts"])
                if span_key not in seen_spans:
                    seen_spans.add(span_key)
                    incidents.append(_build_incident(rule, entity_label, win))
                i = j  # Non-overlapping step forward
            else:
                i += 1

    return incidents


def run_retrospection(ch_query, ch_insert, rules, time_range="24h", save=True):
    """Run historical event retrospection across ClickHouse alerts and return correlated incidents."""
    interval = resolve_time_interval(time_range)
    where_sql = f"WHERE a.ts >= now() - INTERVAL {interval}" if interval else ""

    rows = ch_query(
        f"""
        SELECT
            toString(a.ts) AS ts, alert_id, rule_id, rule_level, rule_description,
            rule_groups, mitre_ids, agent_name, source, source_ip, src_ip, dst_ip,
            det_risk_score, det_category, det_title, full_log
        FROM rastrosoc.alerts AS a
        {where_sql}
        ORDER BY a.ts ASC
        LIMIT 10000
        """
    ).get("data") or []

    events = _enrich_events(rows)
    active_rules = [r for r in (rules or DEFAULT_CORRELATION_RULES) if r.get("enabled", True)]

    all_incidents = []
    for rule in active_rules:
        all_incidents.extend(_evaluate_rule(rule, events))

    all_incidents.sort(key=lambda inc: (inc["risk_score"], inc["last_seen"]), reverse=True)

    if save and all_incidents:
        db_rows = [
            {
                "incident_id": inc["incident_id"],
                "rule_id": inc["rule_id"],
                "rule_name": inc["rule_name"],
                "severity": inc["severity"],
                "entity_ip": inc["entity_ip"],
                "entity_host": inc["entity_host"],
                "sources": json.dumps(inc["sources"]),
                "mitre_tactics": json.dumps(inc["mitre_tactics"]),
                "mitre_techniques": json.dumps(inc["mitre_techniques"]),
                "event_count": inc["event_count"],
                "first_seen": inc["first_seen"],
                "last_seen": inc["last_seen"],
                "span_seconds": inc["span_seconds"],
                "risk_score": inc["risk_score"],
                "story_summary": inc["story_summary"],
                "timeline_json": json.dumps(inc["timeline"]),
                "ai_analysis": inc.get("ai_analysis", ""),
                "status": inc.get("status", "open"),
            }
            for inc in all_incidents[:100]
        ]
        ch_insert("rastrosoc.correlated_incidents", db_rows)

    return {
        "range": time_range,
        "scanned_events": len(events),
        "rules_evaluated": len(active_rules),
        "incidents_found": len(all_incidents),
        "incidents": all_incidents[:100],
    }
