#!/usr/bin/env python3
"""Pull-based Seam Registry (Agentic SOC Data Model) & 14-Tactic MITRE ATT&CK Matrix."""
import json
import os
import re
import time
from datetime import datetime, timezone
import requests

from connector_auth import authenticated_request, resolve_effective_auth

_ENDPOINT_JWT = {"token": "", "exp": 0.0}

# All 14 MITRE ATT&CK Enterprise Tactics (ordered left-to-right per kill chain)
MITRE_TACTICS = [
    ("TA0043", "Reconnaissance", [
        ("T1595", "Active Scanning"),
        ("T1592", "Gather Victim Host Info"),
        ("T1589", "Gather Victim Identity Info"),
        ("T1590", "Gather Victim Network Info"),
        ("T1596", "Search Open Tech Databases"),
        ("T1598", "Phishing for Information"),
    ]),
    ("TA0042", "Resource Development", [
        ("T1583", "Acquire Infrastructure"),
        ("T1584", "Compromise Infrastructure"),
        ("T1587", "Develop Capabilities"),
        ("T1588", "Obtain Capabilities"),
        ("T1608", "Stage Capabilities"),
    ]),
    ("TA0001", "Initial Access", [
        ("T1190", "Exploit Public-Facing App"),
        ("T1133", "External Remote Services"),
        ("T1566", "Phishing"),
        ("T1078", "Valid Accounts"),
        ("T1195", "Supply Chain Compromise"),
        ("T1199", "Trusted Relationship"),
    ]),
    ("TA0002", "Execution", [
        ("T1059", "Command & Scripting Interpreter"),
        ("T1203", "Exploitation for Client Exec"),
        ("T1047", "Windows Mgmt Instrumentation"),
        ("T1053", "Scheduled Task/Job"),
        ("T1569", "System Services"),
        ("T1204", "User Execution"),
    ]),
    ("TA0003", "Persistence", [
        ("T1136", "Create Account"),
        ("T1543", "Create/Modify System Process"),
        ("T1547", "Boot or Logon Autostart"),
        ("T1098", "Account Manipulation"),
        ("T1053", "Scheduled Task/Job"),
        ("T1505", "Server Software Component"),
    ]),
    ("TA0004", "Privilege Escalation", [
        ("T1548", "Abuse Elevation Control"),
        ("T1134", "Access Token Manipulation"),
        ("T1068", "Exploitation for Priv Esc"),
        ("T1543", "Create/Modify System Process"),
        ("T1078", "Valid Accounts"),
        ("T1484", "Domain Policy Modification"),
    ]),
    ("TA0005", "Defense Evasion", [
        ("T1070", "Indicator Removal"),
        ("T1562", "Impair Defenses"),
        ("T1027", "Obfuscated Files or Info"),
        ("T1036", "Masquerading"),
        ("T1218", "System Binary Proxy Exec"),
        ("T1078", "Valid Accounts"),
        ("T1548", "Abuse Elevation Control"),
    ]),
    ("TA0006", "Credential Access", [
        ("T1110", "Brute Force"),
        ("T1003", "OS Credential Dumping"),
        ("T1555", "Credentials from Password Stores"),
        ("T1558", "Steal/Forge Kerberos Tickets"),
        ("T1040", "Network Sniffing"),
        ("T1552", "Unsecured Credentials"),
    ]),
    ("TA0007", "Discovery", [
        ("T1046", "Network Service Discovery"),
        ("T1087", "Account Discovery"),
        ("T1082", "System Information Discovery"),
        ("T1083", "File & Directory Discovery"),
        ("T1018", "Remote System Discovery"),
        ("T1069", "Permission Groups Discovery"),
    ]),
    ("TA0008", "Lateral Movement", [
        ("T1021", "Remote Services"),
        ("T1570", "Lateral Tool Transfer"),
        ("T1550", "Use Alternate Auth Material"),
        ("T1210", "Exploitation of Remote Services"),
        ("T1080", "Taint Shared Content"),
    ]),
    ("TA0009", "Collection", [
        ("T1005", "Data from Local System"),
        ("T1114", "Email Collection"),
        ("T1074", "Data Staged"),
        ("T1560", "Archive Collected Data"),
        ("T1040", "Network Sniffing"),
    ]),
    ("TA0011", "Command and Control", [
        ("T1071", "Application Layer Protocol"),
        ("T1572", "Protocol Tunneling"),
        ("T1573", "Encrypted Channel"),
        ("T1571", "Non-Standard Port"),
        ("T1105", "Ingress Tool Transfer"),
        ("T1568", "Dynamic Resolution"),
        ("T1090", "Proxy"),
    ]),
    ("TA0010", "Exfiltration", [
        ("T1041", "Exfiltration Over C2 Channel"),
        ("T1048", "Exfiltration Over Alt Protocol"),
        ("T1567", "Exfiltration Over Web Service"),
        ("T1020", "Automated Exfiltration"),
        ("T1030", "Data Transfer Size Limits"),
    ]),
    ("TA0040", "Impact", [
        ("T1486", "Data Encrypted for Impact"),
        ("T1498", "Network Denial of Service"),
        ("T1499", "Endpoint Denial of Service"),
        ("T1489", "Service Stop"),
        ("T1529", "System Shutdown/Reboot"),
        ("T1490", "Inhibit System Recovery"),
    ]),
]


def resolve_time_interval(time_range):
    """Map preset ('15m','1h','6h','24h','1d','7d','14d','21d','30d','90d') or '<N>d' (1..90) to a ClickHouse INTERVAL string."""
    tr = str(time_range or "").strip().lower()
    fixed = {
        "15m": "15 MINUTE",
        "1h": "1 HOUR",
        "6h": "6 HOUR",
        "24h": "24 HOUR",
        "1d": "24 HOUR",
        "7d": "7 DAY",
        "14d": "14 DAY",
        "21d": "21 DAY",
        "30d": "30 DAY",
        "90d": "90 DAY",
    }
    if tr in fixed:
        return fixed[tr]
    m = re.match(r"^(\d{1,2})d$", tr)
    if m:
        n = int(m.group(1))
        if 1 <= n <= 90:
            return f"{n} DAY"
    return ""


def build_mitre_matrix(ch_query, time_range="30d"):
    interval = resolve_time_interval(time_range)
    where_sql = f"WHERE a.ts >= now('UTC') - INTERVAL {interval}" if interval else ""

    rows = ch_query(
        f"""
        SELECT
            mitre_id,
            count() AS cnt,
            max(rule_level) AS max_level,
            groupUniqArray(8)(source_ip) AS source_ips,
            groupUniqArray(4)(if(det_title != '', det_title, rule_description)) AS sample_titles
        FROM (
            SELECT rule_level, source_ip, det_title, rule_description, arrayJoin(mitre_ids) AS mitre_id
            FROM rastrosoc.alerts AS a
            {where_sql}
        )
        GROUP BY mitre_id
        ORDER BY cnt DESC
        """
    ).get("data", [])

    # Roll sub-techniques (e.g. T1548.003 -> T1548) into base_id while preserving sub-technique breakdown
    observed = {}
    all_sensor_ips = set()
    total_mapped_events = 0
    for r in rows:
        raw_id = str(r.get("mitre_id") or "").strip().upper()
        if not raw_id:
            continue
        base_id = raw_id.split(".")[0]
        cnt = int(r.get("cnt") or 0)
        total_mapped_events += cnt
        sips = [ip for ip in (r.get("source_ips") or []) if ip]
        all_sensor_ips.update(sips)
        entry = observed.setdefault(base_id, {
            "count": 0,
            "max_level": 0,
            "subtechniques": {},
            "source_ips": set(),
            "sample_titles": [],
        })
        entry["count"] += cnt
        entry["max_level"] = max(entry["max_level"], int(r.get("max_level") or 0))
        entry["subtechniques"][raw_id] = entry["subtechniques"].get(raw_id, 0) + cnt
        entry["source_ips"].update(sips)
        for t in (r.get("sample_titles") or []):
            if t and t not in entry["sample_titles"] and len(entry["sample_titles"]) < 4:
                entry["sample_titles"].append(t)

    known_base_ids = set()
    tactics_out = []
    active_tactics = 0
    active_techniques_set = set()

    for tid, tname, techs in MITRE_TACTICS:
        tech_cells = []
        tactic_count = 0
        for code, name in techs:
            known_base_ids.add(code)
            obs = observed.get(code)
            cnt = obs["count"] if obs else 0
            if cnt > 0:
                active_techniques_set.add(code)
                tactic_count += cnt
            tech_cells.append({
                "id": code,
                "name": name,
                "count": cnt,
                "max_level": obs["max_level"] if obs else 0,
                "subtechniques": obs["subtechniques"] if obs else {},
                "source_ips": sorted(obs["source_ips"]) if obs else [],
                "sample_titles": obs["sample_titles"] if obs else [],
            })
        if tactic_count > 0:
            active_tactics += 1
        tactics_out.append({
            "tactic_id": tid,
            "name": tname,
            "total_events": tactic_count,
            "techniques": tech_cells,
        })

    # Attach any observed techniques outside the built-in 90-technique catalog to Execution (TA0002)
    extra_cells = []
    for base_id, obs in observed.items():
        if base_id not in known_base_ids:
            active_techniques_set.add(base_id)
            extra_cells.append({
                "id": base_id,
                "name": base_id,
                "count": obs["count"],
                "max_level": obs["max_level"],
                "subtechniques": obs["subtechniques"],
                "source_ips": sorted(obs["source_ips"]),
                "sample_titles": obs["sample_titles"],
            })
    if extra_cells:
        for t in tactics_out:
            if t["tactic_id"] == "TA0002":
                if t["total_events"] == 0:
                    active_tactics += 1
                t["total_events"] += sum(c["count"] for c in extra_cells)
                t["techniques"].extend(extra_cells)
                break

    top_techs = [
        {"id": r["mitre_id"], "count": int(r["cnt"]), "max_level": int(r["max_level"]), "source_ips": r.get("source_ips") or []}
        for r in rows[:15]
    ]

    return {
        "range": time_range,
        "summary": {
            "active_tactics": active_tactics,
            "total_tactics": len(MITRE_TACTICS),
            "active_techniques": len(active_techniques_set),
            "total_mapped_events": total_mapped_events,
            "sensor_ips": sorted(all_sensor_ips),
        },
        "tactics": tactics_out,
        "top_techniques": top_techs,
    }


def _get_endpoint_jwt(base_url, force_refresh=False):
    now = time.time()
    if not force_refresh and _ENDPOINT_JWT["token"] and _ENDPOINT_JWT["exp"] > now:
        return _ENDPOINT_JWT["token"]
    ep_user = os.environ.get("RASTRO_ENDPOINT_API_USER", "api-user")
    ep_pass = os.environ.get("RASTRO_ENDPOINT_API_PASS", "")
    if not ep_pass:
        raise RuntimeError("RASTRO_ENDPOINT_API_PASS not configured")
    # Internal controller loopback TLS uses self-signed lab cert
    r = requests.post(
        f"{base_url.rstrip('/')}/security/user/authenticate",
        auth=(ep_user, ep_pass),
        verify=False,  # nosec B501
        timeout=5,
    )
    if r.status_code != 200:
        raise RuntimeError(f"Endpoint auth HTTP {r.status_code}")
    tok = (r.json().get("data") or {}).get("token") or ""
    if not tok:
        raise RuntimeError("Empty JWT from endpoint sensor API")
    _ENDPOINT_JWT["token"] = tok
    _ENDPOINT_JWT["exp"] = now + 600
    return tok


def pull_single_seam(seam, indicator, cfg, ch_query, ti_lookup_fn):
    t0 = time.time()
    sid = seam.get("id", "")
    cat = seam.get("category", "")
    name = seam.get("name", sid)
    proto = seam.get("protocol", "rest_api")
    base_url = (seam.get("base_url") or "").strip().rstrip("/")
    ind = (indicator or "").strip()

    try:
        if proto == "ti_builtin":
            data = ti_lookup_fn(ind, cfg) if ind else {"note": "Builtin TI ready (VT/AbuseIPDB/OTX)"}
            res_list = data.get("results") or []
            summary = data.get("reason") or (f"{len(res_list)} TI feed result(s)" if res_list else "TI ready")
            return {"seam_id": sid, "category": cat, "name": name, "ip": seam.get("ip", ""), "status": "ok", "latency_ms": int((time.time() - t0) * 1000), "summary": summary, "data": data}

        if proto == "endpoint_api":
            auth_meta = {"auth_type": "jwt_local"}
            custom_auth = seam.get("auth") if isinstance(seam.get("auth"), dict) else None
            qparams = {"search": ind, "limit": 10} if ind else {"limit": 10}
            if custom_auth and custom_auth.get("type") in ("oauth2", "session_rotating", "static_token"):
                r, auth_meta = authenticated_request(
                    "GET", f"{base_url}/agents", seam, params=qparams, verify=bool(seam.get("verify_tls", False)), timeout=6
                )
            else:
                # Internal controller loopback TLS uses self-signed lab cert
                tok = _get_endpoint_jwt(base_url)
                r = requests.get(f"{base_url}/agents", params=qparams, headers={"Authorization": f"Bearer {tok}"}, verify=False, timeout=6)  # nosec B501
                if r.status_code == 401:
                    tok = _get_endpoint_jwt(base_url, force_refresh=True)
                    r = requests.get(f"{base_url}/agents", params=qparams, headers={"Authorization": f"Bearer {tok}"}, verify=False, timeout=6)  # nosec B501
                    auth_meta["retried_401"] = True
            if r.status_code != 200:
                raise RuntimeError(f"Endpoint API HTTP {r.status_code}")
            agents = ((r.json().get("data") or {}).get("affected_items") or [])
            slim = [
                {
                    "id": a.get("id"),
                    "name": a.get("name"),
                    "ip": a.get("ip"),
                    "status": a.get("status"),
                    "os": (a.get("os") or {}).get("name"),
                    "lastKeepAlive": a.get("lastKeepAlive"),
                }
                for a in agents
            ]
            # Also include ClickHouse endpoint telemetry count for indicator (data stays put, queried on demand)
            ch_rows = []
            if ind:
                ch_rows = ch_query(
                    "SELECT toString(a.ts) AS ts, rule_id, rule_level, source_ip, rule_description "
                    "FROM rastrosoc.alerts AS a "
                    "WHERE lower(source) IN ('endpoint', 'edr', 'wazuh') AND (src_ip = {i:String} OR dst_ip = {i:String} OR source_ip = {i:String} OR agent_name = {i:String}) "
                    "ORDER BY a.ts DESC LIMIT 5",
                    {"i": ind},
                ).get("data", [])
            summary = f"{len(slim)} endpoint agent(s) matched; {len(ch_rows)} recent endpoint event(s)"
            return {"seam_id": sid, "category": cat, "name": name, "ip": seam.get("ip", ""), "status": "ok", "latency_ms": int((time.time() - t0) * 1000), "summary": summary, "auth_meta": auth_meta, "data": {"agents": slim, "recent_events": ch_rows}}

        if proto == "extrahop_api":
            eff_auth = resolve_effective_auth({**seam, "protocol": "extrahop_api"})
            has_cred = eff_auth.get("type") in ("oauth2", "session_rotating") or bool(eff_auth.get("token") or seam.get("api_key"))
            eh_devices = []
            eh_err = ""
            auth_meta = {"auth_type": eff_auth.get("type", "none")}
            if has_cred and base_url:
                try:
                    body = {"filter": {"field": "ipaddr", "operator": "=", "operand": ind}} if ind else {"limit": 5}
                    eff_seam = {**seam, "auth": eff_auth}
                    r, auth_meta = authenticated_request(
                        "POST",
                        f"{base_url}/api/v1/devices/search",
                        eff_seam,
                        headers={"Accept": "application/json"},
                        json_body=body,
                        verify=bool(seam.get("verify_tls", False)),
                        timeout=6,
                    )
                    if r.status_code < 300:
                        eh_devices = r.json()[:5] if isinstance(r.json(), list) else []
                    else:
                        eh_err = f"REST HTTP {r.status_code}"
                except Exception as ex:
                    eh_err = str(ex)

            ndr_rows = []
            if ind:
                ndr_rows = ch_query(
                    "SELECT toString(a.ts) AS ts, det_title, det_risk_score, det_category, src_ip, dst_ip, dst_mac, det_url "
                    "FROM rastrosoc.alerts AS a "
                    "WHERE lower(source) IN ('ndr', 'extrahop') AND (src_ip = {i:String} OR dst_ip = {i:String} OR source_ip = {i:String} OR det_title ILIKE {like:String}) "
                    "ORDER BY a.ts DESC LIMIT 6",
                    {"i": ind, "like": f"%{ind}%"},
                ).get("data", [])
            summary = f"{len(ndr_rows)} NDR detection(s)" + (f", {len(eh_devices)} ExtraHop device(s)" if has_cred else " (NDR API key optional for live device pull)")
            return {"seam_id": sid, "category": cat, "name": name, "ip": seam.get("ip", ""), "status": "ok", "latency_ms": int((time.time() - t0) * 1000), "summary": summary, "auth_meta": auth_meta, "data": {"ndr_detections": ndr_rows, "extrahop_devices": eh_devices, "rest_note": eh_err}}

        if proto == "mcp_http":
            if not base_url:
                return {"seam_id": sid, "category": cat, "name": name, "ip": seam.get("ip", ""), "status": "unconfigured", "latency_ms": 0, "summary": "No MCP URL configured", "data": {}}
            tool_name = str(seam.get("mcp_tool_name") or "get_host_timeline").strip() or "get_host_timeline"
            raw_args = str(seam.get("mcp_args_template") or "").strip()
            if raw_args:
                rendered = raw_args.replace("{indicator}", ind)
                try:
                    tool_args = json.loads(rendered)
                except Exception:
                    tool_args = {"ip": ind}
            else:
                tool_args = {"ip": ind}
            r, auth_meta = authenticated_request(
                "POST",
                base_url,
                seam,
                headers={"Content-Type": "application/json"},
                json_body={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool_name, "arguments": tool_args}},
                verify=bool(seam.get("verify_tls", False)),
                timeout=8,
            )
            return {"seam_id": sid, "category": cat, "name": name, "ip": seam.get("ip", ""), "status": "ok" if r.status_code == 200 else "error", "latency_ms": int((time.time() - t0) * 1000), "summary": f"MCP HTTP {r.status_code} ({auth_meta.get('auth_type','none')})", "auth_meta": auth_meta, "data": r.json() if r.headers.get("content-type", "").startswith("application/json") else {"raw": r.text[:400]}}

        # Generic REST API seam (External EDR / Identity / CDR / NGFW)
        if not base_url:
            return {"seam_id": sid, "category": cat, "name": name, "ip": seam.get("ip", ""), "status": "unconfigured", "latency_ms": 0, "summary": "Base URL not configured", "data": {}}
        qpath = (seam.get("query_path") or "").replace("{indicator}", ind)
        url = base_url + (qpath if qpath.startswith("/") or not qpath else "/" + qpath)
        http_method = str(seam.get("http_method") or "GET").strip().upper()
        if http_method not in ("GET", "POST", "PUT", "PATCH"):
            http_method = "GET"
        req_json = None
        req_data = None
        body_tpl = str(seam.get("request_body_template") or "").strip()
        if http_method != "GET" and body_tpl:
            rendered_body = body_tpl.replace("{indicator}", ind)
            try:
                req_json = json.loads(rendered_body)
            except Exception:
                req_data = rendered_body
        r, auth_meta = authenticated_request(
            http_method,
            url,
            seam,
            headers={"Accept": "application/json"},
            json_body=req_json,
            data=req_data,
            verify=bool(seam.get("verify_tls", False)),
            timeout=6,
        )
        data = r.json() if "json" in (r.headers.get("content-type") or "") else {"raw": r.text[:500]}
        return {"seam_id": sid, "category": cat, "name": name, "ip": seam.get("ip", ""), "status": "ok" if r.status_code < 300 else "error", "latency_ms": int((time.time() - t0) * 1000), "summary": f"REST {http_method} HTTP {r.status_code} ({auth_meta.get('auth_type','none')})", "auth_meta": auth_meta, "data": data}
    except Exception as e:
        return {"seam_id": sid, "category": cat, "name": name, "ip": seam.get("ip", ""), "status": "error", "latency_ms": int((time.time() - t0) * 1000), "summary": str(e), "data": {}}


def pull_from_seams(indicator, cfg, ch_query, ti_lookup_fn, categories=None):
    t0 = time.time()
    seams = cfg.get("seams") or []
    cat_filter = {c.lower() for c in categories} if categories else None
    results = []
    for s in seams:
        if not s.get("enabled"):
            continue
        if cat_filter and (s.get("category") or "").lower() not in cat_filter:
            continue
        results.append(pull_single_seam(s, indicator, cfg, ch_query, ti_lookup_fn))
    return {
        "indicator": indicator,
        "pulled_at": datetime.now(timezone.utc).isoformat(),
        "total_ms": int((time.time() - t0) * 1000),
        "seams": results,
    }
