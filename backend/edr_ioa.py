#!/usr/bin/env python3
"""Virtus EDR Sensor Fleet, Process Command-Line Explorer & Behavioral IOA Engine."""
import re
import uuid
import requests

from correlation_engine import utc_str_to_wib
from mitre_seams import _get_endpoint_jwt

DEFAULT_IOA_RULES = [
    {
        "id": "IOA-001",
        "name": "Encoded / Hidden / In-Memory PowerShell Execution",
        "tactic": "Execution",
        "mitre_id": "T1059.001",
        "severity": "critical",
        "pattern": r"(?i)(?:-enc\b|-encodedcommand\b|-w\s+hidden\b|downloadstring|frombase64string|iex\s*\()",
        "description": "Detects obfuscated, encoded, or memory-staged PowerShell commands.",
        "enabled": True,
    },
    {
        "id": "IOA-002",
        "name": "Credential Dumping / LSASS / Shadow Access",
        "tactic": "Credential Access",
        "mitre_id": "T1003.001",
        "severity": "critical",
        "pattern": r"(?i)(?:mimikatz|sekurlsa|procdump.*lsass|comsvcs\.dll.*minidump|ntdsutil|/etc/shadow)",
        "description": "Detects attempts to dump LSASS memory, NTDS.dit, or read /etc/shadow.",
        "enabled": True,
    },
    {
        "id": "IOA-003",
        "name": "Ransomware Recovery / Shadow Copy Inhibit",
        "tactic": "Impact",
        "mitre_id": "T1490",
        "severity": "critical",
        "pattern": r"(?i)(?:vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete|bcdedit.*recoveryenabled.*no|wbadmin.*delete.*catalog)",
        "description": "Detects destructive deletion of Windows Volume Shadow Copies or boot recovery.",
        "enabled": True,
    },
    {
        "id": "IOA-004",
        "name": "LOLBin Proxy Execution / Remote Fetch",
        "tactic": "Defense Evasion",
        "mitre_id": "T1218",
        "severity": "high",
        "pattern": r"(?i)(?:certutil.*-urlcache|mshta.*http|rundll32.*javascript|regsvr32.*/i:http|bitsadmin.*/transfer)",
        "description": "Abuse of signed OS binaries to fetch or execute remote payloads.",
        "enabled": True,
    },
    {
        "id": "IOA-005",
        "name": "Linux Reverse Shell / Pipe-to-Shell Execution",
        "tactic": "Execution",
        "mitre_id": "T1059.004",
        "severity": "critical",
        "pattern": r"(?i)(?:bash\s+-i.*>/dev/tcp|nc\s+.*-e\s+/bin|pty\.spawn|(?:curl|wget).*\|.*(?:ba)?sh)",
        "description": "Detects interactive reverse shells or remote scripts piped directly to sh/bash.",
        "enabled": True,
    },
    {
        "id": "IOA-006",
        "name": "Web Server or Office Process Spawning Shell",
        "tactic": "Execution",
        "mitre_id": "T1059",
        "severity": "critical",
        "pattern": r"(?i)(?:winword|excel|powerpnt|w3wp|httpd|nginx|apache2|tomcat|php-fpm).*(?:cmd\.exe|powershell|/bin/sh|/bin/bash)",
        "description": "Indicates webshell or malicious macro spawning an OS command interpreter.",
        "enabled": True,
    },
    {
        "id": "IOA-007",
        "name": "Active Directory / Privilege Discovery Enumeration",
        "tactic": "Discovery",
        "mitre_id": "T1087",
        "severity": "high",
        "pattern": r"(?i)(?:whoami\s+/priv|nltest\s+/domain_trusts|net\s+group.*domain\s+admins|bloodhound|sharphound|linpeas)",
        "description": "Detects automated domain trust, privilege, or local escalation enumeration.",
        "enabled": True,
    },
    {
        "id": "IOA-008",
        "name": "Persistence Creation (Task / Service / Run Key / Cron)",
        "tactic": "Persistence",
        "mitre_id": "T1053",
        "severity": "high",
        "pattern": r"(?i)(?:schtasks\s+/create|sc(?:\.exe)?\s+create|reg\s+add.*\\currentversion\\run|crontab\s+-)",
        "description": "Detects attacker persistence established via scheduled tasks, services, or cron.",
        "enabled": True,
    },
    {
        "id": "IOA-009",
        "name": "Defense Evasion / Security Tooling Disable / Log Clear",
        "tactic": "Defense Evasion",
        "mitre_id": "T1562.001",
        "severity": "critical",
        "pattern": r"(?i)(?:set-mppreference.*disablerealtimemonitoring|wevtutil\s+cl|auditctl\s+-d|history\s+-c|rm\s+-rf\s+/var/log)",
        "description": "Detects attempts to blind AV/EDR, clear event logs, or disable auditd.",
        "enabled": True,
    },
    {
        "id": "IOA-010",
        "name": "Lateral Movement / Proxy Tunneling Tooling",
        "tactic": "Lateral Movement",
        "mitre_id": "T1021",
        "severity": "high",
        "pattern": r"(?i)(?:psexec|wmic\s+/node:|evil-winrm|sshpass|chisel|ligolo)",
        "description": "Detects remote command execution or covert SOCKS/tunneling proxies.",
        "enabled": True,
    },
    {
        "id": "IOA-011",
        "name": "Covert App / C2 Protocol Channel (Telegram / Ngrok / DNS Tunnel)",
        "tactic": "Command and Control",
        "mitre_id": "T1071",
        "severity": "high",
        "pattern": r"(?i)(?:telegram.*channel|api\.telegram\.org|ngrok|dns\s+tunnel|c2\s+beacon|suspicious\s+c2)",
        "description": "Behavioral C2 indicator linking command telemetry or NDR covert channels.",
        "enabled": True,
    },
    {
        "id": "IOA-012",
        "name": "Privileged Root Sudo / Escalation Command Chain",
        "tactic": "Privilege Escalation",
        "mitre_id": "T1548.003",
        "severity": "medium",
        "pattern": r"(?i)(?:COMMAND=/bin/(?:bash|sh|su)\b|sudo\s+.*(?:su\b|/bin/bash|chmod\s+\+s|visudo|systemctl))",
        "description": "Detects high-privilege command execution via sudo/PAM or systemd service edits.",
        "enabled": True,
    },
]


def _clean_sensor_name(val):
    s = str(val or "").strip()
    return re.sub(r"\bwazuh\b", "virtus-siem-core", s, flags=re.IGNORECASE)


def list_edr_agents(cfg):
    """Fetch enrolled endpoint sensors via local controller API and return white-labeled WIB fleet inventory."""
    seams = cfg.get("seams") or []
    edr_seam = next((s for s in seams if s.get("id") == "edr-virtus"), None)
    base_url = (edr_seam or {}).get("base_url") or "https://127.0.0.1:55000"

    agents_raw = []
    api_ok = False
    err_msg = ""
    try:
        tok = _get_endpoint_jwt(base_url)
        r = requests.get(
            f"{base_url.rstrip('/')}/agents?limit=200",
            headers={"Authorization": f"Bearer {tok}"},
            verify=False,
            timeout=6,
        )
        if r.status_code == 200:
            agents_raw = ((r.json().get("data") or {}).get("affected_items")) or []
            api_ok = True
        else:
            err_msg = f"HTTP {r.status_code}"
    except Exception as e:
        err_msg = str(e)

    sensors = []
    for a in agents_raw:
        aid = str(a.get("id") or "")
        os_info = a.get("os") or {}
        os_plat = str(os_info.get("platform") or os_info.get("name") or "unknown")
        os_str = " ".join(
            x for x in (os_info.get("name"), os_info.get("version")) if x
        ).strip() or os_plat
        ver = str(a.get("version") or "").replace("Wazuh", "Virtus EDR")
        status_raw = str(a.get("status") or "unknown").lower()
        sensors.append(
            {
                "id": aid,
                "name": _clean_sensor_name(a.get("name") or aid),
                "ip": str(a.get("ip") or a.get("registerIP") or "-"),
                "os": os_str,
                "platform": os_plat.lower(),
                "version": ver or "Virtus EDR v4.14",
                "status": status_raw,
                "groups": a.get("group") or ["default"],
                "last_keepalive": a.get("lastKeepAlive") or "",
                "last_keepalive_wib": utc_str_to_wib(a.get("lastKeepAlive")),
                "registered_wib": utc_str_to_wib(a.get("dateAdd")),
                "is_core": aid == "000",
            }
        )

    return {
        "api_ok": api_ok,
        "error": err_msg,
        "summary": {
            "total": len(sensors),
            "active": sum(1 for s in sensors if s["status"] == "active"),
            "disconnected": sum(1 for s in sensors if s["status"] != "active"),
            "windows": sum(1 for s in sensors if "win" in s["platform"]),
            "linux": sum(1 for s in sensors if any(k in s["platform"] for k in ("ubuntu", "debian", "centos", "rhel", "rocky", "linux"))),
        },
        "sensors": sensors,
    }


def build_installer_instructions(os_type="windows", server_ip="10.100.31.111", sensor_name="", group="default", include_cmd_capture=True):
    """Generate white-labeled 1-line bootstrap installer command + downloadable script URL."""
    os_k = (os_type or "windows").lower().strip()
    srv = (server_ip or "10.100.31.111").strip()
    grp = re.sub(r"[^a-zA-Z0-9_.-]", "", str(group or "default")) or "default"
    sname = re.sub(r"[^a-zA-Z0-9_.-]", "", str(sensor_name or ""))

    if os_k == "windows":
        script_url = f"https://{srv}/virtus-assets/install-virtus-edr.ps1"
        extra = "" if include_cmd_capture else " -SkipSysmon"
        name_arg = f" -SensorName '{sname}'" if sname else ""
        cmd = (
            f"powershell -NoProfile -ExecutionPolicy Bypass -Command \""
            f"[System.Net.ServicePointManager]::ServerCertificateValidationCallback={{$true}}; "
            f"iex ((New-Object Net.WebClient).DownloadString('{script_url}'));\" "
            f"# Or download & run: .\\install-virtus-edr.ps1 -ServerIP {srv}{name_arg} -Group {grp}{extra}"
        )
        direct_cmd = (
            f"[Net.ServicePointManager]::ServerCertificateValidationCallback={{$true}}; "
            f"Invoke-WebRequest -Uri '{script_url}' -OutFile \"$env:TEMP\\install-virtus-edr.ps1\"; "
            f"& \"$env:TEMP\\install-virtus-edr.ps1\" -ServerIP '{srv}'{name_arg} -Group '{grp}'{extra}"
        )
        features = [
            "Silent MSI install & auto-enroll (port 1515/TCP) + telemetry TLS stream (1514/TCP)",
            "Enables Windows EventID 4688 Process Creation CommandLine + PowerShell 4104 ScriptBlock Logging",
            "Installs Sysmon64 + Virtus XML (EventID 1 Process/CmdLine, 3 Network, 10 LSASS, 11 File, 13 Registry, 22 DNS)" if include_cmd_capture else "Sysmon skipped (-SkipSysmon); 4688 & 4104 remain active",
        ]
    elif os_k == "macos":
        script_url = f"https://{srv}/virtus-assets/install-virtus-edr-macos.sh"
        name_arg = f" --name {sname}" if sname else ""
        direct_cmd = f"curl -skL '{script_url}' | sudo bash -s -- --server {srv}{name_arg} --group {grp}"
        features = [
            "Auto-detects Apple Silicon (arm64) vs Intel (x86_64)",
            "Installs sensor daemon and enrolls to Virtus SIEM",
        ]
    else:
        script_url = f"https://{srv}/virtus-assets/install-virtus-edr.sh"
        name_arg = f" --name {sname}" if sname else ""
        no_aud = "" if include_cmd_capture else " --no-auditd"
        direct_cmd = f"curl -skL '{script_url}' | sudo bash -s -- --server {srv}{name_arg} --group {grp}{no_aud}"
        features = [
            "Auto-detects Ubuntu/Debian (apt) & RHEL/Rocky/CentOS (yum/dnf)",
            "Configures auditd execve syscall logging (-k virtus_execve) capturing every executed Linux command & arguments" if include_cmd_capture else "auditd capture skipped (--no-auditd)",
        ]

    return {
        "os": os_k,
        "server_ip": srv,
        "script_url": script_url,
        "sysmon_xml_url": f"https://{srv}/virtus-assets/virtus-sysmon.xml",
        "command": direct_cmd,
        "features": features,
        "ports_required": ["1514/TCP (Encrypted Sensor Telemetry)", "1515/TCP (Zero-Touch Enrollment)", "443/TCP (Installer Script Pull)"],
    }


def _fallback_parse_command(row):
    """Extract process & command-line from raw syslog/sudo/Win logs when ClickHouse row predates new columns."""
    pname = str(row.get("proc_name") or "").strip()
    pcmd = str(row.get("proc_cmd") or "").strip()
    pparent = str(row.get("proc_parent") or "").strip()
    puser = str(row.get("proc_user") or "").strip()
    ppid = str(row.get("proc_pid") or "").strip()
    log = str(row.get("full_log") or "")

    if not pcmd and log:
        m = re.search(r"COMMAND=([^\r\n]+)", log)
        if m:
            pcmd = m.group(1).strip()
            if not pname:
                pname = pcmd.split()[0].split("/")[-1]
        elif not pname:
            m2 = re.search(r"(?:CommandLine|NewProcessName|Image):\s*([^\r\n]+)", log, re.I)
            if m2:
                pcmd = m2.group(1).strip()
                pname = pcmd.split()[0].split("\\")[-1]
    if not puser and log:
        mu = re.search(r"^\s*\w+\s+\d+\s+[\d:]+\s+\S+\s+sudo(?:\[\d+\])?:\s*([^\s:]+)\s*:", log)
        if mu:
            puser = mu.group(1)
    if not pcmd:
        pcmd = str(row.get("det_title") or row.get("rule_description") or "")
    return pname, pcmd, pparent, puser, ppid


def search_process_telemetry(ch_query, q="", host="", time_range="24h", limit=80):
    """Search CrowdStrike-style process & command-line telemetry from ClickHouse with WIB timestamps."""
    rng_map = {"1h": "1 HOUR", "6h": "6 HOUR", "24h": "24 HOUR", "7d": "7 DAY", "30d": "30 DAY"}
    clauses = [
        "(proc_cmd != '' OR proc_name != '' OR positionCaseInsensitive(full_log, 'COMMAND=') > 0 "
        "OR rule_id IN ('5402','80784','80790','102000','102001','102002','102003','102004','102005','102006','102007','102008','102009','102010','102011','102012','102013'))"
    ]
    params = {}
    if time_range in rng_map:
        clauses.append(f"a.ts >= now() - INTERVAL {rng_map[time_range]}")
    if host:
        params["host"] = host.strip()
        clauses.append("(positionCaseInsensitive(agent_name, {host:String}) > 0 OR source_ip = {host:String} OR src_ip = {host:String})")
    if q:
        params["q"] = q.strip()
        clauses.append(
            "(positionCaseInsensitive(proc_cmd, {q:String}) > 0 OR positionCaseInsensitive(proc_name, {q:String}) > 0 "
            "OR positionCaseInsensitive(full_log, {q:String}) > 0 OR positionCaseInsensitive(ioa_name, {q:String}) > 0)"
        )

    where_sql = "WHERE " + " AND ".join(clauses)
    lim = max(1, min(200, int(limit)))
    rows = (
        ch_query(
            f"""
            SELECT
                toString(a.ts) AS ts, alert_id, rule_id, rule_level, rule_description,
                agent_name, source, source_ip, src_ip, mitre_ids,
                proc_name, proc_cmd, proc_parent, proc_user, proc_pid, ioa_id, ioa_name, full_log
            FROM virtus_siem.alerts AS a
            {where_sql}
            ORDER BY a.ts DESC
            LIMIT {lim}
            """,
            params,
        ).get("data")
        or []
    )

    out = []
    for r in rows:
        pname, pcmd, pparent, puser, ppid = _fallback_parse_command(r)
        out.append(
            {
                "alert_id": r.get("alert_id"),
                "ts": r.get("ts"),
                "ts_wib": utc_str_to_wib(r.get("ts")),
                "host": _clean_sensor_name(r.get("agent_name") or r.get("source_ip") or "-"),
                "source_ip": r.get("source_ip") or r.get("src_ip") or "-",
                "rule_id": r.get("rule_id"),
                "rule_level": int(r.get("rule_level") or 0),
                "proc_user": puser or "-",
                "proc_parent": pparent or "-",
                "proc_name": pname or "-",
                "proc_pid": ppid or "-",
                "proc_cmd": pcmd,
                "ioa_id": r.get("ioa_id") or "",
                "ioa_name": r.get("ioa_name") or "",
                "mitre_ids": r.get("mitre_ids") or [],
            }
        )
    return {"range": time_range, "count": len(out), "processes": out}


def scan_behavioral_ioas(ch_query, ioa_rules, time_range="30d"):
    """Evaluate Behavioral IOA signatures across process commands and telemetry in ClickHouse."""
    rng_map = {"1h": "1 HOUR", "6h": "6 HOUR", "24h": "24 HOUR", "7d": "7 DAY", "30d": "30 DAY"}
    where_sql = f"WHERE a.ts >= now() - INTERVAL {rng_map[time_range]}" if time_range in rng_map else ""
    rows = (
        ch_query(
            f"""
            SELECT
                toString(a.ts) AS ts, alert_id, rule_id, rule_level, rule_description,
                agent_name, source, source_ip, src_ip, mitre_ids, det_title,
                proc_name, proc_cmd, proc_parent, proc_user, ioa_id, ioa_name, full_log
            FROM virtus_siem.alerts AS a
            {where_sql}
            ORDER BY a.ts DESC
            LIMIT 4000
            """
        ).get("data")
        or []
    )

    active_ioas = [r for r in (ioa_rules or DEFAULT_IOA_RULES) if r.get("enabled", True)]
    compiled = []
    for ioa in active_ioas:
        try:
            compiled.append((ioa, re.compile(ioa["pattern"])))
        except re.error:
            continue

    detections = []
    rule_hits = {ioa["id"]: 0 for ioa, _ in compiled}

    for row in rows:
        pname, pcmd, pparent, puser, _ppid = _fallback_parse_command(row)
        haystack = f"{pparent} {pname} {pcmd} {row.get('det_title','')} {row.get('rule_description','')} {row.get('full_log','')[:600]}"
        for ioa, rx in compiled:
            if row.get("ioa_id") == ioa["id"] or rx.search(haystack):
                rule_hits[ioa["id"]] = rule_hits.get(ioa["id"], 0) + 1
                if len(detections) < 120:
                    detections.append(
                        {
                            "ioa_id": ioa["id"],
                            "ioa_name": ioa["name"],
                            "tactic": ioa.get("tactic", ""),
                            "mitre_id": ioa.get("mitre_id", ""),
                            "severity": ioa.get("severity", "high"),
                            "ts": row.get("ts"),
                            "ts_wib": utc_str_to_wib(row.get("ts")),
                            "host": _clean_sensor_name(row.get("agent_name") or row.get("source_ip") or "-"),
                            "source_ip": row.get("source_ip") or row.get("src_ip") or "-",
                            "source": row.get("source") or "endpoint",
                            "proc_user": puser or "-",
                            "proc_parent": pparent or "-",
                            "proc_name": pname or "-",
                            "proc_cmd": pcmd,
                            "alert_id": row.get("alert_id"),
                            "rule_id": row.get("rule_id"),
                        }
                    )

    return {
        "range": time_range,
        "scanned_events": len(rows),
        "ioas_evaluated": len(compiled),
        "total_detections": sum(rule_hits.values()),
        "rule_hits": rule_hits,
        "detections": detections,
    }
