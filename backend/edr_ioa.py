#!/usr/bin/env python3
"""Rastro EDR Sensor Fleet, Process Command-Line Explorer & Behavioral IOA Engine."""
import hashlib
import json
import os
import re
import time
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
    {
        "id": "IOA-013",
        "name": "Kernel Syscall Injection / Module Load / Privilege Syscall",
        "tactic": "Defense Evasion",
        "mitre_id": "T1055",
        "severity": "critical",
        "pattern": r"(?i)(?:ptrace|init_module|finit_module|delete_module|rastro_kernel_|insmod\s+|modprobe\s+)",
        "description": "Detects low-level Linux kernel syscalls (ptrace process injection, kernel module load, setuid/setgid).",
        "enabled": True,
    },
]


def _clean_sensor_name(val):
    s = str(val or "").strip()
    if s.lower() == "wazuh":
        return "rastrosoc-core"
    return re.sub(r"wazuh", "rastro", s, flags=re.IGNORECASE)


def _clean_dict(d):
    out = {}
    for k, v in (d or {}).items():
        if isinstance(v, str):
            out[k] = _clean_sensor_name(v)
        elif isinstance(v, list):
            out[k] = [_clean_sensor_name(x) if isinstance(x, str) else x for x in v]
        else:
            out[k] = v
    return out


def _load_rtr_status_map():
    p = "/var/lib/rastrosoc/rtr_status.json"
    try:
        with open(p, "r") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def _load_rust_agents_map():
    p = "/var/lib/rastrosoc/rust_agents.json"
    try:
        with open(p, "r") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def _get_server_baselines(agents_raw):
    """Compute core sensor, RTR manifest, and policy bundle baselines without exposing internal names."""
    latest_agent_version = "Rastro EDR v4.14.10"
    for a in agents_raw or []:
        if str(a.get("id") or "") == "000":
            raw_v = str(a.get("version") or "").strip()
            if raw_v:
                latest_agent_version = re.sub(r"wazuh", "Rastro EDR", raw_v, flags=re.IGNORECASE)
            break

    latest_rtr_version = "2.0.0"
    try:
        with open("/var/www/rastro-assets/rastro-rtr-manifest.json", "r") as mf:
            mdata = json.load(mf) or {}
            if mdata.get("version"):
                latest_rtr_version = str(mdata["version"]).strip()
    except Exception:
        pass

    latest_merged_sum = ""
    merged_path = "/var/ossec/etc/shared/default/merged.mg"
    try:
        if os.path.isfile(merged_path):
            h = hashlib.md5()
            with open(merged_path, "rb") as fp:
                for chunk in iter(lambda: fp.read(65536), b""):
                    h.update(chunk)
            latest_merged_sum = h.hexdigest()
    except Exception:
        pass

    return {
        "latest_agent_version": latest_agent_version,
        "latest_rtr_version": latest_rtr_version,
        "latest_merged_sum": latest_merged_sum,
    }


def _extract_os_build(os_info):
    """Extract clean Windows OS build or Linux kernel release without leaking hostname strings."""
    info = os_info or {}
    build = str(info.get("build") or "").strip()
    if build:
        return _clean_sensor_name(build)
    uname = str(info.get("uname") or "").strip()
    m = re.search(r"\b(\d+\.\d+\.\d+[^\s]*)\b", uname)
    if m:
        return _clean_sensor_name(m.group(1))
    return ""


def list_edr_agents(cfg):
    """Fetch enrolled endpoint sensors via local controller API and return white-labeled WIB fleet inventory."""
    seams = cfg.get("seams") or []
    edr_seam = next((s for s in seams if s.get("id") == "edr-rastro"), None)
    base_url = (edr_seam or {}).get("base_url") or "https://127.0.0.1:55000"
    rtr_map = _load_rtr_status_map()
    rust_map = _load_rust_agents_map()
    now_ts = time.time()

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

    baselines = _get_server_baselines(agents_raw)
    latest_agent_ver = baselines["latest_agent_version"]
    latest_rtr_ver = baselines["latest_rtr_version"]
    latest_merged_sum = baselines["latest_merged_sum"]

    sensors = []
    for a in agents_raw:
        aid = str(a.get("id") or "")
        os_info = a.get("os") or {}
        os_plat = str(os_info.get("platform") or os_info.get("name") or "unknown")
        os_str = " ".join(
            x for x in (os_info.get("name"), os_info.get("version")) if x
        ).strip() or os_plat
        os_str = _clean_sensor_name(os_str)
        os_arch = _clean_sensor_name(str(os_info.get("arch") or ""))
        os_build = _extract_os_build(os_info)
        ver_raw = str(a.get("version") or "Rastro EDR v4.14.10")
        ver = re.sub(r"wazuh", "Rastro EDR", ver_raw, flags=re.IGNORECASE)
        version_status = "up_to_date" if (ver == latest_agent_ver) else "outdated"
        status_raw = str(a.get("status") or "unknown").lower()
        is_core = aid == "000"
        rst = rtr_map.get(aid) or {}
        merged_sum = str(a.get("mergedSum") or "")
        config_sum = str(a.get("configSum") or "")
        grp_cfg_status = str(a.get("group_config_status") or "synced")
        if is_core:
            policy_sync_status = "synced"
        elif latest_merged_sum and merged_sum:
            policy_sync_status = "synced" if merged_sum == latest_merged_sum else "stale"
        else:
            policy_sync_status = "synced" if grp_cfg_status.lower() == "synced" else "stale"

        rtr_ready = True if is_core else bool(rst.get("rtr_ready"))
        rtr_ver = latest_rtr_ver if is_core else str(rst.get("rtr_version") or "")
        if is_core or (rtr_ready and rtr_ver == latest_rtr_ver):
            rtr_version_status = "up_to_date"
        elif rtr_ready and rtr_ver:
            rtr_version_status = "outdated"
        else:
            rtr_version_status = "not_installed"

        s_name = _clean_sensor_name(a.get("name") or aid)
        s_ip = str(a.get("ip") or a.get("registerIP") or "-")
        rust_rec = None
        for rag_id, rrec in rust_map.items():
            rsid = str((rrec or {}).get("sensor_id") or "")
            rhn = _clean_sensor_name((rrec or {}).get("hostname") or "").lower()
            rip = str((rrec or {}).get("ip") or "")
            if (rsid and rsid == aid) or (rhn and rhn == s_name.lower()) or (rip and rip != "127.0.0.1" and rip == s_ip):
                rust_rec = (rag_id, rrec)
                break
        rust_online = False
        rust_ver = ""
        rust_id = ""
        rust_rss = 0.0
        if rust_rec:
            rust_id, rinfo = rust_rec
            last_ts = float((rinfo or {}).get("last_seen_ts") or 0.0)
            rust_online = (now_ts - last_ts) <= 60.0
            rust_ver = str((rinfo or {}).get("version") or "1.0.0")
            rust_rss = float((rinfo or {}).get("rss_mb") or 0.0)
            if rust_online:
                rtr_ready = True

        sensors.append(
            {
                "id": aid,
                "name": s_name,
                "ip": s_ip,
                "os": os_str,
                "os_arch": os_arch,
                "os_build": os_build,
                "platform": _clean_sensor_name(os_plat).lower(),
                "version": ver or "Rastro EDR v4.14.10",
                "version_status": version_status,
                "status": status_raw,
                "groups": a.get("group") or ["default"],
                "last_keepalive": a.get("lastKeepAlive") or "",
                "last_keepalive_wib": utc_str_to_wib(a.get("lastKeepAlive")),
                "registered_wib": utc_str_to_wib(a.get("dateAdd")),
                "is_core": is_core,
                "merged_sum": merged_sum,
                "config_sum": config_sum,
                "policy_sync_status": policy_sync_status,
                "rtr_ready": rtr_ready,
                "rtr_version": rtr_ver,
                "rtr_version_status": rtr_version_status,
                "rtr_core_source": "rust-native" if rust_online else ("local-core+shared" if is_core else str(rst.get("core_source") or "telemetry-only")),
                "rtr_last_seen_wib": str((rust_rec[1].get("last_seen_wib") if rust_rec else "") or rst.get("last_seen_wib") or ""),
                "group_config_status": grp_cfg_status,
                "rust_agent_online": rust_online,
                "rust_agent_id": rust_id,
                "rust_agent_version": rust_ver,
                "rust_agent_rss_mb": rust_rss,
            }
        )

    # Append standalone pure-Rust agents not tied to an enrolled ID
    matched_rust_ids = {s.get("rust_agent_id") for s in sensors if s.get("rust_agent_id")}
    for rag_id, rinfo in rust_map.items():
        if rag_id in matched_rust_ids:
            continue
        last_ts = float((rinfo or {}).get("last_seen_ts") or 0.0)
        is_online = (now_ts - last_ts) <= 60.0
        sensors.append(
            {
                "id": rag_id,
                "name": _clean_sensor_name((rinfo or {}).get("hostname") or rag_id),
                "ip": str((rinfo or {}).get("ip") or "-"),
                "os": _clean_sensor_name(str((rinfo or {}).get("os") or "Linux/Windows")),
                "os_arch": str((rinfo or {}).get("arch") or "x86_64"),
                "os_build": "Rust Native",
                "platform": str((rinfo or {}).get("platform") or "linux").lower(),
                "version": f"rastro-agent v{(rinfo or {}).get('version') or '1.0.0'}",
                "version_status": "up_to_date",
                "status": "active" if is_online else "disconnected",
                "groups": ["rust-native"],
                "last_keepalive": "",
                "last_keepalive_wib": str((rinfo or {}).get("last_seen_wib") or "-"),
                "registered_wib": str((rinfo or {}).get("last_seen_wib") or "-"),
                "is_core": False,
                "merged_sum": "",
                "config_sum": "",
                "policy_sync_status": "synced",
                "rtr_ready": is_online,
                "rtr_version": str((rinfo or {}).get("version") or "1.0.0"),
                "rtr_version_status": "up_to_date",
                "rtr_core_source": "rust-native",
                "rtr_last_seen_wib": str((rinfo or {}).get("last_seen_wib") or "-"),
                "group_config_status": "synced",
                "rust_agent_online": is_online,
                "rust_agent_id": rag_id,
                "rust_agent_version": str((rinfo or {}).get("version") or "1.0.0"),
                "rust_agent_rss_mb": float((rinfo or {}).get("rss_mb") or 0.0),
            }
        )

    return {
        "api_ok": api_ok,
        "error": err_msg,
        "baselines": baselines,
        "summary": {
            "total": len(sensors),
            "active": sum(1 for s in sensors if s["status"] == "active"),
            "disconnected": sum(1 for s in sensors if s["status"] != "active"),
            "windows": sum(1 for s in sensors if "win" in s["platform"]),
            "linux": sum(1 for s in sensors if any(k in s["platform"] for k in ("ubuntu", "debian", "centos", "rhel", "rocky", "linux"))),
            "up_to_date": sum(1 for s in sensors if s["version_status"] == "up_to_date"),
            "outdated": sum(1 for s in sensors if s["version_status"] != "up_to_date"),
            "rtr_ready": sum(1 for s in sensors if s["rtr_ready"]),
            "rust_agents_online": sum(1 for s in sensors if s.get("rust_agent_online")),
            "policy_synced": sum(1 for s in sensors if s["policy_sync_status"] == "synced"),
            "policy_stale": sum(1 for s in sensors if s["policy_sync_status"] != "synced"),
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
        script_url = f"https://{srv}/rastro-assets/install-rastro-edr.ps1"
        extra = "" if include_cmd_capture else " -SkipSysmon"
        name_arg = f" -SensorName '{sname}'" if sname else ""
        cmd = (
            f"powershell -NoProfile -ExecutionPolicy Bypass -Command \""
            f"[System.Net.ServicePointManager]::ServerCertificateValidationCallback={{$true}}; "
            f"iex ((New-Object Net.WebClient).DownloadString('{script_url}'));\" "
            f"# Or download & run: .\\install-rastro-edr.ps1 -ServerIP {srv}{name_arg} -Group {grp}{extra}"
        )
        direct_cmd = (
            f"[Net.ServicePointManager]::ServerCertificateValidationCallback={{$true}}; "
            f"Invoke-WebRequest -Uri '{script_url}' -OutFile \"$env:TEMP\\install-rastro-edr.ps1\"; "
            f"& \"$env:TEMP\\install-rastro-edr.ps1\" -ServerIP '{srv}'{name_arg} -Group '{grp}'{extra}"
        )
        features = [
            "Silent MSI install & auto-enroll (port 1515/TCP) + telemetry TLS stream (1514/TCP)",
            "Enables Windows EventID 4688 Process Creation CommandLine + PowerShell 4104 ScriptBlock Logging",
            "Installs Sysmon64 + Rastro XML (EventID 1 Process/CmdLine, 3 Network, 10 LSASS, 11 File, 13 Registry, 22 DNS)" if include_cmd_capture else "Sysmon skipped (-SkipSysmon); 4688 & 4104 remain active",
        ]
    elif os_k == "macos":
        script_url = f"https://{srv}/rastro-assets/install-rastro-edr-macos.sh"
        name_arg = f" --name {sname}" if sname else ""
        direct_cmd = f"curl -skL '{script_url}' | sudo bash -s -- --server {srv}{name_arg} --group {grp}"
        features = [
            "Auto-detects Apple Silicon (arm64) vs Intel (x86_64)",
            "Installs sensor daemon and enrolls to RastroSOC",
        ]
    else:
        script_url = f"https://{srv}/rastro-assets/install-rastro-edr.sh"
        name_arg = f" --name {sname}" if sname else ""
        no_aud = "" if include_cmd_capture else " --no-auditd"
        direct_cmd = f"curl -skL '{script_url}' | sudo bash -s -- --server {srv}{name_arg} --group {grp}{no_aud}"
        features = [
            "Auto-detects Ubuntu/Debian (apt) & RHEL/Rocky/CentOS (yum/dnf)",
            "Configures auditd execve syscall logging (-k rastro_execve) capturing every executed Linux command & arguments" if include_cmd_capture else "auditd capture skipped (--no-auditd)",
        ]

    return {
        "os": os_k,
        "server_ip": srv,
        "script_url": script_url,
        "sysmon_xml_url": f"https://{srv}/rastro-assets/rastro-sysmon.xml",
        "command": direct_cmd,
        "features": features,
        "ports_required": ["1514/TCP (Encrypted Sensor Telemetry)", "1515/TCP (Zero-Touch Enrollment)", "443/TCP (Installer Script Pull)"],
    }


def _fallback_parse_command(row):
    """Extract process, command-line & kernel syscall telemetry with backward-compat fallback."""
    pname = str(row.get("proc_name") or "").strip()
    pcmd = str(row.get("proc_cmd") or "").strip()
    pparent = str(row.get("proc_parent") or "").strip()
    puser = str(row.get("proc_user") or "").strip()
    ppid = str(row.get("proc_pid") or "").strip()
    k_syscall = str(row.get("kernel_syscall") or "").strip()
    k_ppid = str(row.get("kernel_ppid") or "").strip() or pparent
    k_uid = str(row.get("kernel_uid") or "").strip()
    k_cwd = str(row.get("kernel_cwd") or "").strip()
    k_exe = str(row.get("kernel_exe") or "").strip()
    log = str(row.get("full_log") or "")

    if not pcmd and log:
        m = re.search(r"COMMAND=([^\r\n]+)", log)
        if m:
            pcmd = m.group(1).strip()
            if not pname:
                pname = pcmd.split()[0].split("/")[-1]
            if not k_syscall:
                k_syscall = "sudo/exec"
            if not k_exe:
                k_exe = pcmd.split()[0]
        elif not pname:
            m2 = re.search(r"(?:CommandLine|NewProcessName|Image):\s*([^\r\n]+)", log, re.I)
            if m2:
                pcmd = m2.group(1).strip()
                pname = pcmd.split()[0].split("\\")[-1]
                if not k_syscall:
                    k_syscall = "Win-Process"
                if not k_exe:
                    k_exe = pcmd.split()[0]
    if not puser and log:
        mu = re.search(r"^\s*\w+\s+\d+\s+[\d:]+\s+\S+\s+sudo(?:\[\d+\])?:\s*([^\s:]+)\s*:", log)
        if mu:
            puser = mu.group(1)
    if not k_uid:
        k_uid = puser
    if not pcmd:
        pcmd = str(row.get("det_title") or row.get("rule_description") or "")
    if not k_syscall:
        src = str(row.get("source") or "").lower()
        if src == "ndr":
            k_syscall = "network/NDR"
        elif "sudo" in str(row.get("rule_description") or "").lower() or "COMMAND=" in log:
            k_syscall = "sudo/exec"
        elif pcmd and pname:
            k_syscall = "execve"
    if not k_exe and pname and pname != "-":
        k_exe = pname
    return pname, pcmd, pparent, puser, ppid, k_syscall, k_ppid, k_uid, k_cwd, k_exe


def _sev_from_level(lvl, ioa_id=""):
    lvl_i = int(lvl or 0)
    if ioa_id or lvl_i >= 12:
        return "critical"
    if lvl_i >= 8:
        return "high"
    if lvl_i >= 5:
        return "medium"
    return "low"


def _row_to_telemetry_event(r):
    pname, pcmd, pparent, puser, ppid, k_syscall, k_ppid, k_uid, k_cwd, k_exe = _fallback_parse_command(r)
    return {
        "alert_id": r.get("alert_id") or "",
        "ts": r.get("ts") or "",
        "ts_wib": utc_str_to_wib(r.get("ts")),
        "agent_id": r.get("agent_id") or "",
        "host": _clean_sensor_name(r.get("agent_name") or r.get("source_ip") or "-"),
        "source": r.get("source") or "endpoint",
        "source_ip": r.get("source_ip") or r.get("src_ip") or "-",
        "src_ip": r.get("src_ip") or "",
        "dst_ip": r.get("dst_ip") or "",
        "rule_id": str(r.get("rule_id") or ""),
        "rule_level": int(r.get("rule_level") or 0),
        "rule_description": _clean_sensor_name(r.get("rule_description") or r.get("det_title") or ""),
        "det_title": _clean_sensor_name(r.get("det_title") or ""),
        "det_risk_score": int(r.get("det_risk_score") or 0),
        "proc_user": _clean_sensor_name(puser) or "-",
        "proc_parent": _clean_sensor_name(pparent) or "-",
        "proc_name": _clean_sensor_name(pname) or "-",
        "proc_pid": ppid or "-",
        "proc_cmd": _clean_sensor_name(pcmd),
        "kernel_syscall": k_syscall or "-",
        "kernel_ppid": k_ppid or "-",
        "kernel_uid": _clean_sensor_name(k_uid) or "-",
        "kernel_cwd": _clean_sensor_name(k_cwd) or "-",
        "kernel_exe": _clean_sensor_name(k_exe) or "-",
        "ioa_id": r.get("ioa_id") or "",
        "ioa_name": r.get("ioa_name") or "",
        "mitre_ids": r.get("mitre_ids") or [],
        "raw_preview": _clean_sensor_name(str(r.get("full_log") or r.get("det_description") or "")[:900]),
    }


def search_process_telemetry(ch_query, q="", host="", time_range="24h", limit=80):
    """Search CrowdStrike-style process, command-line & kernel syscall telemetry from ClickHouse with WIB timestamps."""
    rng_map = {"1h": "1 HOUR", "6h": "6 HOUR", "24h": "24 HOUR", "7d": "7 DAY", "30d": "30 DAY"}
    clauses = [
        "(proc_cmd != '' OR proc_name != '' OR kernel_syscall != '' OR positionCaseInsensitive(full_log, 'COMMAND=') > 0 "
        "OR rule_id IN ('5402','80784','80790','102000','102001','102002','102003','102004','102005','102006','102007','102008','102009','102010','102011','102012','102013','102014','102015'))"
    ]
    params = {}
    if time_range in rng_map:
        clauses.append(f"a.ts >= now() - INTERVAL {rng_map[time_range]}")
    if host:
        params["host"] = host.strip()
        clauses.append("(positionCaseInsensitive(agent_name, {host:String}) > 0 OR agent_id = {host:String} OR source_ip = {host:String} OR src_ip = {host:String})")
    if q:
        params["q"] = q.strip()
        clauses.append(
            "(positionCaseInsensitive(proc_cmd, {q:String}) > 0 OR positionCaseInsensitive(proc_name, {q:String}) > 0 "
            "OR positionCaseInsensitive(kernel_syscall, {q:String}) > 0 OR positionCaseInsensitive(kernel_exe, {q:String}) > 0 "
            "OR positionCaseInsensitive(full_log, {q:String}) > 0 OR positionCaseInsensitive(ioa_name, {q:String}) > 0)"
        )

    where_sql = "WHERE " + " AND ".join(clauses)
    lim = max(1, min(200, int(limit)))
    rows = (
        ch_query(
            f"""
            SELECT
                toString(a.ts) AS ts, alert_id, rule_id, rule_level, rule_description,
                agent_id, agent_name, source, source_ip, src_ip, dst_ip, mitre_ids,
                det_title, det_risk_score, det_description,
                proc_name, proc_cmd, proc_parent, proc_user, proc_pid,
                kernel_syscall, kernel_ppid, kernel_uid, kernel_cwd, kernel_exe,
                ioa_id, ioa_name, full_log
            FROM rastrosoc.alerts AS a
            {where_sql}
            ORDER BY a.ts DESC
            LIMIT {lim}
            """,
            params,
        ).get("data")
        or []
    )

    out = [_row_to_telemetry_event(r) for r in rows]
    return {"range": time_range, "count": len(out), "processes": out}


def _build_falcon_tree_from_rows(rows, root_label="Rastro Sensor Telemetry", root_ip="", root_os=""):
    """Build an interactive CrowdStrike Falcon Threat / Process Execution Tree JSON with WIB & Kernel metadata."""
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    nodes_map = {}
    edges_map = {}
    timeline = []

    def upsert_node(nid, kind, col, label, sublabel, severity="info", badge="", details=None):
        nid_clean = _clean_sensor_name(nid)
        clean_lbl = _clean_sensor_name(label)
        clean_sub = _clean_sensor_name(sublabel)
        clean_det = _clean_dict(details)
        existing = nodes_map.get(nid_clean)
        if existing:
            existing["count"] += 1
            if sev_rank.get(severity, 0) > sev_rank.get(existing["severity"], 0):
                existing["severity"] = severity
            if clean_det:
                for k, v in clean_det.items():
                    if v and (not existing["details"].get(k)):
                        existing["details"][k] = v
                if clean_det.get("ts_wib"):
                    existing["details"]["ts_wib"] = clean_det["ts_wib"]
            return existing
        node = {
            "id": nid_clean,
            "kind": kind,
            "col": col,
            "label": clean_lbl[:46],
            "sublabel": clean_sub[:58],
            "severity": severity,
            "count": 1,
            "badge": _clean_sensor_name(badge)[:24],
            "details": clean_det,
        }
        nodes_map[nid_clean] = node
        return node

    def upsert_edge(src, dst, label="", severity="info"):
        src_c, dst_c = _clean_sensor_name(src), _clean_sensor_name(dst)
        key = (src_c, dst_c)
        existing = edges_map.get(key)
        if existing:
            if sev_rank.get(severity, 0) > sev_rank.get(existing["severity"], 0):
                existing["severity"] = severity
            return
        edges_map[key] = {"from": src_c, "to": dst_c, "label": _clean_sensor_name(label)[:24], "severity": severity}

    events = [_row_to_telemetry_event(r) for r in rows]
    sensor_roots_added = 0
    proc_nodes_added = 0

    for idx, ev in enumerate(events[:80]):
        sev = _sev_from_level(ev["rule_level"], ev["ioa_id"])
        host_name = ev["host"] if ev["host"] and ev["host"] != "-" else (root_label or ev["source_ip"])
        s_ip = ev["source_ip"] if ev["source_ip"] != "-" else root_ip
        sensor_id = f"sensor:{host_name}"
        if sensor_roots_added < 6 or sensor_id in nodes_map:
            upsert_node(
                sensor_id, "sensor", 0, host_name,
                f"{s_ip or '-'} · {root_os or ev['source'].upper()}",
                severity=sev, badge=ev["source"].upper(),
                details={"host": host_name, "source_ip": s_ip, "ts_wib": ev["ts_wib"], "rule_description": ev["rule_description"]},
            )
            sensor_roots_added = sum(1 for n in nodes_map.values() if n["col"] == 0)
        if sensor_id not in nodes_map:
            continue

        # Col 1: Parent Process (for Endpoint/Kernel) OR Source IP (for NDR)
        is_ndr = ev["source"] == "ndr" or (ev["src_ip"] and ev["proc_name"] == "-")
        if is_ndr:
            p_label = ev["src_ip"] or ev["source_ip"] or "External Source"
            p_sub = f"Entity Origin · {ev['source'].upper()}"
            parent_nid = f"src:{p_label}"
            p_kind = "parent"
            edge_l01 = "observed"
        else:
            par = ev["proc_parent"] if ev["proc_parent"] not in ("", "-") else (f"uid:{ev['proc_user']}" if ev["proc_user"] != "-" else "kernel-init")
            p_label = par.split("\\")[-1].split("/")[-1]
            p_sub = f"PPID {ev['kernel_ppid']} · User {ev['proc_user']}"
            parent_nid = f"par:{host_name}:{p_label}"
            p_kind = "parent"
            edge_l01 = "spawns"

        upsert_node(
            parent_nid, p_kind, 1, p_label, p_sub,
            severity="medium" if sev == "low" else sev,
            badge="SOURCE" if is_ndr else "PARENT",
            details={
                "host": host_name, "source_ip": s_ip, "src_ip": ev["src_ip"],
                "ppid": ev["kernel_ppid"], "user": ev["proc_user"], "uid": ev["kernel_uid"],
                "ts_wib": ev["ts_wib"], "cmd": ev["proc_cmd"], "alert_id": ev["alert_id"],
            },
        )
        upsert_edge(sensor_id, parent_nid, edge_l01, sev)

        # Col 2: Executed Process / Kernel Syscall / Detection
        ksc = ev["kernel_syscall"]
        if is_ndr:
            mid_label = ev["det_title"] or ev["rule_description"] or "NDR Detection"
            mid_sub = f"Rule {ev['rule_id']} · Risk {ev['det_risk_score'] or '-'}"
            mid_kind = "ndr"
            mid_badge = f"L{ev['rule_level']}"
            mid_key = f"ndr:{ev['rule_id']}:{mid_label[:28]}"
            edge_l12 = "triggered"
        else:
            pname = ev["proc_name"] if ev["proc_name"] not in ("", "-") else (ev["rule_description"][:28] or "exec")
            mid_label = pname
            mid_sub = f"{ksc} · PID {ev['proc_pid']} · {(ev['proc_cmd'] or '')[:32]}"
            mid_kind = "kernel" if ksc in ("ptrace", "init_module", "finit_module", "delete_module", "setuid", "setgid") else "process"
            mid_badge = ksc if ksc != "-" else f"L{ev['rule_level']}"
            mid_key = f"proc:{host_name}:{pname}:{ksc}"
            edge_l12 = ksc if ksc != "-" else "execve"

        if proc_nodes_added < 12 or mid_key in nodes_map:
            upsert_node(
                mid_key, mid_kind, 2, mid_label, mid_sub,
                severity=sev, badge=mid_badge,
                details={
                    "alert_id": ev["alert_id"],
                    "host": host_name,
                    "source_ip": s_ip,
                    "src_ip": ev["src_ip"],
                    "dst_ip": ev["dst_ip"],
                    "pid": ev["proc_pid"],
                    "ppid": ev["kernel_ppid"],
                    "uid": ev["kernel_uid"],
                    "user": ev["proc_user"],
                    "syscall": ksc,
                    "exe": ev["kernel_exe"],
                    "cwd": ev["kernel_cwd"],
                    "cmd": ev["proc_cmd"],
                    "ioa_id": ev["ioa_id"],
                    "ioa_name": ev["ioa_name"],
                    "mitre_ids": ev["mitre_ids"],
                    "rule_id": ev["rule_id"],
                    "rule_level": ev["rule_level"],
                    "ts_wib": ev["ts_wib"],
                    "raw_preview": ev["raw_preview"],
                },
            )
            proc_nodes_added = sum(1 for n in nodes_map.values() if n["col"] == 2)
            upsert_edge(parent_nid, mid_key, edge_l12, sev)

            if len(timeline) < 12:
                timeline.append({
                    "step": len(timeline) + 1,
                    "ts_wib": ev["ts_wib"],
                    "node_id": _clean_sensor_name(mid_key),
                    "title": _clean_sensor_name(f"{mid_label} ({ksc})"),
                    "severity": sev,
                })

            # Col 3: Behavioral IOA or Destination Network Node
            col3_nid = None
            if ev["ioa_id"]:
                col3_nid = f"ioa:{ev['ioa_id']}"
                upsert_node(
                    col3_nid, "ioa", 3, f"{ev['ioa_id']}: {ev['ioa_name']}",
                    f"Behavioral IOA · Host {host_name}",
                    severity="critical", badge="IOA",
                    details={
                        "alert_id": ev["alert_id"], "host": host_name, "ioa_id": ev["ioa_id"],
                        "ioa_name": ev["ioa_name"], "syscall": ksc, "cmd": ev["proc_cmd"],
                        "mitre_ids": ev["mitre_ids"], "ts_wib": ev["ts_wib"],
                    },
                )
                upsert_edge(mid_key, col3_nid, "matches IOA", "critical")
            elif ev["dst_ip"]:
                col3_nid = f"dst:{ev['dst_ip']}"
                upsert_node(
                    col3_nid, "network", 3, ev["dst_ip"],
                    f"Target Endpoint / External IP",
                    severity="high" if sev == "critical" else sev, badge="DST IP",
                    details={
                        "alert_id": ev["alert_id"], "host": host_name, "src_ip": ev["src_ip"],
                        "dst_ip": ev["dst_ip"], "ts_wib": ev["ts_wib"], "cmd": ev["proc_cmd"],
                    },
                )
                upsert_edge(mid_key, col3_nid, "connects", sev)

            # Col 4: MITRE ATT&CK Techniques
            for mid in (ev["mitre_ids"] or [])[:2]:
                m_nid = f"mitre:{mid}"
                upsert_node(
                    m_nid, "mitre", 4, mid,
                    f"MITRE ATT&CK · {ev['ioa_name'] or ev['rule_description'][:32]}",
                    severity=sev, badge="ATT&CK",
                    details={"mitre_ids": [mid], "host": host_name, "ts_wib": ev["ts_wib"], "cmd": ev["proc_cmd"]},
                )
                upsert_edge(col3_nid or mid_key, m_nid, "technique", sev)

    nodes = sorted(nodes_map.values(), key=lambda n: (n["col"], -sev_rank.get(n["severity"], 0), -n["count"]))
    return {
        "nodes": nodes,
        "edges": list(edges_map.values()),
        "timeline": timeline,
        "summary": {
            "nodes": len(nodes),
            "edges": len(edges_map),
            "ioa_nodes": sum(1 for n in nodes if n["kind"] == "ioa"),
            "kernel_nodes": sum(1 for n in nodes if n["kind"] in ("kernel", "process")),
            "mitre_nodes": sum(1 for n in nodes if n["kind"] == "mitre"),
        },
    }


def get_sensor_telemetry(cfg, ch_query, agent_id, q="", time_range="24h", limit=120):
    """Return full executed command list, kernel-level syscall events & Falcon process tree for a single sensor."""
    fleet = list_edr_agents(cfg)
    aid_s = str(agent_id or "").strip()
    sensor = next(
        (s for s in fleet.get("sensors", []) if s["id"] == aid_s or s["name"].lower() == aid_s.lower() or s["ip"] == aid_s),
        None,
    )
    is_enrolled = sensor is not None
    if not sensor:
        sensor = {
            "id": aid_s,
            "name": _clean_sensor_name(aid_s),
            "ip": aid_s,
            "os": "Network / Syslog Sensor",
            "platform": "network",
            "version": "Rastro Stream",
            "status": "active",
            "groups": ["network"],
            "last_keepalive_wib": "-",
            "is_core": False,
        }

    rng_map = {"1h": "1 HOUR", "6h": "6 HOUR", "24h": "24 HOUR", "7d": "7 DAY", "30d": "30 DAY"}
    clauses = []
    params = {}
    if time_range in rng_map:
        clauses.append(f"a.ts >= now() - INTERVAL {rng_map[time_range]}")

    if sensor.get("is_core"):
        clauses.append(
            "((a.agent_id IN ('000', '') AND a.source = 'endpoint') "
            "OR positionCaseInsensitive(a.agent_name, 'wazuh') > 0 "
            "OR positionCaseInsensitive(a.agent_name, 'rastro') > 0 "
            "OR a.source_ip = '10.100.31.111')"
        )
    elif is_enrolled:
        params["aid"] = sensor["id"]
        params["sname"] = sensor["name"]
        params["sip"] = sensor["ip"]
        clauses.append(
            "(a.agent_id = {aid:String} OR a.source_ip = {sip:String} OR a.src_ip = {sip:String} "
            "OR positionCaseInsensitive(a.agent_name, {sname:String}) > 0)"
        )
    else:
        params["sip"] = sensor["ip"]
        clauses.append("(a.source_ip = {sip:String} OR a.src_ip = {sip:String} OR a.dst_ip = {sip:String})")

    if q.strip():
        params["q"] = q.strip()
        clauses.append(
            "(positionCaseInsensitive(proc_cmd, {q:String}) > 0 OR positionCaseInsensitive(proc_name, {q:String}) > 0 "
            "OR positionCaseInsensitive(kernel_syscall, {q:String}) > 0 OR positionCaseInsensitive(kernel_exe, {q:String}) > 0 "
            "OR positionCaseInsensitive(full_log, {q:String}) > 0 OR positionCaseInsensitive(det_title, {q:String}) > 0 "
            "OR positionCaseInsensitive(rule_description, {q:String}) > 0)"
        )

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    lim = max(1, min(250, int(limit)))
    rows = (
        ch_query(
            f"""
            SELECT
                toString(a.ts) AS ts, alert_id, rule_id, rule_level, rule_description,
                agent_id, agent_name, source, source_ip, src_ip, dst_ip, mitre_ids,
                det_title, det_risk_score, det_description,
                proc_name, proc_cmd, proc_parent, proc_user, proc_pid,
                kernel_syscall, kernel_ppid, kernel_uid, kernel_cwd, kernel_exe,
                ioa_id, ioa_name, full_log
            FROM rastrosoc.alerts AS a
            {where_sql}
            ORDER BY a.ts DESC
            LIMIT {lim}
            """,
            params,
        ).get("data")
        or []
    )

    events = [_row_to_telemetry_event(r) for r in rows]
    syscalls_cnt = {}
    bins_cnt = {}
    users_set = set()
    cmd_count = 0
    kernel_count = 0
    ioa_hits = 0
    for ev in events:
        if ev["proc_cmd"] and ev["proc_cmd"] != ev["rule_description"]:
            cmd_count += 1
        elif ev["proc_name"] != "-" or ev["kernel_syscall"] not in ("-", "network/NDR"):
            cmd_count += 1
        sc = ev["kernel_syscall"]
        if sc and sc != "-":
            kernel_count += 1
            syscalls_cnt[sc] = syscalls_cnt.get(sc, 0) + 1
        bn = ev["proc_name"]
        if bn and bn != "-":
            bins_cnt[bn] = bins_cnt.get(bn, 0) + 1
        if ev["proc_user"] and ev["proc_user"] != "-":
            users_set.add(ev["proc_user"])
        if ev["ioa_id"]:
            ioa_hits += 1

    top_sc = [{"name": k, "count": v} for k, v in sorted(syscalls_cnt.items(), key=lambda kv: -kv[1])[:8]]
    top_bins = [{"name": k, "count": v} for k, v in sorted(bins_cnt.items(), key=lambda kv: -kv[1])[:8]]

    tree = _build_falcon_tree_from_rows(
        rows,
        root_label=sensor["name"],
        root_ip=sensor["ip"],
        root_os=sensor["os"],
    )

    return {
        "sensor": sensor,
        "range": time_range,
        "summary": {
            "total_events": len(events),
            "commands_count": cmd_count,
            "kernel_syscalls_count": kernel_count,
            "ioa_hits": ioa_hits,
            "unique_binaries": len(bins_cnt),
            "unique_users": len(users_set),
            "top_syscalls": top_sc,
            "top_binaries": top_bins,
        },
        "events": events,
        "tree": tree,
    }


def build_falcon_attack_graph(ch_query, host="", entity_ip="", incident_id="", time_range="30d"):
    """Build unified CrowdStrike Falcon Threat & Kernel Process Tree graph across NDR + EDR telemetry."""
    rng_map = {"1h": "1 HOUR", "6h": "6 HOUR", "24h": "24 HOUR", "7d": "7 DAY", "30d": "30 DAY"}
    clauses = []
    params = {}
    if time_range in rng_map:
        clauses.append(f"a.ts >= now() - INTERVAL {rng_map[time_range]}")
    if host.strip():
        params["host"] = host.strip()
        clauses.append("(positionCaseInsensitive(agent_name, {host:String}) > 0 OR agent_id = {host:String} OR source_ip = {host:String})")
    if entity_ip.strip():
        params["eip"] = entity_ip.strip()
        clauses.append("(src_ip = {eip:String} OR dst_ip = {eip:String} OR source_ip = {eip:String})")
    if incident_id.strip():
        inc_rows = ch_query(
            "SELECT entity_ip FROM rastrosoc.correlated_incidents WHERE incident_id = {iid:String} LIMIT 1",
            {"iid": incident_id.strip()},
        ).get("data") or []
        if inc_rows and inc_rows[0].get("entity_ip"):
            params["eip2"] = inc_rows[0]["entity_ip"]
            clauses.append("(src_ip = {eip2:String} OR dst_ip = {eip2:String} OR source_ip = {eip2:String})")

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = (
        ch_query(
            f"""
            SELECT
                toString(a.ts) AS ts, alert_id, rule_id, rule_level, rule_description,
                agent_id, agent_name, source, source_ip, src_ip, dst_ip, mitre_ids,
                det_title, det_risk_score, det_description,
                proc_name, proc_cmd, proc_parent, proc_user, proc_pid,
                kernel_syscall, kernel_ppid, kernel_uid, kernel_cwd, kernel_exe,
                ioa_id, ioa_name, full_log
            FROM rastrosoc.alerts AS a
            {where_sql}
            ORDER BY (ioa_id != '' OR kernel_syscall != '' OR proc_cmd != '') DESC, a.rule_level DESC, a.ts DESC
            LIMIT 120
            """,
            params,
        ).get("data")
        or []
    )
    graph = _build_falcon_tree_from_rows(rows, root_label=host or entity_ip or "rastrosoc-core")
    graph["range"] = time_range
    graph["filter"] = {"host": host, "entity_ip": entity_ip, "incident_id": incident_id}
    return graph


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
            FROM rastrosoc.alerts AS a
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
        pname, pcmd, pparent, puser, _ppid, k_sc, _kppid, _kuid, _kcwd, k_exe = _fallback_parse_command(row)
        haystack = f"{pparent} {pname} {pcmd} {k_sc} {k_exe} {row.get('det_title','')} {row.get('rule_description','')} {row.get('full_log','')[:600]}"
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
