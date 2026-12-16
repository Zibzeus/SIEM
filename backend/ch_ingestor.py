#!/usr/bin/env python3
"""Tail /var/ossec/logs/alerts/alerts.json and dual-write normalized alerts to ClickHouse."""
import json
import os
import re
import signal
import sys
import time
from datetime import datetime, timezone
import requests

ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"
OFFSET_PATH = "/var/lib/virtus-siem/ch_offset.json"
CH_URL = "http://127.0.0.1:8123/"
BATCH_SIZE = 500
RUNNING = True

IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")

SYSCALL_NAMES = {
    "59": "execve",
    "322": "execveat",
    "101": "ptrace",
    "105": "setuid",
    "106": "setgid",
    "175": "init_module",
    "313": "finit_module",
    "176": "delete_module",
    "2": "open",
    "257": "openat",
    "42": "connect",
    "62": "kill",
    "90": "chmod",
    "92": "chown",
    "221": "execve",
    "117": "ptrace",
}


def handle_sig(signum, frame):
    global RUNNING
    RUNNING = False


signal.signal(signal.SIGTERM, handle_sig)
signal.signal(signal.SIGINT, handle_sig)


def parse_ts(ts_str):
    if not ts_str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    try:
        s = ts_str.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        elif len(s) >= 5 and (s[-5] in ("+", "-")) and s[-3] != ":":
            s = s[:-2] + ":" + s[-2:]
        dt = datetime.fromisoformat(s)
        dt_utc = dt.astimezone(timezone.utc)
        return dt_utc.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    except Exception:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def to_int(val, default=0):
    try:
        return int(float(val))
    except Exception:
        return default


def normalize_alert(line):
    try:
        obj = json.loads(line)
    except Exception:
        return None

    rule = obj.get("rule") or {}
    agent = obj.get("agent") or {}
    decoder = obj.get("decoder") or {}
    data = obj.get("data") or {}
    det = data.get("detection") or {}
    rec = data.get("record") or {}
    ctx = data.get("context") or {}

    groups = rule.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]

    mitre_raw = (rule.get("mitre") or {}).get("id") or []
    if isinstance(mitre_raw, str):
        mitre_raw = [mitre_raw]

    decoder_name = str(decoder.get("name") or "")
    if "extrahop" in groups or decoder_name.startswith("eh-"):
        source = "ndr"
    elif "ods_cef" in groups or decoder_name.startswith("ods-"):
        source = "syslog"
    else:
        source = "endpoint"

    location = str(obj.get("location") or "")
    agent_ip = str(agent.get("ip") or "")
    if IPV4_RE.match(location):
        source_ip = location
    elif IPV4_RE.match(agent_ip):
        source_ip = agent_ip
    else:
        source_ip = "10.100.31.111"

    src_ip = str(
        det.get("src_ip")
        or data.get("srcip")
        or rec.get("clientAddr")
        or ctx.get("client_ip")
        or ((rec.get("client") or {}).get("senderAddr") if isinstance(rec.get("client"), dict) else "")
        or ""
    )
    dst_ip = str(
        det.get("dst_ip")
        or data.get("dstip")
        or rec.get("serverAddr")
        or ctx.get("server_ip")
        or ((rec.get("server") or {}).get("senderAddr") if isinstance(rec.get("server"), dict) else "")
        or ""
    )
    src_mac = str(det.get("src_mac") or "")
    dst_mac = str(det.get("dst_mac") or "")

    if MAC_RE.match(src_ip):
        if not src_mac:
            src_mac = src_ip
        src_ip = ""
    if MAC_RE.match(dst_ip):
        if not dst_mac:
            dst_mac = dst_ip
        dst_ip = ""

    # Extract CrowdStrike-style process & command-line + kernel syscall telemetry + Behavioral IOA tags
    proc_name = ""
    proc_cmd = ""
    proc_parent = ""
    proc_user = ""
    proc_pid = ""
    kernel_syscall = ""
    kernel_ppid = ""
    kernel_uid = ""
    kernel_cwd = ""
    kernel_exe = ""
    full_log_str = str(obj.get("full_log") or "")

    win = data.get("win") or {}
    ed = win.get("eventdata") or {}
    if isinstance(ed, dict) and ed:
        img = str(ed.get("image") or ed.get("newProcessName") or "")
        if img:
            proc_name = img.split("\\")[-1]
        elif ed.get("scriptBlockText"):
            proc_name = "powershell.exe"
        proc_cmd = str(ed.get("commandLine") or ed.get("scriptBlockText") or "")[:2000]
        proc_parent = str(ed.get("parentImage") or ed.get("parentProcessName") or "")
        proc_user = str(ed.get("user") or ed.get("subjectUserName") or "")
        proc_pid = str(ed.get("processId") or ed.get("newProcessId") or "")
        eid = str((win.get("system") or {}).get("eventID") or "")
        if "sysmon" in location.lower() or "windows_sysmon" in groups:
            kernel_syscall = f"Sysmon-EID{eid}" if eid else "Sysmon"
        elif eid:
            kernel_syscall = f"Win-EID{eid}"
        kernel_ppid = str(ed.get("parentProcessId") or "")
        kernel_uid = str(ed.get("user") or ed.get("subjectUserSid") or ed.get("subjectUserName") or "")
        kernel_cwd = str(ed.get("currentDirectory") or "")
        kernel_exe = img

    aud = data.get("audit") or {}
    if isinstance(aud, dict) and aud:
        exe = str(aud.get("exe") or aud.get("comm") or "")
        if exe and not proc_name:
            proc_name = exe.split("/")[-1]
        if not proc_cmd:
            ex = aud.get("execve")
            if isinstance(ex, dict):
                arg_keys = sorted([k for k in ex.keys() if k.startswith("a") and k[1:].isdigit()], key=lambda x: int(x[1:]))
                args = [str(ex[k]) for k in arg_keys]
                proc_cmd = " ".join(args)[:2000]
            elif isinstance(aud.get("command"), str):
                proc_cmd = aud["command"][:2000]
            elif isinstance(aud.get("file"), dict) and aud["file"].get("name"):
                proc_cmd = f"{exe or 'audit'} -> {aud['file']['name']}"[:2000]
        proc_user = proc_user or str(aud.get("auid") or aud.get("uid") or "")
        proc_pid = proc_pid or str(aud.get("pid") or "")
        proc_parent = proc_parent or str(aud.get("ppid") or "")
        raw_sc = str(aud.get("syscall") or "")
        kernel_syscall = kernel_syscall or SYSCALL_NAMES.get(raw_sc, raw_sc or ("execve" if aud.get("execve") else ""))
        kernel_ppid = kernel_ppid or str(aud.get("ppid") or "")
        kernel_uid = kernel_uid or str(aud.get("uid") or aud.get("euid") or aud.get("auid") or "")
        dir_obj = aud.get("directory")
        kernel_cwd = kernel_cwd or str(aud.get("cwd") or (dir_obj.get("name") if isinstance(dir_obj, dict) else "") or "")
        kernel_exe = kernel_exe or str(aud.get("exe") or aud.get("command") or "")

    if not proc_cmd and full_log_str:
        m = re.search(r"COMMAND=([^\r\n]+)", full_log_str)
        if m:
            proc_cmd = m.group(1).strip()[:2000]
            if not proc_name and proc_cmd:
                proc_name = proc_cmd.split()[0].split("/")[-1]
            proc_user = proc_user or str(data.get("srcuser") or data.get("dstuser") or "")
            if not kernel_syscall:
                kernel_syscall = "sudo/exec"
            if not kernel_exe and proc_cmd:
                kernel_exe = proc_cmd.split()[0]
            if not kernel_uid:
                kernel_uid = str(data.get("dstuser") or data.get("srcuser") or "")

    if not proc_cmd and data.get("command"):
        proc_cmd = str(data.get("command"))[:2000]
        if not proc_name:
            proc_name = proc_cmd.split()[0].split("/")[-1]
        if not kernel_syscall:
            kernel_syscall = "exec"

    ioa_map = {
        "102001": ("IOA-001", "Encoded / Hidden PowerShell"),
        "102002": ("IOA-002", "Credential Dumping / LSASS / Shadow"),
        "102003": ("IOA-003", "Ransomware Shadow Copy Inhibit"),
        "102004": ("IOA-004", "LOLBin Proxy Execution"),
        "102005": ("IOA-005", "Linux Reverse Shell / Pipe-to-Shell"),
        "102006": ("IOA-006", "Web Server or Office Shell Spawn"),
        "102007": ("IOA-007", "AD / Privilege Discovery"),
        "102008": ("IOA-008", "Persistence Creation"),
        "102009": ("IOA-009", "Defense Evasion / Log Clear"),
        "102010": ("IOA-010", "Lateral Movement / Proxy Tooling"),
        "102014": ("IOA-013", "Kernel Syscall Anomaly (ptrace/module/priv)"),
    }
    rid_str = str(rule.get("id") or "")
    ioa_id, ioa_name = ioa_map.get(rid_str, ("", ""))

    return {
        "ts": parse_ts(obj.get("timestamp") or obj.get("@timestamp")),
        "alert_id": str(obj.get("id") or ""),
        "rule_id": rid_str,
        "rule_level": max(0, min(255, to_int(rule.get("level"), 0))),
        "rule_description": str(rule.get("description") or ""),
        "rule_groups": [str(g) for g in groups],
        "mitre_ids": [str(m) for m in mitre_raw],
        "agent_id": str(agent.get("id") or ""),
        "agent_name": str(agent.get("name") or ""),
        "decoder_name": decoder_name,
        "location": location,
        "source": source,
        "source_ip": source_ip,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_mac": src_mac,
        "dst_mac": dst_mac,
        "det_id": str(det.get("id") or ""),
        "det_title": str(det.get("title") or data.get("cef_name") or ""),
        "det_category": str(det.get("category") or ""),
        "det_risk_score": max(0, min(65535, to_int(det.get("risk_score"), 0))),
        "det_cef_severity": max(0, min(255, to_int(det.get("cef_severity") or data.get("cef_severity"), 0))),
        "det_url": str(det.get("url") or ""),
        "det_description": str(det.get("description") or data.get("cef_msg") or ""),
        "full_log": full_log_str,
        "raw_json": line.rstrip("\r\n"),
        "proc_name": proc_name,
        "proc_cmd": proc_cmd,
        "proc_parent": proc_parent,
        "proc_user": proc_user,
        "proc_pid": proc_pid,
        "ioa_id": ioa_id,
        "ioa_name": ioa_name,
        "kernel_syscall": kernel_syscall,
        "kernel_ppid": kernel_ppid,
        "kernel_uid": kernel_uid,
        "kernel_cwd": kernel_cwd,
        "kernel_exe": kernel_exe,
    }


def load_offset():
    if os.path.exists(OFFSET_PATH):
        try:
            with open(OFFSET_PATH, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return {"inode": 0, "offset": 0}


def save_offset(inode, offset):
    tmp = OFFSET_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"inode": inode, "offset": offset}, f)
    os.replace(tmp, OFFSET_PATH)


def flush_batch(session, rows):
    if not rows:
        return True
    payload = "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n"
    r = session.post(CH_URL, params={"query": "INSERT INTO virtus_siem.alerts FORMAT JSONEachRow"}, data=payload.encode("utf-8"), timeout=15)
    if r.status_code != 200:
        print(f"ClickHouse insert error {r.status_code}: {r.text[:300]}", file=sys.stderr, flush=True)
        return False
    return True


def main():
    session = requests.Session()
    state = load_offset()
    inode = state.get("inode", 0)
    offset = state.get("offset", 0)

    while RUNNING:
        if not os.path.exists(ALERTS_PATH):
            time.sleep(1)
            continue
        try:
            st = os.stat(ALERTS_PATH)
        except FileNotFoundError:
            time.sleep(1)
            continue
        if st.st_ino != inode or st.st_size < offset:
            inode = st.st_ino
            offset = 0
        if st.st_size == offset:
            time.sleep(0.5)
            continue
        batch = []
        new_offset = offset
        with open(ALERTS_PATH, "r", encoding="utf-8", errors="replace") as f:
            f.seek(offset)
            while RUNNING:
                line = f.readline()
                if not line or not line.endswith("\n"):
                    break
                new_offset = f.tell()
                row = normalize_alert(line)
                if row is not None:
                    batch.append(row)
                if len(batch) >= BATCH_SIZE:
                    if flush_batch(session, batch):
                        offset = new_offset
                        save_offset(inode, offset)
                        batch.clear()
                    else:
                        time.sleep(2)
                        break
        if batch:
            if flush_batch(session, batch):
                offset = new_offset
                save_offset(inode, offset)
            else:
                time.sleep(2)


if __name__ == "__main__":
    main()
