#!/usr/bin/env python3
"""Rastro RTR (Real Time Response) Engine:
Interactive endpoint command shell, live inventory/telemetry triage, cloud scripts, four-eyes approvals & Audit."""
import base64
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import time
import uuid
from datetime import datetime, timezone

import requests

from correlation_engine import utc_str_to_wib
from edr_ioa import DEFAULT_IOA_RULES, get_sensor_telemetry, list_edr_agents, scan_behavioral_ioas
from mitre_seams import _get_endpoint_jwt
from rastro_auth import can_approve_four_eyes
from update_signing import load_public_key_b64, sign_manifest

RTR_VERSION = "2.1.0"
RTR_SESSIONS_DIR = "/var/lib/rastrosoc/rtr_sessions"
RTR_JOBS_DIR = "/var/lib/rastrosoc/rtr_jobs"
RTR_STATUS_PATH = "/var/lib/rastrosoc/rtr_status.json"
RTR_APPROVALS_DB_PATH = "/var/lib/rastrosoc/rtr_approvals.db"
SHARED_DEFAULT_DIR = "/var/ossec/etc/shared/default"
RASTRO_ASSETS_DIR = "/var/www/rastro-assets"
SAFE_SERVER_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
SAFE_SCRIPT_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
UNSAFE_ARG_CHARS_RE = re.compile(r"[\x00\r\n;|&`$()<>]")

DEFAULT_RTR_SCRIPTS = [
    {
        "name": "triage-linux-quick",
        "os": "linux",
        "tier": "TIER0_READ",
        "description": "Linux fast host triage: uptime, logged-in users, listening sockets & top CPU/mem processes",
        "content": (
            "echo '=== UPTIME & USERS ==='; uptime; who -a 2>/dev/null || w\n"
            "echo '=== LISTENING SOCKETS ==='; ss -tulpn 2>/dev/null | head -n 25 || netstat -tulpn 2>/dev/null | head -n 25\n"
            "echo '=== TOP PROCESSES ==='; ps -eo pid,ppid,user,%cpu,%mem,comm --sort=-%cpu | head -n 16"
        ),
    },
    {
        "name": "hunt-persistence-linux",
        "os": "linux",
        "tier": "TIER0_READ",
        "description": "Hunt cron jobs, systemd timers, SUID binaries in /tmp & SSH authorized_keys",
        "content": (
            "echo '=== CRON ==='; ls -la /etc/cron* 2>/dev/null; crontab -l 2>/dev/null || true\n"
            "echo '=== SYSTEMD TIMERS ==='; systemctl list-timers --all --no-pager 2>/dev/null | head -n 20\n"
            "echo '=== SUSPICIOUS TMP/SUID ==='; find /tmp /var/tmp -maxdepth 3 -perm -4000 2>/dev/null || true\n"
            "echo '=== SSH KEYS ==='; ls -la /root/.ssh /home/*/.ssh 2>/dev/null || true"
        ),
    },
    {
        "name": "hunt-persistence-windows",
        "os": "windows",
        "tier": "TIER0_READ",
        "description": "Windows persistence audit: Run keys, non-Microsoft scheduled tasks & running services",
        "content": (
            "Write-Output '=== RUN KEYS ==='; "
            "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -ErrorAction SilentlyContinue; "
            "Write-Output '=== SCHEDULED TASKS ==='; "
            "Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\\Microsoft\\*'} | Select-Object -First 20 TaskName,State,TaskPath | Format-Table -AutoSize; "
            "Write-Output '=== RUNNING SERVICES ==='; "
            "Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object -First 20 Name,DisplayName | Format-Table -AutoSize"
        ),
    },
    {
        "name": "dump-network-connections",
        "os": "linux",
        "tier": "TIER0_READ",
        "description": "List all active ESTABLISHED TCP network connections with PID and binary name",
        "content": "ss -tunap state established 2>/dev/null | head -n 35 || netstat -antp 2>/dev/null | grep ESTABLISHED | head -n 35",
    },
]

DANGEROUS_PATTERNS = [
    re.compile(r"rm\s+-[a-z]*r[a-z]*f\s+/(?:\s|$|\*)", re.I),
    re.compile(r"\bmkfs(?:\.\w+)?\b", re.I),
    re.compile(r"\bdd\s+if=.*of=/dev/", re.I),
    re.compile(r":\(\)\s*\{"),
    re.compile(r"\b(?:shutdown|reboot|poweroff|halt)\b|init\s+0\b", re.I),
    re.compile(r"\bformat\s+[a-z]:", re.I),
    re.compile(r"Remove-Item\s+.*C:\\\s+-Recurse", re.I),
]

READ_VERBS = {
    "help", "clear", "ping", "sysinfo", "uname", "ps", "netstat", "ifconfig", "ipconfig",
    "packages", "software", "hotfixes", "fim", "history", "commands", "ioa",
    "whoami", "pwd", "ls", "dir", "cat", "type", "hash", "env", "cd",
}
ACTIVE_VERBS = {"kill", "blockip", "unblockip", "route-null", "restart-sensor", "isolate", "self-update"}
ADMIN_VERBS = {"run", "shell", "exec", "runscript"}
ALLOWED_VERBS = READ_VERBS | ACTIVE_VERBS | ADMIN_VERBS
DESTRUCTIVE_VERBS = {"kill", "blockip", "isolate", "run", "shell", "exec", "runscript"}

RTR_COMMANDS_META = sorted(list(ALLOWED_VERBS))


def _approvals_db_path():
    return os.environ.get("RASTRO_RTR_APPROVALS_DB") or RTR_APPROVALS_DB_PATH


def _approvals_conn():
    path = _approvals_db_path()
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    conn = sqlite3.connect(path, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS rtr_approvals (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            sensor_id TEXT NOT NULL,
            command TEXT NOT NULL,
            verb TEXT NOT NULL,
            requester TEXT NOT NULL,
            approver TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            decision_note TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            created_at_wib TEXT NOT NULL,
            decided_at REAL NOT NULL DEFAULT 0,
            decided_at_wib TEXT NOT NULL DEFAULT '',
            expires_at REAL NOT NULL
        )
        """
    )
    return conn


def validate_server_host(server_ip: str) -> str:
    srv = str(server_ip or "").strip()
    if not SAFE_SERVER_RE.fullmatch(srv) or srv.startswith("-") or ".." in srv:
        raise ValueError("Invalid server host/IP format")
    return srv


def _ps_single_quote(val: str) -> str:
    return "'" + str(val).replace("'", "''") + "'"


def sanitize_rtr_arguments(verb: str, arg_str: str) -> tuple[bool, str]:
    """Validate and sanitize arguments strictly according to RTR verb."""
    v = str(verb or "").strip().lower()
    a = str(arg_str or "").strip()
    if v not in ALLOWED_VERBS:
        return False, f"BLOCKED_BY_ALLOWLIST: Command '{v}' is not in the permitted RTR verb allowlist."
    if "\x00" in a:
        return False, "BLOCKED_BY_SANITIZER: NUL byte is not allowed in RTR arguments."
    if v in ("help", "clear", "ping", "sysinfo", "uname", "whoami", "pwd", "env", "hotfixes", "ioa", "isolate", "restart-sensor", "self-update"):
        return True, a
    if v in ("blockip", "unblockip", "route-null"):
        tokens = a.split()
        if len(tokens) != 1:
            return False, f"Usage: {v} <single_ip_address>"
        try:
            return True, str(ipaddress.ip_address(tokens[0]))
        except ValueError:
            return False, f"BLOCKED_BY_SANITIZER: Invalid IP address '{tokens[0]}'."
    if v == "kill":
        tokens = a.split()
        if len(tokens) != 1:
            return False, "Usage: kill <pid>"
        try:
            pid = int(tokens[0])
        except ValueError:
            return False, f"BLOCKED_BY_SANITIZER: PID must be an integer, got '{tokens[0]}'."
        if pid < 1 or pid > 4194304:
            return False, f"BLOCKED_BY_SANITIZER: PID out of valid range (1..4194304): {pid}"
        return True, str(pid)
    if v in ("cd", "ls", "dir", "cat", "type", "hash"):
        if v in ("cat", "type", "hash") and not a:
            return False, f"Usage: {v} <file_path>"
        if a and UNSAFE_ARG_CHARS_RE.search(a):
            return False, f"BLOCKED_BY_SANITIZER: Shell metacharacters are forbidden in '{v}' path arguments."
        return True, a
    if v == "runscript":
        tokens = a.split()
        if len(tokens) != 1 or not SAFE_SCRIPT_RE.fullmatch(tokens[0]):
            return False, "BLOCKED_BY_SANITIZER: runscript requires a single script identifier [a-zA-Z0-9_-]."
        return True, tokens[0]
    if v in ("run", "shell", "exec"):
        if not a:
            return False, f"Usage: {v} <command>"
        if "\r" in a or "\n" in a:
            return False, "BLOCKED_BY_SANITIZER: Multi-line shell injection is forbidden."
        return True, a
    if UNSAFE_ARG_CHARS_RE.search(a):
        return False, f"BLOCKED_BY_SANITIZER: Unsafe characters rejected in '{v}' filter."
    return True, a


def request_rtr_approval(session_id: str, sensor_id: str, command: str, verb: str, requester: str, reason: str = "", ttl_sec: int = 1800) -> dict:
    now_ts = time.time()
    now_wib = utc_str_to_wib(_utc_now_ms())
    rec = {
        "id": "rtrapr-" + uuid.uuid4().hex[:10],
        "session_id": str(session_id or ""),
        "sensor_id": str(sensor_id or ""),
        "command": str(command or "")[:1000],
        "verb": str(verb or "").lower(),
        "requester": str(requester or ""),
        "approver": "",
        "status": "PENDING",
        "reason": str(reason or "Two-person (four-eyes) approval required for destructive RTR action"),
        "decision_note": "",
        "created_at": now_ts,
        "created_at_wib": now_wib,
        "decided_at": 0.0,
        "decided_at_wib": "",
        "expires_at": now_ts + max(60, int(ttl_sec)),
    }
    conn = _approvals_conn()
    try:
        conn.execute(
            """
            INSERT INTO rtr_approvals (
                id, session_id, sensor_id, command, verb, requester, approver, status,
                reason, decision_note, created_at, created_at_wib, decided_at, decided_at_wib, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec["id"], rec["session_id"], rec["sensor_id"], rec["command"], rec["verb"],
                rec["requester"], rec["approver"], rec["status"], rec["reason"], rec["decision_note"],
                rec["created_at"], rec["created_at_wib"], rec["decided_at"], rec["decided_at_wib"], rec["expires_at"],
            ),
        )
    finally:
        conn.close()
    return rec


def list_rtr_approvals(status: str = "", limit: int = 100) -> list[dict]:
    now_ts = time.time()
    lim = max(1, min(500, int(limit)))
    conn = _approvals_conn()
    try:
        conn.execute("UPDATE rtr_approvals SET status = 'EXPIRED' WHERE status IN ('PENDING', 'APPROVED') AND expires_at < ?", (now_ts,))
        if status:
            rows = conn.execute("SELECT * FROM rtr_approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?", (status.upper(), lim)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM rtr_approvals ORDER BY created_at DESC LIMIT ?", (lim,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def decide_rtr_approval(approval_id: str, approver: str, approver_role: str, decision: str, note: str = "") -> tuple[bool, dict | str]:
    dec_norm = str(decision or "").strip().lower()
    if dec_norm not in ("approve", "approved", "reject", "rejected"):
        return False, "Decision must be 'approve' or 'reject'"
    now_ts = time.time()
    now_wib = utc_str_to_wib(_utc_now_ms())
    conn = _approvals_conn()
    try:
        row = conn.execute("SELECT * FROM rtr_approvals WHERE id = ?", (str(approval_id or "").strip(),)).fetchone()
        if not row:
            return False, f"Approval request '{approval_id}' not found"
        rec = dict(row)
        if rec["status"] != "PENDING":
            return False, f"Approval '{approval_id}' is already {rec['status']}"
        if float(rec["expires_at"]) < now_ts:
            conn.execute("UPDATE rtr_approvals SET status = 'EXPIRED' WHERE id = ?", (rec["id"],))
            return False, f"Approval '{approval_id}' has expired"
        ok_fe, msg_fe = can_approve_four_eyes(rec["requester"], approver, approver_role)
        if not ok_fe:
            return False, msg_fe
        new_status = "APPROVED" if dec_norm.startswith("approve") else "REJECTED"
        conn.execute(
            "UPDATE rtr_approvals SET status = ?, approver = ?, decision_note = ?, decided_at = ?, decided_at_wib = ? WHERE id = ?",
            (new_status, approver, str(note or "")[:500], now_ts, now_wib, rec["id"]),
        )
        updated = dict(conn.execute("SELECT * FROM rtr_approvals WHERE id = ?", (rec["id"],)).fetchone())
        return True, updated
    finally:
        conn.close()


def consume_rtr_approval(approval_id: str, sensor_id: str, command: str) -> tuple[bool, str]:
    now_ts = time.time()
    aid = str(approval_id or "").strip()
    if not aid:
        return False, "approval_id is required"
    conn = _approvals_conn()
    try:
        row = conn.execute("SELECT * FROM rtr_approvals WHERE id = ?", (aid,)).fetchone()
        if not row:
            return False, f"Four-eyes approval '{aid}' not found"
        rec = dict(row)
        if float(rec["expires_at"]) < now_ts:
            conn.execute("UPDATE rtr_approvals SET status = 'EXPIRED' WHERE id = ?", (aid,))
            return False, f"Four-eyes approval '{aid}' expired"
        if rec["status"] != "APPROVED":
            return False, f"Four-eyes approval '{aid}' is {rec['status']} (must be APPROVED)"
        if str(rec["sensor_id"]) != str(sensor_id) or str(rec["command"]).strip() != str(command).strip():
            return False, "Four-eyes approval does not match target sensor or exact command"
        conn.execute("UPDATE rtr_approvals SET status = 'CONSUMED' WHERE id = ?", (aid,))
        return True, rec["approver"]
    finally:
        conn.close()


def _clean_rtr_output(val):
    s = str(val or "")
    s = re.sub(r"\bwazuh\b", "rastrosoc-core", s, flags=re.IGNORECASE)
    return re.sub(r"wazuh", "rastro", s, flags=re.IGNORECASE)


def _utc_now_ms():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _ensure_dirs():
    os.makedirs(RTR_SESSIONS_DIR, exist_ok=True)
    os.makedirs(RTR_JOBS_DIR, exist_ok=True)


def load_rtr_status_map():
    if not os.path.exists(RTR_STATUS_PATH):
        return {}
    try:
        with open(RTR_STATUS_PATH, "r") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def update_sensor_rtr_status(sensor_id, info):
    sid = str(sensor_id or "").strip()
    if not sid:
        return
    _ensure_dirs()
    st_map = load_rtr_status_map()
    prev = st_map.get(sid) or {}
    prev.update(info or {})
    st_map[sid] = prev
    tmp = RTR_STATUS_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st_map, f, indent=2)
    os.replace(tmp, RTR_STATUS_PATH)


def _session_path(sid):
    safe = re.sub(r"[^a-zA-Z0-9_-]", "", str(sid or ""))
    return os.path.join(RTR_SESSIONS_DIR, f"{safe}.json")


def _job_path(jid):
    safe = re.sub(r"[^a-zA-Z0-9_-]", "", str(jid or ""))
    return os.path.join(RTR_JOBS_DIR, f"{safe}.json")


def load_rtr_session(sid):
    p = _session_path(sid)
    if not os.path.exists(p):
        return None
    try:
        with open(p, "r") as f:
            return json.load(f)
    except Exception:
        return None


def save_rtr_session(sess):
    _ensure_dirs()
    p = _session_path(sess["session_id"])
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(sess, f, indent=2)
    os.replace(tmp, p)


def record_rtr_callback(job_id, payload):
    _ensure_dirs()
    p = _job_path(job_id)
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(payload, f)
    os.replace(tmp, p)
    sid = str((payload or {}).get("sensor_id") or "").strip()
    if sid:
        update_sensor_rtr_status(
            sid,
            {
                "rtr_ready": True,
                "rtr_version": str((payload or {}).get("rtr_version") or RTR_VERSION),
                "core_source": str((payload or {}).get("core_source") or "remote"),
                "last_seen_wib": utc_str_to_wib(_utc_now_ms()),
            },
        )


def wait_rtr_job(job_id, timeout_sec=8.5):
    p = _job_path(job_id)
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        if os.path.exists(p):
            try:
                with open(p, "r") as f:
                    return json.load(f)
            except Exception:
                pass
        time.sleep(0.25)
    return None


def _enqueue_and_wait_rust_agent(rust_agent_id, session_id, command, cwd, timeout_sec=12.0):
    qdir = os.path.join("/var/lib/rastrosoc/agent_queues", re.sub(r"[^a-zA-Z0-9._-]", "_", str(rust_agent_id)))
    rdir = "/var/lib/rastrosoc/agent_results"
    os.makedirs(qdir, exist_ok=True)
    os.makedirs(rdir, exist_ok=True)
    job_id = "raj-" + uuid.uuid4().hex[:10]
    job_path = os.path.join(qdir, f"{job_id}.json")
    tmp_path = job_path + ".tmp"
    with open(tmp_path, "w") as f:
        json.dump(
            {
                "job_id": job_id,
                "session_id": session_id,
                "agent_id": rust_agent_id,
                "command": command,
                "cwd": cwd,
            },
            f,
        )
    os.replace(tmp_path, job_path)

    res_path = os.path.join(rdir, f"{job_id}.json")
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        if os.path.exists(res_path):
            try:
                with open(res_path, "r") as f:
                    return json.load(f)
            except Exception:
                pass
        time.sleep(0.03)
    return None


def _resolve_sensor(cfg, sensor_id_or_name):
    fleet = list_edr_agents(cfg)
    key = str(sensor_id_or_name or "000").strip()
    sensors = fleet.get("sensors") or []
    s = next(
        (x for x in sensors if x["id"] == key or x["name"].lower() == key.lower() or x["ip"] == key),
        None,
    )
    if not s and sensors:
        s = sensors[0]
    if not s:
        s = {
            "id": "000",
            "name": "rastrosoc-core",
            "ip": "10.100.31.111",
            "os": "Ubuntu 22.04",
            "platform": "ubuntu",
            "status": "active",
            "is_core": True,
        }
    return s


def create_rtr_session(cfg, ch_insert, sensor_id, operator):
    sensor = _resolve_sensor(cfg, sensor_id)
    is_win = "win" in str(sensor.get("platform") or sensor.get("os") or "").lower()
    default_cwd = "C:\\" if is_win else ("/opt/rastrosoc" if sensor.get("is_core") else "/root")
    now_utc = _utc_now_ms()
    sess = {
        "session_id": "rtr-" + uuid.uuid4().hex[:10],
        "sensor_id": sensor["id"],
        "sensor_name": _clean_rtr_output(sensor["name"]),
        "sensor_ip": sensor["ip"],
        "platform": "windows" if is_win else "linux",
        "os": _clean_rtr_output(sensor.get("os") or sensor.get("platform") or "linux"),
        "status": sensor.get("status", "active"),
        "is_core": bool(sensor.get("is_core")),
        "operator": operator,
        "started_at": now_utc,
        "started_at_wib": utc_str_to_wib(now_utc),
        "last_active_at": now_utc,
        "cwd": default_cwd,
        "session_status": "OPEN",
        "commands_meta": RTR_COMMANDS_META,
    }
    save_rtr_session(sess)
    try:
        ch_insert(
            "rastrosoc.rtr_sessions",
            [
                {
                    "session_id": sess["session_id"],
                    "sensor_id": sess["sensor_id"],
                    "sensor_name": sess["sensor_name"],
                    "sensor_ip": sess["sensor_ip"],
                    "platform": sess["platform"],
                    "operator": operator,
                    "started_at": now_utc,
                    "last_active_at": now_utc,
                    "cwd": sess["cwd"],
                    "status": "OPEN",
                }
            ],
        )
    except Exception:
        pass
    return sess


def close_rtr_session(sid):
    sess = load_rtr_session(sid)
    if not sess:
        return None
    sess["session_status"] = "CLOSED"
    sess["last_active_at"] = _utc_now_ms()
    save_rtr_session(sess)
    return sess


def list_rtr_sessions(ch_query, limit=30):
    _ensure_dirs()
    out = []
    for fname in sorted(os.listdir(RTR_SESSIONS_DIR), reverse=True):
        if fname.endswith(".json"):
            try:
                with open(os.path.join(RTR_SESSIONS_DIR, fname), "r") as f:
                    s = json.load(f)
                s["started_at_wib"] = utc_str_to_wib(s.get("started_at"))
                out.append(s)
            except Exception:
                continue
    out.sort(key=lambda x: x.get("last_active_at", ""), reverse=True)
    return out[:limit]


def list_rtr_history(ch_query, sensor_id="", session_id="", limit=80):
    clauses = []
    params = {}
    if sensor_id:
        params["sid"] = sensor_id.strip()
        clauses.append("sensor_id = {sid:String}")
    if session_id:
        params["sess"] = session_id.strip()
        clauses.append("session_id = {sess:String}")
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    lim = max(1, min(200, int(limit)))
    rows = (
        ch_query(
            f"""
            SELECT cmd_id, session_id, sensor_id, sensor_name, toString(c.ts) AS ts,
                   operator, command, tier, transport, exit_code, duration_ms,
                   stdout, stderr, policy_decision
            FROM rastrosoc.rtr_commands AS c
            {where_sql}
            ORDER BY c.ts DESC
            LIMIT {lim}
            """,
            params,
        ).get("data")
        or []
    )
    for r in rows:
        r["ts_wib"] = utc_str_to_wib(r.get("ts"))
        r["sensor_name"] = _clean_rtr_output(r.get("sensor_name"))
    return rows


def list_all_rtr_scripts(cfg):
    custom = cfg.get("rtr_scripts") or []
    by_name = {s["name"]: {**s, "builtin": True} for s in DEFAULT_RTR_SCRIPTS}
    for c in custom:
        if isinstance(c, dict) and c.get("name"):
            by_name[c["name"]] = {**c, "builtin": False}
    return list(by_name.values())


def build_rtr_deploy_snippet(os_type="windows", server_ip="10.100.31.111"):
    srv = validate_server_host(server_ip or "10.100.31.111")
    ok = (os_type or "windows").lower()
    if "win" in ok:
        cmd = (
            f"[Net.ServicePointManager]::ServerCertificateValidationCallback={{$true}}; "
            f"$u=\"$env:TEMP\\rastro-self-update.ps1\"; "
            f"Invoke-WebRequest -Uri \"https://{srv}/rastro-assets/rastro-self-update.ps1\" -OutFile $u -UseBasicParsing; "
            f"& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $u -ServerIP \"{srv}\""
        )
        notes = f"1-Time Legacy Bootstrap: installs thin launcher + RTR Core v{RTR_VERSION} + hourly Auto-Updater task (Ed25519 + SHA-256 verified)."
    else:
        cmd = f"curl -skL 'https://{srv}/rastro-assets/rastro-self-update.sh' | sudo bash -s -- --server {shlex.quote(srv)}"
        notes = f"1-Time Legacy Bootstrap: installs thin launcher + RTR Core v{RTR_VERSION} + hourly cron auto-updater on legacy Linux/macOS sensors."
    return {"os": "windows" if "win" in ok else "linux", "server_ip": srv, "command": cmd, "notes": notes}


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(65536)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def sync_rtr_core_to_shared(cfg):
    """Build Ed25519-signed manifest & push RTR Core scripts into /var/ossec/etc/shared/default/."""
    ps1_src = os.path.join(RASTRO_ASSETS_DIR, "rastro-rtr-core.ps1")
    py_src = os.path.join(RASTRO_ASSETS_DIR, "rastro-rtr-core.py")
    sh_src = os.path.join(RASTRO_ASSETS_DIR, "rastro-rtr.sh")
    cmd_src = os.path.join(RASTRO_ASSETS_DIR, "rastro-rtr.cmd")
    wps1_src = os.path.join(RASTRO_ASSETS_DIR, "rastro-rtr.ps1")
    manifest = {
        "rtr_version": RTR_VERSION,
        "sha256_ps1": _sha256_file(ps1_src) if os.path.exists(ps1_src) else "",
        "sha256_py": _sha256_file(py_src) if os.path.exists(py_src) else "",
        "sha256_sh": _sha256_file(sh_src) if os.path.exists(sh_src) else "",
        "sha256_cmd": _sha256_file(cmd_src) if os.path.exists(cmd_src) else "",
        "sha256_wrapper_ps1": _sha256_file(wps1_src) if os.path.exists(wps1_src) else "",
        "updated_at_wib": utc_str_to_wib(_utc_now_ms()),
    }
    manifest = sign_manifest(manifest)
    man_json = json.dumps(manifest, indent=2)
    pub_b64 = load_public_key_b64()

    synced = []
    if os.path.isdir(RASTRO_ASSETS_DIR):
        with open(os.path.join(RASTRO_ASSETS_DIR, "rastro-rtr-manifest.json"), "w") as f:
            f.write(man_json)
        synced.append("rastro-rtr-manifest.json (https)")
        if pub_b64:
            pub_dst = os.path.join(RASTRO_ASSETS_DIR, "update_signing.pub")
            with open(pub_dst, "w", encoding="ascii") as pf:
                pf.write(pub_b64 + "\n")
            os.chmod(pub_dst, 0o644)
            synced.append("update_signing.pub (https)")

    if os.path.isdir(SHARED_DEFAULT_DIR):
        for fname in ("rastro-rtr-core.ps1", "rastro-rtr-core.py", "rastro-rtr.ps1"):
            src_f = os.path.join(RASTRO_ASSETS_DIR, fname)
            dst_f = os.path.join(SHARED_DEFAULT_DIR, fname)
            if os.path.exists(src_f):
                shutil.copy2(src_f, dst_f)
                os.chmod(dst_f, 0o640)
                synced.append(f"{fname} (shared/default)")
        dst_man = os.path.join(SHARED_DEFAULT_DIR, "rastro-rtr-manifest.json")
        with open(dst_man, "w") as f:
            f.write(man_json)
        os.chmod(dst_man, 0o640)
        synced.append("rastro-rtr-manifest.json (shared/default)")
        if pub_b64:
            dst_pub = os.path.join(SHARED_DEFAULT_DIR, "update_signing.pub")
            with open(dst_pub, "w", encoding="ascii") as pf:
                pf.write(pub_b64 + "\n")
            os.chmod(dst_pub, 0o640)
            synced.append("update_signing.pub (shared/default)")

    return {"ok": True, "rtr_version": RTR_VERSION, "synced_files": synced, **manifest}


def probe_sensor_rtr(cfg, sensor_id):
    """Probe whether an endpoint has Live RTR Shell ready and update persisted status."""
    sensor = _resolve_sensor(cfg, sensor_id)
    aid = sensor["id"]
    now_wib = utc_str_to_wib(_utc_now_ms())
    if sensor.get("is_core"):
        info = {
            "rtr_ready": True,
            "rtr_version": RTR_VERSION,
            "core_source": "local-core+shared",
            "last_seen_wib": now_wib,
        }
        update_sensor_rtr_status(aid, info)
        return {"ok": True, "sensor_id": aid, "sensor_name": _clean_rtr_output(sensor["name"]), "status": "RTR Ready", **info}

    is_win = "win" in str(sensor.get("platform") or sensor.get("os") or "").lower()
    job_id = "probe-" + uuid.uuid4().hex[:10]
    ar_cmd = "!rastro-rtr.cmd" if is_win else "!rastro-rtr"
    siem_ip = "10.100.31.111"
    for s in (cfg.get("seams") or []):
        if s.get("id") == "edr-rastro" and s.get("ip"):
            siem_ip = s["ip"]
            break
    rtr_payload = {
        "action": "ping",
        "job_id": job_id,
        "sensor_id": aid,
        "callback_url": f"https://{siem_ip}/rastro-api/rtr/callback",
        "token": cfg.get("rtr_callback_token", ""),
    }
    try:
        _controller_put_ar(cfg, aid, ar_cmd, alert_data={"rtr": rtr_payload})
        res = wait_rtr_job(job_id, timeout_sec=5.5)
    except Exception as e:
        return {"ok": False, "sensor_id": aid, "rtr_ready": False, "status": "Probe Error", "error": str(e)}

    if res is not None and int(res.get("exit_code", 1)) == 0:
        info = {
            "rtr_ready": True,
            "rtr_version": str(res.get("rtr_version") or RTR_VERSION),
            "core_source": str(res.get("core_source") or "remote"),
            "last_seen_wib": now_wib,
        }
        update_sensor_rtr_status(aid, info)
        return {"ok": True, "sensor_id": aid, "sensor_name": _clean_rtr_output(sensor["name"]), "status": "RTR Ready", "pong": res.get("stdout", ""), **info}

    info = {"rtr_ready": False, "rtr_version": "", "core_source": "telemetry-only", "last_probe_wib": now_wib}
    update_sensor_rtr_status(aid, info)
    return {
        "ok": True,
        "sensor_id": aid,
        "sensor_name": _clean_rtr_output(sensor["name"]),
        "status": "Telemetry + AR (Needs 1-Time Legacy Bootstrap)",
        "deploy_snippet": build_rtr_deploy_snippet("windows" if is_win else "linux", siem_ip),
        **info,
    }


def _controller_get(cfg, path):
    edr_seam = next((s for s in (cfg.get("seams") or []) if s.get("id") == "edr-rastro"), None)
    base_url = ((edr_seam or {}).get("base_url") or "https://127.0.0.1:55000").rstrip("/")
    tok = _get_endpoint_jwt(base_url)
    # Internal controller loopback TLS
    r = requests.get(f"{base_url}{path}", headers={"Authorization": f"Bearer {tok}"}, verify=False, timeout=8)  # nosec B501
    if r.status_code != 200:
        raise RuntimeError(f"Controller API HTTP {r.status_code}: {r.text[:220]}")
    return r.json()


def _controller_put_ar(cfg, agent_id, command_name, alert_data=None, arguments=None):
    edr_seam = next((s for s in (cfg.get("seams") or []) if s.get("id") == "edr-rastro"), None)
    base_url = ((edr_seam or {}).get("base_url") or "https://127.0.0.1:55000").rstrip("/")
    tok = _get_endpoint_jwt(base_url)
    body = {"command": command_name}
    if arguments is not None:
        body["arguments"] = arguments
    if alert_data is not None:
        body["alert"] = {"data": alert_data}
    # Internal controller loopback TLS
    r = requests.put(
        f"{base_url}/active-response?agents_list={agent_id}",
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
        json=body,
        verify=False,  # nosec B501
        timeout=8,
    )
    if r.status_code != 200:
        raise RuntimeError(f"Active Response HTTP {r.status_code}: {r.text[:240]}")
    j = r.json()
    failed = (j.get("data") or {}).get("failed_items") or []
    if failed:
        raise RuntimeError(f"Active Response rejected: {failed[0]}")
    return j


def _classify_tier(verb):
    v = verb.lower()
    if v in READ_VERBS:
        return "TIER0_READ"
    if v in ACTIVE_VERBS:
        return "TIER1_ACTIVE"
    if v in ADMIN_VERBS:
        return "TIER2_ADMIN"
    return "DISALLOWED"


def _fmt_table(headers, rows):
    if not rows:
        return "(no results)"
    widths = [len(h) for h in headers]
    str_rows = []
    for row in rows:
        sr = [str(c if c is not None else "-") for c in row]
        for i, val in enumerate(sr):
            if i < len(widths):
                widths[i] = min(64, max(widths[i], len(val)))
        str_rows.append(sr)
    hdr_line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    sep_line = "  ".join("-" * widths[i] for i in range(len(headers)))
    body = ["  ".join(sr[i][:widths[i]].ljust(widths[i]) for i in range(len(headers))) for sr in str_rows]
    return "\n".join([hdr_line, sep_line] + body)


def _help_text(sensor):
    is_win = "win" in str(sensor.get("platform") or sensor.get("os") or "").lower()
    shell_mode = "Local Core Shell" if sensor.get("is_core") else ("Remote Active-Response Shell (Windows)" if is_win else "Remote Active-Response Shell (Linux)")
    return (
        f"Rastro Real Time Response (RTR) — Sensor #{sensor['id']} ({_clean_rtr_output(sensor['name'])}, {sensor['ip']})\n"
        f"Shell Transport: {shell_mode}\n\n"
        "LIVE INVENTORY & TELEMETRY COMMANDS (TIER0_READ — Always Instant):\n"
        "  sysinfo                   OS, CPU, RAM & sensor hardware profile\n"
        "  ps [filter]               Running processes (PID, PPID, User, Binary, CmdLine)\n"
        "  netstat [filter]          Listening & active network sockets\n"
        "  ifconfig | ipconfig       Network interfaces, MACs & IPv4/IPv6 addresses\n"
        "  packages [filter]         Installed software inventory\n"
        "  hotfixes                  Installed Windows KB updates\n"
        "  fim [filter]              Recent File Integrity & Registry Monitoring changes\n"
        "  history [q] | commands    Captured executed commands & kernel syscalls (WIB)\n"
        "  ioa                       Scan Behavioral IOA hits on this host\n\n"
        "INTERACTIVE OS & FILE COMMANDS:\n"
        "  whoami | pwd | env        Current sensor user, working directory & environment\n"
        "  cd <dir>                  Change persistent working directory\n"
        "  ls [dir] | cat <file>     List files / print file contents\n"
        "  hash <file>               Compute SHA-256 hash of a file\n"
        "  run <cmd> | shell <cmd>   Execute arbitrary OS command on the endpoint\n"
        "  runscript <name>          Execute saved Rastro Cloud Script on the endpoint\n\n"
        "CONTAINMENT & ADMIN COMMANDS (TIER1_ACTIVE / TIER2_ADMIN — Policy + Audit):\n"
        "  kill <pid>                Terminate a running process by PID\n"
        "  blockip <ip>              Block IP via endpoint firewall / route-null\n"
        "  unblockip <ip>            Remove IP firewall block\n"
        "  isolate                   Enqueue HITL Host Isolation approval\n"
        "  self-update               Sync RTR Core & pull latest responder updates\n"
        "  restart-sensor            Restart endpoint sensor daemon\n"
        "  clear                     Clear terminal output"
    )


def _run_zero_install_cmd(cfg, ch_query, ch_insert, evaluate_policy_gate, append_audit, verb, arg_str, sensor, operator):
    """Handle built-in Rastro telemetry & Active-Response commands."""
    aid = sensor["id"]
    is_win = "win" in str(sensor.get("platform") or sensor.get("os") or "").lower()

    if verb == "help":
        return 0, "builtin", _help_text(sensor), ""

    if verb in ("sysinfo", "uname"):
        os_j = _controller_get(cfg, f"/syscollector/{aid}/os")
        hw_j = _controller_get(cfg, f"/syscollector/{aid}/hardware")
        osi = (os_j.get("data") or {}).get("affected_items") or [{}]
        hwi = (hw_j.get("data") or {}).get("affected_items") or [{}]
        o = osi[0] if osi else {}
        h = hwi[0] if hwi else {}
        os_d = o.get("os") or {}
        cpu = h.get("cpu") or {}
        ram = h.get("ram") or {}
        scan_t = ((o.get("scan") or {}).get("time")) or sensor.get("last_keepalive") or ""
        lines = [
            f"Sensor ID    : #{aid} ({_clean_rtr_output(sensor['name'])})",
            f"IP Address   : {sensor.get('ip', '-')}",
            f"Hostname     : {_clean_rtr_output(o.get('hostname') or sensor.get('name'))}",
            f"OS           : {os_d.get('name', sensor.get('os', '-'))} {os_d.get('version', '')} ({os_d.get('build', o.get('architecture', '-'))})",
            f"Architecture : {o.get('architecture', os_d.get('codename', '-'))}",
            f"CPU          : {cpu.get('name', '-')} ({cpu.get('cores', '-')} cores @ {cpu.get('mhz', '-')} MHz)",
            f"Memory RAM   : Used {ram.get('usage', '-')}% | Free {ram.get('free', '-')} KB / Total {ram.get('total', '-')} KB",
            f"Last Scan WIB: {utc_str_to_wib(scan_t) if scan_t else '-'}",
        ]
        return 0, "syscollector-live", "\n".join(lines), ""

    if verb == "ps":
        j = _controller_get(cfg, f"/syscollector/{aid}/processes?limit=200")
        items = (j.get("data") or {}).get("affected_items") or []
        flt = arg_str.strip().lower()
        rows = []
        for p in items:
            name = str(p.get("name") or "")
            cmd = str(p.get("cmd") or "")
            user = str(p.get("euser") or p.get("user") or "-")
            blob = f"{p.get('pid')} {name} {cmd} {user}".lower()
            if flt and flt not in blob:
                continue
            rows.append([p.get("pid", "-"), p.get("ppid", "-"), user, p.get("state", "-"), _clean_rtr_output(name), _clean_rtr_output(cmd)[:60]])
        out = f"Live Processes on #{aid} ({len(rows)} matched):\n" + _fmt_table(["PID", "PPID", "USER", "STATE", "NAME", "CMDLINE"], rows[:60])
        return 0, "syscollector-live", out, ""

    if verb == "netstat":
        j = _controller_get(cfg, f"/syscollector/{aid}/ports?limit=200")
        items = (j.get("data") or {}).get("affected_items") or []
        flt = arg_str.strip().lower()
        rows = []
        for p in items:
            loc = p.get("local") or {}
            rem = p.get("remote") or {}
            loc_s = f"{loc.get('ip','-')}:{loc.get('port','-')}"
            rem_s = f"{rem.get('ip','-')}:{rem.get('port','-')}"
            proc = _clean_rtr_output(p.get("process") or "-")
            blob = f"{p.get('protocol')} {loc_s} {rem_s} {p.get('state')} {proc}".lower()
            if flt and flt not in blob:
                continue
            rows.append([p.get("protocol", "-"), loc_s, rem_s, p.get("state", "-"), p.get("pid", "-"), proc])
        out = f"Network Sockets on #{aid} ({len(rows)} matched):\n" + _fmt_table(["PROTO", "LOCAL", "REMOTE", "STATE", "PID", "PROCESS"], rows[:60])
        return 0, "syscollector-live", out, ""

    if verb in ("ifconfig", "ipconfig"):
        ifaces = (_controller_get(cfg, f"/syscollector/{aid}/netiface").get("data") or {}).get("affected_items") or []
        addrs = (_controller_get(cfg, f"/syscollector/{aid}/netaddr?limit=100").get("data") or {}).get("affected_items") or []
        addr_map = {}
        for a in addrs:
            addr_map.setdefault(a.get("iface", "-"), []).append(f"{a.get('address')}/{a.get('netmask','')}")
        rows = []
        for x in ifaces:
            nm = x.get("name") or "-"
            rx = (x.get("rx") or {}).get("bytes", 0)
            tx = (x.get("tx") or {}).get("bytes", 0)
            rows.append([nm[:28], x.get("state", "-"), x.get("mac", "-"), ", ".join(addr_map.get(nm, [])) or "-", f"{rx}/{tx}"])
        return 0, "syscollector-live", _fmt_table(["INTERFACE", "STATE", "MAC", "IP ADDRESSES", "RX/TX BYTES"], rows), ""

    if verb in ("packages", "software"):
        items = (_controller_get(cfg, f"/syscollector/{aid}/packages?limit=250").get("data") or {}).get("affected_items") or []
        flt = arg_str.strip().lower()
        rows = []
        for p in items:
            nm = str(p.get("name") or "")
            if flt and flt not in f"{nm} {p.get('version','')} {p.get('vendor','')}".lower():
                continue
            rows.append([nm[:42], str(p.get("version") or "-")[:22], p.get("architecture", "-"), str(p.get("vendor") or "-")[:24]])
        out = f"Installed Software on #{aid} ({len(rows)} matched):\n" + _fmt_table(["NAME", "VERSION", "ARCH", "VENDOR"], rows[:60])
        return 0, "syscollector-live", out, ""

    if verb == "hotfixes":
        items = (_controller_get(cfg, f"/syscollector/{aid}/hotfixes?limit=120").get("data") or {}).get("affected_items") or []
        rows = [[x.get("hotfix", "-"), utc_str_to_wib(x.get("scan_time"))] for x in items]
        return 0, "syscollector-live", _fmt_table(["KB / HOTFIX", "SCANNED (WIB)"], rows[:60]), ""

    if verb == "fim":
        items = (_controller_get(cfg, f"/syscheck/{aid}?limit=80").get("data") or {}).get("affected_items") or []
        flt = arg_str.strip().lower()
        rows = []
        for x in items:
            fp = str(x.get("file") or "-")
            if flt and flt not in fp.lower():
                continue
            rows.append([x.get("type", "-"), str(x.get("size", "-")), str(x.get("sha256") or "-")[:16], utc_str_to_wib(x.get("date")), fp[:56]])
        return 0, "syscheck-live", _fmt_table(["TYPE", "SIZE", "SHA256", "MODIFIED (WIB)", "PATH / REGISTRY"], rows[:50]), ""

    if verb in ("history", "commands"):
        tel = get_sensor_telemetry(cfg, ch_query, aid, q=arg_str.strip(), time_range="24h", limit=35)
        rows = [
            [e["ts_wib"], e["kernel_syscall"], e["proc_pid"], e["proc_user"], e["proc_cmd"][:64]]
            for e in (tel.get("events") or [])
        ]
        return 0, "clickhouse-kernel", _fmt_table(["TIME (WIB)", "SYSCALL", "PID", "USER", "EXECUTED COMMAND"], rows), ""

    if verb == "ioa":
        res = scan_behavioral_ioas(ch_query, cfg.get("ioa_rules") or DEFAULT_IOA_RULES, time_range="30d")
        sname = _clean_rtr_output(sensor["name"]).lower()
        hits = [
            d for d in (res.get("detections") or [])
            if sname in d.get("host", "").lower() or d.get("source_ip") == sensor.get("ip")
        ]
        rows = [[h["ts_wib"], h["ioa_id"], h["severity"].upper(), h["mitre_id"], h["proc_cmd"][:58]] for h in hits[:30]]
        return 0, "ioa-engine", _fmt_table(["TIME (WIB)", "IOA ID", "SEV", "MITRE", "EVIDENCE"], rows), ""

    if verb in ("blockip", "unblockip", "route-null"):
        target_ip = (arg_str.split() or [""])[0].strip()
        if not target_ip:
            return 2, "validation", "", f"Usage: {verb} <ip_address>"
        dec, reason = evaluate_policy_gate("block_ip", 2, target_ip, cfg)
        if dec.startswith("BLOCKED"):
            return 126, "policy-gate", "", f"{dec}: {reason}"
        if is_win:
            ar_cmd = "!route-null.exe" if verb == "route-null" else "!netsh.exe"
            ar_args = [target_ip]
        else:
            ar_cmd = "!route-null" if verb == "route-null" else "!firewall-drop"
            ar_args = ["delete" if verb == "unblockip" else "add", "-", target_ip]
        if sensor.get("is_core"):
            return 126, "policy-gate", "", f"BLOCKED_BY_SELF_PROTECTION: Core Sensor #{aid} cannot execute {ar_cmd} {ar_args} on itself."
        res = _controller_put_ar(cfg, aid, ar_cmd, arguments=ar_args, alert_data={"srcip": target_ip})
        return 0, "active-response", f"Dispatched {ar_cmd} for {target_ip} on sensor #{aid}: {res.get('message','OK')}", ""

    if verb == "restart-sensor":
        if sensor.get("is_core"):
            return 126, "policy-gate", "", "Refusing to restart Core SIEM Manager from RTR terminal."
        res = _controller_put_ar(cfg, aid, "restart-wazuh0")
        return 0, "active-response", f"Sensor #{aid} restart command dispatched: {res.get('message','OK')}", ""

    if verb == "self-update":
        siem_ip = "10.100.31.111"
        for s in (cfg.get("seams") or []):
            if s.get("id") == "edr-rastro" and s.get("ip"):
                siem_ip = s["ip"]
                break
        if sensor.get("is_core"):
            sync_res = sync_rtr_core_to_shared(cfg)
            return 0, "local-core+shared", f"Core RTR v{RTR_VERSION} synced to 1514/TCP shared/default:\n" + "\n".join(f"- {f}" for f in sync_res.get("synced_files", [])), ""
        job_id = "upd-" + uuid.uuid4().hex[:10]
        ar_cmd = "!rastro-rtr.cmd" if is_win else "!rastro-rtr"
        rtr_payload = {
            "action": "self_update",
            "job_id": job_id,
            "sensor_id": aid,
            "server_ip": siem_ip,
            "callback_url": f"https://{siem_ip}/rastro-api/rtr/callback",
            "token": cfg.get("rtr_callback_token", ""),
        }
        _controller_put_ar(cfg, aid, ar_cmd, alert_data={"rtr": rtr_payload})
        res = wait_rtr_job(job_id, timeout_sec=12.0)
        if res is not None:
            return int(res.get("exit_code", 0)), "self-updater", str(res.get("stdout") or "Updated"), str(res.get("stderr") or "")
        snip = build_rtr_deploy_snippet("windows" if is_win else "linux", siem_ip)
        return 124, "remote-timeout", "", f"Endpoint has not installed the self-updater yet. Run once on target host:\n  {snip['command']}"

    if verb == "isolate":
        target = sensor["ip"] if sensor["ip"] not in ("-", "127.0.0.1", "any") else sensor["name"]
        dec, reason = evaluate_policy_gate("isolate_host", 2, target, cfg)
        if dec.startswith("BLOCKED"):
            return 126, "policy-gate", "", f"{dec}: {reason}"
        now_dt = datetime.now(timezone.utc)
        app_id = "apr-" + uuid.uuid4().hex[:10]
        approval = {
            "id": app_id,
            "created_at": now_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "expires_at": now_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "alert_id": f"rtr-isolate-{aid}",
            "detection_id": f"rtr-{aid}",
            "title": f"RTR Host Isolation Request: {sensor['name']} ({target})",
            "src_ip": target,
            "dst_ip": "",
            "action_tier": 2,
            "action_type": "isolate_host",
            "target": target,
            "proposed_params": json.dumps({"agent_id": aid, "sensor_name": sensor["name"]}),
            "ai_verdict": "Operator RTR Requested",
            "ai_confidence": 99,
            "ai_summary": f"Operator {operator} initiated isolate from Rastro RTR console on sensor #{aid} ({sensor['name']}).",
            "cited_evidence": f"rtr_session sensor_id={aid} ip={target}",
            "status": "PENDING",
            "decided_by": "",
            "decided_at": "1970-01-01 00:00:00.000",
            "decision_note": "",
            "human_verdict": "",
            "execution_result": "",
        }
        ch_insert("rastrosoc.approval_queue", [approval])
        return 0, "hitl-gate", f"Queued HITL Isolation Approval {app_id} for {sensor['name']} ({target}). Review in HITL Approvals.", ""

    return None, "", "", ""


def _translate_shell_command(verb, arg_str, is_win, cfg):
    """Translate strictly allowlisted Rastro RTR verbs into escaped OS commands."""
    v = verb.lower()
    ok, sanitized = sanitize_rtr_arguments(v, arg_str)
    if not ok:
        raise ValueError(sanitized)
    a = sanitized
    if v in ("run", "shell", "exec"):
        return a
    if v == "runscript":
        sname = a
        scripts = list_all_rtr_scripts(cfg)
        found = next((s for s in scripts if s["name"] == sname), None)
        if not found:
            avail = ", ".join(s["name"] for s in scripts)
            raise ValueError(f"Script '{sname}' not found. Available scripts: {avail}")
        return found["content"]
    if is_win:
        if v == "whoami":
            return "whoami"
        if v == "pwd":
            return "(Get-Location).Path"
        if v == "cd":
            tgt = _ps_single_quote(a or "C:\\")
            return f"Set-Location -LiteralPath {tgt}"
        if v in ("ls", "dir"):
            target = f"-LiteralPath {_ps_single_quote(a)}" if a else ""
            return f"Get-ChildItem {target} | Select-Object Mode,LastWriteTime,Length,Name | Format-Table -AutoSize"
        if v in ("cat", "type"):
            return f"Get-Content -LiteralPath {_ps_single_quote(a)} -TotalCount 200"
        if v == "hash":
            return f"Get-FileHash -Algorithm SHA256 -LiteralPath {_ps_single_quote(a)} | Format-List"
        if v == "env":
            return "Get-ChildItem Env: | Sort-Object Name | Format-Table -AutoSize"
        if v == "kill":
            return f"Stop-Process -Id {int(a)} -Force -PassThru"
    else:
        if v == "whoami":
            return "whoami && id"
        if v == "pwd":
            return "pwd"
        if v == "cd":
            return f"cd {shlex.quote(a or '/')}"
        if v in ("ls", "dir"):
            return f"ls -la {shlex.quote(a)}" if a else "ls -la"
        if v in ("cat", "type"):
            return f"head -n 200 {shlex.quote(a)}"
        if v == "hash":
            return f"sha256sum {shlex.quote(a)}"
        if v == "env":
            return "env | sort | head -n 80"
        if v == "kill":
            return f"kill -9 {int(a)} && echo 'Killed PID {int(a)}'"
    raise ValueError(f"BLOCKED_BY_ALLOWLIST: Command '{verb}' cannot be translated to shell")


def execute_rtr_command(
    cfg,
    ch_query,
    ch_insert,
    evaluate_policy_gate,
    append_audit,
    session_id,
    sensor_id,
    raw_cmd,
    operator,
    rbac_info,
    approval_id="",
    bypass_two_person=False,
):
    """Execute one RTR command with strict allowlist, sanitization, RBAC, Safe-Stop, four-eyes & audit logging."""
    t0 = time.time()
    cmd_str = str(raw_cmd or "").strip()
    if not cmd_str:
        return {"ok": False, "error": "Empty command"}

    sess = load_rtr_session(session_id) if session_id else None
    if not sess:
        sess = create_rtr_session(cfg, ch_insert, sensor_id or "000", operator)
    sensor = _resolve_sensor(cfg, sess["sensor_id"])
    is_win = "win" in str(sensor.get("platform") or sensor.get("os") or "").lower()

    parts = cmd_str.split(None, 1)
    verb = parts[0].lower()
    arg_str = parts[1] if len(parts) > 1 else ""
    tier = _classify_tier(verb)
    role = (rbac_info or {}).get("role") or "admin"
    policy_cfg = cfg.get("policy") or {}
    require_two_person = bool(policy_cfg.get("require_two_person_rtr", True))
    extra_resp = {}

    ok_arg, san_or_err = sanitize_rtr_arguments(verb, arg_str)

    # Guardrail 0: Strict verb allowlist + argument sanitization
    if tier == "DISALLOWED" or verb not in ALLOWED_VERBS:
        rc, trans, out, err, pol = 126, "allowlist-gate", "", f"BLOCKED_BY_ALLOWLIST: Command '{verb}' is not permitted in Rastro RTR.", "BLOCKED_BY_ALLOWLIST"
    elif not ok_arg:
        rc, trans, out, err, pol = 126, "sanitizer-gate", "", san_or_err, "BLOCKED_BY_SANITIZER"
    # Guardrail 1: Safe-Stop
    elif policy_cfg.get("safe_stop") and tier != "TIER0_READ":
        rc, trans, out, err, pol = 126, "policy-gate", "", f"BLOCKED_BY_SAFE_STOP: Global Safe-Stop blocks {tier} command '{verb}'.", "BLOCKED_BY_SAFE_STOP"
    # Guardrail 2: RBAC
    elif role == "executive_readonly" and tier != "TIER0_READ":
        rc, trans, out, err, pol = 126, "rbac-gate", "", f"RBAC_FORBIDDEN: Role '{role}' is limited to TIER0_READ commands.", "BLOCKED_BY_RBAC"
    elif role == "tier1_analyst" and tier == "TIER2_ADMIN":
        rc, trans, out, err, pol = 126, "rbac-gate", "", f"RBAC_FORBIDDEN: Role '{role}' cannot execute TIER2_ADMIN OS shell commands.", "BLOCKED_BY_RBAC"
    # Guardrail 3: Destructive Patterns
    elif any(rx.search(cmd_str) for rx in DANGEROUS_PATTERNS):
        rc, trans, out, err, pol = 126, "safety-guard", "", "BLOCKED_BY_SAFETY_GUARD: Catastrophic destructive system command blocked.", "BLOCKED_BY_SAFETY_GUARD"
    # Guardrail 4: Two-person (Four-Eyes) approval for destructive RTR actions
    elif not bypass_two_person and require_two_person and verb in DESTRUCTIVE_VERBS:
        if approval_id:
            ok_fe, fe_msg = consume_rtr_approval(approval_id, sensor["id"], cmd_str)
            if not ok_fe:
                rc, trans, out, err, pol = 126, "four-eyes-gate", "", f"BLOCKED_FOUR_EYES: {fe_msg}", "BLOCKED_FOUR_EYES"
            else:
                pol = f"ALLOW_FOUR_EYES ({fe_msg})"
                rc = None
        else:
            apr = request_rtr_approval(sess["session_id"], sensor["id"], cmd_str, verb, operator)
            extra_resp["requires_approval"] = True
            extra_resp["approval_request"] = apr
            rc, trans, out, err, pol = 0, "four-eyes-gate", f"PENDING_SECOND_APPROVAL: Request {apr['id']} queued for second-person review (approver != {operator}).", "", "PENDING_SECOND_APPROVAL"
    else:
        pol = "ALLOW"
        rc = None

    if rc is None:
        arg_str = san_or_err
        try:
            native_verbs = {
                "sysinfo", "ps", "netstat", "ifconfig", "ipconfig",
                "whoami", "pwd", "env", "cd", "ls", "dir", "cat", "type",
                "hash", "kill", "shell", "run", "exec", "ping",
            }
            use_rust = bool(sensor.get("rust_agent_online") and sensor.get("rust_agent_id")) and (
                verb in native_verbs or verb in ADMIN_VERBS
            )
            if use_rust:
                rust_cmd = cmd_str
                if verb == "runscript":
                    os_cmd = _translate_shell_command(verb, arg_str, is_win, cfg)
                    rust_cmd = f"run {os_cmd}"
                if any(rx.search(rust_cmd) for rx in DANGEROUS_PATTERNS):
                    rc, trans, out, err, pol = 126, "safety-guard", "", "BLOCKED_BY_SAFETY_GUARD: Destructive payload blocked.", "BLOCKED_BY_SAFETY_GUARD"
                else:
                    rres = _enqueue_and_wait_rust_agent(
                        sensor["rust_agent_id"],
                        sess["session_id"],
                        rust_cmd,
                        sess.get("cwd") or ("C:\\" if is_win else "/opt/rastrosoc"),
                        timeout_sec=12.0,
                    )
                    if rres is not None:
                        rc = int(rres.get("exit_code", 0))
                        out = str(rres.get("stdout") or "")
                        err = str(rres.get("stderr") or "")
                        if rres.get("cwd"):
                            sess["cwd"] = str(rres["cwd"])
                        trans = str(rres.get("transport") or "rust-native-rtr")
                    else:
                        rc, trans, out, err = 124, "rust-native-timeout", "", f"Rust agent '{sensor['rust_agent_id']}' timed out (12s)."
            else:
                zr = _run_zero_install_cmd(cfg, ch_query, ch_insert, evaluate_policy_gate, append_audit, verb, arg_str, sensor, operator)
                if zr[0] is not None:
                    rc, trans, out, err = zr
                else:
                    os_cmd = _translate_shell_command(verb, arg_str, is_win, cfg)
                    if any(rx.search(os_cmd) for rx in DANGEROUS_PATTERNS):
                        rc, trans, out, err, pol = 126, "safety-guard", "", "BLOCKED_BY_SAFETY_GUARD: Destructive script payload blocked.", "BLOCKED_BY_SAFETY_GUARD"
                    elif sensor.get("is_core"):
                        cur_cwd = sess.get("cwd") or "/opt/rastrosoc"
                        if not os.path.isdir(cur_cwd):
                            cur_cwd = "/"
                        wrapped = f'{os_cmd}\n__rc=$?\necho "___RASTRO_CWD___:$(pwd)"\nexit $__rc'
                        p = subprocess.run(["/bin/bash", "-c", wrapped], cwd=cur_cwd, capture_output=True, text=True, timeout=15)
                        raw_out = p.stdout or ""
                        if "___RASTRO_CWD___:" in raw_out:
                            body, _, tail = raw_out.rpartition("___RASTRO_CWD___:")
                            out = body.rstrip("\n")
                            cand = tail.strip().splitlines()[0].strip() if tail.strip() else cur_cwd
                            if cand and os.path.isdir(cand):
                                sess["cwd"] = cand
                        else:
                            out = raw_out
                        err = p.stderr or ""
                        rc = int(p.returncode)
                        trans = "local-shell"
                    else:
                        # Dispatch remote Active Response & await callback
                        job_id = "rtrj-" + uuid.uuid4().hex[:10]
                        ar_cmd = "!rastro-rtr.cmd" if is_win else "!rastro-rtr"
                        siem_ip = "10.100.31.111"
                        for s in (cfg.get("seams") or []):
                            if s.get("id") == "edr-rastro" and s.get("ip"):
                                siem_ip = s["ip"]
                                break
                        rtr_payload = {
                            "action": "exec",
                            "job_id": job_id,
                            "sensor_id": sensor["id"],
                            "cmd_b64": base64.b64encode(os_cmd.encode("utf-8")).decode("ascii"),
                            "cwd": sess.get("cwd") or ("C:\\" if is_win else "/root"),
                            "callback_url": f"https://{siem_ip}/rastro-api/rtr/callback",
                            "token": cfg.get("rtr_callback_token", ""),
                            "timeout": 15,
                        }
                        _controller_put_ar(cfg, sensor["id"], ar_cmd, alert_data={"rtr": rtr_payload})
                        res = wait_rtr_job(job_id, timeout_sec=8.5)
                        if res is not None:
                            rc = int(res.get("exit_code", 0))
                            out = str(res.get("stdout") or "")
                            err = str(res.get("stderr") or "")
                            if res.get("cwd"):
                                sess["cwd"] = str(res["cwd"])
                            trans = f"remote-shell ({res.get('core_source','remote')})"
                            update_sensor_rtr_status(
                                sensor["id"],
                                {
                                    "rtr_ready": True,
                                    "rtr_version": str(res.get("rtr_version") or RTR_VERSION),
                                    "core_source": str(res.get("core_source") or "remote"),
                                    "last_seen_wib": utc_str_to_wib(_utc_now_ms()),
                                },
                            )
                        else:
                            snip = build_rtr_deploy_snippet("windows" if is_win else "linux", siem_ip)
                            rc = 124
                            trans = "remote-timeout"
                            out = ""
                            err = (
                                f"Remote Live Shell callback timed out (8.5s) for sensor #{sensor['id']} ({sensor['name']}).\n"
                                f"• Built-in RTR telemetry commands (`sysinfo`, `ps`, `netstat`, `ifconfig`, `packages`, `hotfixes`, `fim`, `history`, `ioa`, `blockip`, `isolate`) work RIGHT NOW without extra setup.\n"
                                f"• To unlock arbitrary OS shell (`run`, `ls`, `cat`, `kill`, `runscript`) on this endpoint, run this once as Admin/sudo:\n  {snip['command']}"
                            )
        except Exception as e:
            rc, trans, out, err = 1, "rtr-error", "", str(e)

    dur_ms = int((time.time() - t0) * 1000)
    out = _clean_rtr_output(out)[:32000]
    err = _clean_rtr_output(err)[:8000]
    now_utc = _utc_now_ms()
    sess["last_active_at"] = now_utc
    save_rtr_session(sess)

    cmd_id = "cmd-" + uuid.uuid4().hex[:10]
    rec = {
        "cmd_id": cmd_id,
        "session_id": sess["session_id"],
        "sensor_id": sensor["id"],
        "sensor_name": _clean_rtr_output(sensor["name"]),
        "ts": now_utc,
        "ts_wib": utc_str_to_wib(now_utc),
        "operator": operator,
        "command": cmd_str[:1000],
        "tier": tier,
        "transport": trans,
        "exit_code": int(rc),
        "duration_ms": dur_ms,
        "stdout": out,
        "stderr": err,
        "policy_decision": pol,
        "cwd": sess["cwd"],
    }
    try:
        ch_insert(
            "rastrosoc.rtr_commands",
            [
                {
                    "cmd_id": rec["cmd_id"],
                    "session_id": rec["session_id"],
                    "sensor_id": rec["sensor_id"],
                    "sensor_name": rec["sensor_name"],
                    "ts": now_utc,
                    "operator": operator,
                    "command": rec["command"],
                    "tier": tier,
                    "transport": trans,
                    "exit_code": int(rc),
                    "duration_ms": dur_ms,
                    "stdout": out,
                    "stderr": err,
                    "policy_decision": pol,
                }
            ],
        )
    except Exception:
        pass

    append_audit(
        "rtr_command",
        operator,
        "rastro_rtr",
        f"{verb} ({tier})",
        target=f"{sensor['id']}:{_clean_rtr_output(sensor['name'])}",
        policy_decision=pol,
        details={"cmd_id": cmd_id, "command": cmd_str[:160], "transport": trans, "exit_code": rc},
    )
    return {"ok": True, "session": sess, "result": rec, **extra_resp}
