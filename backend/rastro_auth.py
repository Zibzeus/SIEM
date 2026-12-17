#!/usr/bin/env python3
"""Native RastroSOC Authentication (SQLite + bcrypt + HttpOnly Session + TOTP 2FA)."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import sqlite3
import struct
import time
from datetime import datetime, timedelta, timezone

import bcrypt

try:
    import qrcode
    import qrcode.image.svg
except Exception:
    qrcode = None

AUTH_DB_PATH = "/var/lib/rastrosoc/auth.db"
VALID_ROLES = {"containment_approver", "tier1_analyst", "executive_readonly"}
FOUR_EYES_APPROVER_ROLES = {"admin", "containment_approver"}
SYSTEM_SKIP_USERS = {"kibanaserver", "kibanaro", "logstash", "readall", "snapshotrestore", "anomalyadmin"}
MAX_FAILS = 8
LOCK_SECONDS = 300


def _wib_now_str():
    wib = datetime.now(timezone.utc) + timedelta(hours=7)
    return wib.strftime("%Y-%m-%d %H:%M:%S WIB")


def _db():
    os.makedirs(os.path.dirname(AUTH_DB_PATH), exist_ok=True)
    conn = sqlite3.connect(AUTH_DB_PATH, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def hash_password(pw: str) -> str:
    return bcrypt.hashpw(str(pw).encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(pw: str, pw_hash: str) -> bool:
    if not pw or not pw_hash or not pw_hash.startswith("$2"):
        return False
    try:
        return bcrypt.checkpw(str(pw).encode("utf-8"), pw_hash.encode("utf-8"))
    except Exception:
        return False


def validate_password_strength(pw: str):
    s = str(pw or "")
    if len(s) < 8:
        return False, "Password must be at least 8 characters"
    if not any(c.isupper() for c in s):
        return False, "Password must include at least one uppercase letter"
    if not any(c.islower() for c in s):
        return False, "Password must include at least one lowercase letter"
    if not any(c.isdigit() for c in s):
        return False, "Password must include at least one digit"
    if not any(not c.isalnum() for c in s):
        return False, "Password must include at least one symbol"
    return True, ""


def generate_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def totp_code(secret: str, ts=None, step: int = 30, digits: int = 6) -> str:
    sec_norm = str(secret or "").strip().upper().replace(" ", "")
    pad = (-len(sec_norm)) % 8
    key = base64.b32decode(sec_norm + ("=" * pad), casefold=True)
    counter = int((time.time() if ts is None else ts) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    c = str(code or "").strip().replace(" ", "")
    if not c.isdigit() or len(c) != 6 or not secret:
        return False
    now = time.time()
    try:
        for w in range(-window, window + 1):
            expected = totp_code(secret, ts=now + (w * 30))
            if hmac.compare_digest(c, expected):
                return True
    except Exception:
        return False
    return False


def build_otpauth_uri(username: str, secret: str, issuer: str = "RastroSOC") -> str:
    from urllib.parse import quote
    lbl = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{lbl}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def render_qr_svg(uri: str) -> str:
    if qrcode is None or not uri:
        return ""
    try:
        import io
        factory = qrcode.image.svg.SvgPathImage
        img = qrcode.make(uri, image_factory=factory, box_size=6, border=2)
        buf = io.BytesIO()
        img.save(buf)
        return buf.getvalue().decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _parse_tenants(val, role="tier1_analyst"):
    if isinstance(val, str):
        items = [x.strip() for x in val.split(",") if x.strip()]
    elif isinstance(val, list):
        items = [str(x).strip() for x in val if str(x).strip()]
    else:
        items = []
    if items:
        return items
    return ["*"] if role == "containment_approver" else ["rastro-hq"]


def ensure_auth_db(cfg=None, default_admin_pass=""):
    conn = _db()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                pw_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                tenants_json TEXT NOT NULL,
                department TEXT NOT NULL DEFAULT 'SOC',
                description TEXT NOT NULL DEFAULT '',
                totp_secret TEXT NOT NULL DEFAULT '',
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                totp_pending TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT '',
                last_login_wib TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                expires_at REAL NOT NULL,
                created_at TEXT NOT NULL,
                ip TEXT NOT NULL DEFAULT '',
                ua TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS login_attempts (
                key TEXT PRIMARY KEY,
                fails INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0
            )
            """
        )
        row = conn.execute("SELECT username FROM users WHERE username = 'admin'").fetchone()
        if not row:
            seed_pw = str(default_admin_pass or "").strip() or secrets.token_urlsafe(18) + "!A1"
            conn.execute(
                """
                INSERT INTO users (username, pw_hash, role, tenants_json, department, description, created_at)
                VALUES (?, ?, 'containment_approver', '["*"]', 'SOC', 'Built-in RastroSOC Admin', ?)
                """,
                ("admin", hash_password(seed_pw), _wib_now_str()),
            )

        rbac = (cfg or {}).get("rbac") or {}
        for uname, rec in rbac.items():
            u = str(uname or "").strip()
            if not u or u == "admin" or u.lower() in SYSTEM_SKIP_USERS:
                continue
            if u in ("analyst", "exec"):
                continue
            exists = conn.execute("SELECT username FROM users WHERE username = ?", (u,)).fetchone()
            if not exists:
                role = str((rec or {}).get("role") or "tier1_analyst")
                if role not in VALID_ROLES:
                    role = "tier1_analyst"
                tenants = _parse_tenants((rec or {}).get("tenants"), role)
                dept = str((rec or {}).get("department") or "SOC")
                desc = str((rec or {}).get("description") or f"Migrated RastroSOC {role} (reset password to activate)")
                locked_hash = hash_password(secrets.token_urlsafe(24) + "!9Xa")
                conn.execute(
                    """
                    INSERT INTO users (username, pw_hash, role, tenants_json, department, description, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (u, locked_hash, role, json.dumps(tenants), dept, desc, _wib_now_str()),
                )
        try:
            os.chmod(AUTH_DB_PATH, 0o640)
            shutil.chown(AUTH_DB_PATH, user="root", group="wazuh")
        except Exception:
            pass
    finally:
        conn.close()


def check_rate_limit(key: str):
    conn = _db()
    try:
        row = conn.execute("SELECT fails, locked_until FROM login_attempts WHERE key = ?", (key,)).fetchone()
        if not row:
            return True, 0
        now = time.time()
        if float(row["locked_until"] or 0) > now:
            return False, int(float(row["locked_until"]) - now)
        return True, 0
    finally:
        conn.close()


def record_login_fail(key: str):
    conn = _db()
    try:
        row = conn.execute("SELECT fails FROM login_attempts WHERE key = ?", (key,)).fetchone()
        fails = (int(row["fails"]) if row else 0) + 1
        locked = (time.time() + LOCK_SECONDS) if fails >= MAX_FAILS else 0.0
        conn.execute(
            """
            INSERT INTO login_attempts (key, fails, locked_until)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET fails = excluded.fails, locked_until = excluded.locked_until
            """,
            (key, fails, locked),
        )
        return fails, int(max(0.0, locked - time.time()))
    finally:
        conn.close()


def clear_login_fail(key: str):
    conn = _db()
    try:
        conn.execute("DELETE FROM login_attempts WHERE key = ?", (key,))
    finally:
        conn.close()


def create_session(username: str, ip: str = "", ua: str = "", ttl_sec: int = 86400) -> str:
    raw_tok = secrets.token_urlsafe(36)
    tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
    now_ts = time.time()
    now_wib = _wib_now_str()
    conn = _db()
    try:
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now_ts,))
        conn.execute(
            "INSERT INTO sessions (token_hash, username, expires_at, created_at, ip, ua) VALUES (?, ?, ?, ?, ?, ?)",
            (tok_hash, username, now_ts + ttl_sec, now_wib, str(ip or "")[:64], str(ua or "")[:180]),
        )
        conn.execute("UPDATE users SET last_login_wib = ? WHERE username = ?", (now_wib, username))
    finally:
        conn.close()
    return raw_tok


def validate_session(raw_tok: str):
    if not raw_tok or len(raw_tok) < 16:
        return None
    tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
    now_ts = time.time()
    conn = _db()
    try:
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now_ts,))
        row = conn.execute("SELECT token_hash, username, expires_at FROM sessions WHERE token_hash = ?", (tok_hash,)).fetchone()
        if not row or not hmac.compare_digest(str(row["token_hash"]), tok_hash):
            return None
        if float(row["expires_at"]) < now_ts:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (tok_hash,))
            return None
        u = conn.execute("SELECT username FROM users WHERE username = ?", (row["username"],)).fetchone()
        if not u:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (tok_hash,))
            return None
        return row["username"]
    finally:
        conn.close()


def can_approve_four_eyes(requester: str, approver: str, approver_role: str) -> tuple[bool, str]:
    """Enforce two-person (four-eyes) separation and approver role privilege."""
    req_norm = str(requester or "").strip().lower()
    app_norm = str(approver or "").strip().lower()
    role_norm = str(approver_role or "").strip().lower()
    if not req_norm or not app_norm:
        return False, "Requester and approver identities are required"
    if hmac.compare_digest(req_norm, app_norm):
        return False, "Four-eyes violation: requester cannot approve their own destructive RTR action"
    if role_norm not in FOUR_EYES_APPROVER_ROLES:
        return False, f"Role '{approver_role}' lacks authority to approve destructive RTR actions"
    return True, "OK"


def revoke_session(raw_tok: str):
    if not raw_tok:
        return
    tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
    conn = _db()
    try:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (tok_hash,))
    finally:
        conn.close()


def revoke_user_sessions(username: str):
    conn = _db()
    try:
        conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
    finally:
        conn.close()


def _row_to_user_dict(row, current_user=""):
    if not row:
        return None
    try:
        tenants = json.loads(row["tenants_json"] or '["rastro-hq"]')
    except Exception:
        tenants = ["rastro-hq"]
    uname = row["username"]
    return {
        "username": uname,
        "role": row["role"],
        "tenants": tenants,
        "department": row["department"],
        "description": row["description"],
        "totp_enabled": bool(row["totp_enabled"]),
        "is_system": uname == "admin",
        "can_delete": (uname != "admin") and (uname != current_user),
        "has_login": True,
        "created_at": row["created_at"],
        "last_login_wib": row["last_login_wib"],
    }


def get_user(username: str, include_secrets: bool = False):
    conn = _db()
    try:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (str(username or "").strip(),)).fetchone()
        if not row:
            return None
        if include_secrets:
            d = _row_to_user_dict(row)
            d["pw_hash"] = row["pw_hash"]
            d["totp_secret"] = row["totp_secret"]
            d["totp_pending"] = row["totp_pending"]
            return d
        return _row_to_user_dict(row)
    finally:
        conn.close()


def list_users(current_user: str = ""):
    conn = _db()
    try:
        rows = conn.execute("SELECT * FROM users ORDER BY CASE WHEN username='admin' THEN 0 ELSE 1 END, lower(username) ASC").fetchall()
        return [_row_to_user_dict(r, current_user=current_user) for r in rows]
    finally:
        conn.close()


def create_user(username: str, password: str, role: str, tenants, department: str = "SOC", description: str = ""):
    if role not in VALID_ROLES:
        return False, f"Invalid role: {role}"
    ok, msg = validate_password_strength(password)
    if not ok:
        return False, msg
    conn = _db()
    try:
        exists = conn.execute("SELECT username FROM users WHERE lower(username) = lower(?)", (username,)).fetchone()
        if exists:
            return False, f"Username '{username}' already exists"
        t_list = _parse_tenants(tenants, role)
        conn.execute(
            """
            INSERT INTO users (username, pw_hash, role, tenants_json, department, description, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (username, hash_password(password), role, json.dumps(t_list), department or "SOC", description or f"RastroSOC {role}", _wib_now_str()),
        )
        return True, {"username": username, "role": role, "tenants": t_list, "department": department or "SOC"}
    finally:
        conn.close()


def update_user(username: str, role=None, tenants=None, department=None, description=None, password=None, reset_2fa: bool = False):
    u = get_user(username, include_secrets=True)
    if not u:
        return False, f"User '{username}' not found"
    new_role = role if role is not None else u["role"]
    if new_role not in VALID_ROLES:
        return False, f"Invalid role: {new_role}"
    new_tenants = _parse_tenants(tenants, new_role) if tenants is not None else u["tenants"]
    new_dept = str(department if department is not None else u["department"] or "SOC").strip() or "SOC"
    new_desc = str(description if description is not None else u["description"] or "").strip()
    pw_hash = u["pw_hash"]
    pw_changed = False
    if password:
        ok, msg = validate_password_strength(password)
        if not ok:
            return False, msg
        pw_hash = hash_password(password)
        pw_changed = True
    totp_sec = "" if reset_2fa else u["totp_secret"]
    totp_en = 0 if reset_2fa else (1 if u["totp_enabled"] else 0)
    totp_pend = "" if reset_2fa else u["totp_pending"]

    conn = _db()
    try:
        conn.execute(
            """
            UPDATE users SET pw_hash = ?, role = ?, tenants_json = ?, department = ?, description = ?,
                totp_secret = ?, totp_enabled = ?, totp_pending = ?
            WHERE username = ?
            """,
            (pw_hash, new_role, json.dumps(new_tenants), new_dept, new_desc, totp_sec, totp_en, totp_pend, username),
        )
    finally:
        conn.close()
    if pw_changed or reset_2fa:
        revoke_user_sessions(username)
    return True, {
        "username": username,
        "role": new_role,
        "tenants": new_tenants,
        "department": new_dept,
        "password_updated": pw_changed,
        "totp_reset": bool(reset_2fa),
    }


def delete_user(username: str):
    conn = _db()
    try:
        conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
        cur = conn.execute("DELETE FROM users WHERE username = ?", (username,))
        return cur.rowcount > 0
    finally:
        conn.close()


def set_totp_pending(username: str, secret: str):
    conn = _db()
    try:
        conn.execute("UPDATE users SET totp_pending = ? WHERE username = ?", (secret, username))
    finally:
        conn.close()


def enable_totp(username: str, code: str):
    u = get_user(username, include_secrets=True)
    if not u or not u.get("totp_pending"):
        return False, "No pending 2FA setup found. Click Setup 2FA first."
    if not verify_totp(u["totp_pending"], code, window=1):
        return False, "Kode TOTP tidak valid (pastikan jam authenticator sinkron)."
    conn = _db()
    try:
        conn.execute("UPDATE users SET totp_secret = ?, totp_enabled = 1, totp_pending = '' WHERE username = ?", (u["totp_pending"], username))
    finally:
        conn.close()
    return True, "TOTP 2FA enabled"


def disable_totp(username: str):
    conn = _db()
    try:
        conn.execute("UPDATE users SET totp_secret = '', totp_enabled = 0, totp_pending = '' WHERE username = ?", (username,))
    finally:
        conn.close()
    return True


def authenticate_basic(username: str, password: str):
    u = get_user(username, include_secrets=True)
    if not u:
        return None
    if verify_password(password, u["pw_hash"]):
        return u["username"]
    return None
