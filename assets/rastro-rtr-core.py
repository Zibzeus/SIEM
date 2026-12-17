#!/usr/bin/env python3
"""Rastro EDR Real Time Response (RTR) Core Engine v2.1.0 (Linux/macOS).
Supports auto-sync over /var/ossec/etc/shared/, ping capability probe, Ed25519+SHA-256 verified self_update, and stateful shell."""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request

RTR_VERSION = "2.1.0"
SAFE_SERVER_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
AR_BIN = "/var/ossec/active-response/bin"
PINNED_PUB_PATHS = (
    "/etc/rastrosoc/update_signing.pub",
    os.path.join(AR_BIN, "update_signing.pub"),
    "/var/ossec/etc/shared/update_signing.pub",
)
DANGEROUS_PATTERNS = (
    re.compile(r"rm\s+-[a-z]*r[a-z]*f\s+/(?:\s|$|\*)", re.I),
    re.compile(r"\bmkfs(?:\.\w+)?\b", re.I),
    re.compile(r"\bdd\s+if=.*of=/dev/", re.I),
    re.compile(r":\(\)\s*\{"),
    re.compile(r"\b(?:shutdown|reboot|poweroff|halt)\b|init\s+0\b", re.I),
)


def _tls_context():
    ca = os.environ.get("RASTRO_CA_BUNDLE", "").strip()
    if ca and os.path.exists(ca):
        return ssl.create_default_context(cafile=ca)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _http_get_bytes(url: str, timeout: int = 10) -> bytes:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, context=_tls_context(), timeout=timeout) as resp:
        return resp.read(20 * 1024 * 1024)


def _validate_server_host(srv: str) -> str:
    s = str(srv or "").strip()
    if not SAFE_SERVER_RE.fullmatch(s) or s.startswith("-") or ".." in s:
        raise ValueError(f"Rejected unsafe server host: {srv!r}")
    return s


def _verify_manifest_ed25519(manifest: dict) -> tuple[bool, str]:
    sig_b64 = str(manifest.get("ed25519_sig") or "").strip()
    pub_b64 = str(manifest.get("ed25519_pubkey_b64") or "").strip()
    if not sig_b64 or not pub_b64:
        return False, "Manifest missing Ed25519 signature fields"

    pinned_b64 = ""
    for pp in PINNED_PUB_PATHS:
        if os.path.exists(pp):
            try:
                with open(pp, "r", encoding="ascii") as pf:
                    cand = pf.read().strip()
                if cand:
                    pinned_b64 = cand
                    break
            except Exception:
                pass
    if pinned_b64 and not hmac.compare_digest(pinned_b64, pub_b64):
        return False, "Manifest public key does not match pinned endpoint public key"

    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return False, "cryptography module not available on endpoint for Ed25519 verification"

    try:
        clean = {k: v for k, v in manifest.items() if k not in ("ed25519_sig", "ed25519_pubkey_b64")}
        canonical = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        pub_bytes = base64.b64decode(pub_b64, validate=True)
        sig_bytes = base64.b64decode(sig_b64, validate=True)
        if len(pub_bytes) != 32 or len(sig_bytes) != 64:
            return False, "Invalid Ed25519 key or signature length"
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, canonical)
        return True, "OK"
    except Exception as exc:
        return False, f"Ed25519 signature verification failed: {exc}"


def _atomic_install(dst: str, data: bytes, mode: int = 0o750):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".rastro-upd-", dir=os.path.dirname(dst))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, dst)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _perform_verified_self_update(srv_raw: str) -> tuple[int, str, str]:
    srv = _validate_server_host(srv_raw)
    base = f"https://{srv}/rastro-assets"
    man_raw = _http_get_bytes(f"{base}/rastro-rtr-manifest.json", timeout=8)
    manifest = json.loads(man_raw.decode("utf-8"))

    ok_sig, sig_msg = _verify_manifest_ed25519(manifest)
    if not ok_sig:
        return 1, "", f"Update aborted ({sig_msg})"

    core_sha = str(manifest.get("sha256_py") or "").strip().lower()
    if len(core_sha) != 64:
        return 1, "", "Update aborted (manifest missing sha256_py)"

    core_bytes = _http_get_bytes(f"{base}/rastro-rtr-core.py", timeout=10)
    actual_sha = hashlib.sha256(core_bytes).hexdigest().lower()
    if not hmac.compare_digest(actual_sha, core_sha):
        return 1, "", f"SHA-256 mismatch on rastro-rtr-core.py: expected {core_sha}, got {actual_sha}"

    _atomic_install(os.path.join(AR_BIN, "rastro-rtr-core.py"), core_bytes, mode=0o750)

    sh_sha = str(manifest.get("sha256_sh") or "").strip().lower()
    if len(sh_sha) == 64:
        sh_bytes = _http_get_bytes(f"{base}/rastro-rtr.sh", timeout=10)
        if not hmac.compare_digest(hashlib.sha256(sh_bytes).hexdigest().lower(), sh_sha):
            return 1, "", "SHA-256 mismatch on rastro-rtr.sh"
        _atomic_install(os.path.join(AR_BIN, "rastro-rtr"), sh_bytes, mode=0o750)

    pub_b64 = str(manifest.get("ed25519_pubkey_b64") or "").strip()
    if pub_b64 and not os.path.exists(os.path.join(AR_BIN, "update_signing.pub")):
        _atomic_install(os.path.join(AR_BIN, "update_signing.pub"), (pub_b64 + "\n").encode("ascii"), mode=0o644)

    _atomic_install(os.path.join(AR_BIN, "rastro-rtr-manifest.json"), man_raw, mode=0o640)
    ver = manifest.get("rtr_version", RTR_VERSION)
    return 0, f"[OK] Verified Ed25519 + SHA-256 and updated RTR Core to v{ver} on {socket.gethostname()}", ""


def post_callback(cb_url, token, payload):
    req = urllib.request.Request(
        cb_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Rastro-RTR-Token": token},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, context=_tls_context(), timeout=8)
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", default="local")
    args = ap.parse_args()

    raw_line = sys.stdin.readline().strip()
    if not raw_line:
        return
    try:
        msg = json.loads(raw_line)
    except Exception:
        return

    if str(msg.get("command") or "").lower() not in ("add", ""):
        return

    params = msg.get("parameters") or {}
    alert = params.get("alert") or {}
    data = alert.get("data") or {}
    rtr = data.get("rtr") or {}
    if not isinstance(rtr, dict):
        return

    job_id = str(rtr.get("job_id") or "").strip()
    sensor_id = str(rtr.get("sensor_id") or "").strip()
    action = str(rtr.get("action") or "exec").strip().lower()
    cb_url = str(rtr.get("callback_url") or "").strip()
    token = str(rtr.get("token") or "").strip()
    cwd = str(rtr.get("cwd") or "/tmp").strip() or "/tmp"
    timeout_sec = int(rtr.get("timeout") or 15)

    if not job_id or not cb_url:
        return

    if action == "ping":
        post_callback(
            cb_url,
            token,
            {
                "job_id": job_id,
                "sensor_id": sensor_id,
                "exit_code": 0,
                "stdout": f"PONG hostname={socket.gethostname()} rtr_version={RTR_VERSION} source={args.source}",
                "stderr": "",
                "cwd": cwd,
                "rtr_version": RTR_VERSION,
                "core_source": args.source,
                "duration_ms": 1,
            },
        )
        return

    if action == "self_update":
        t0 = time.time()
        try:
            rc, out, err = _perform_verified_self_update(rtr.get("server_ip") or "10.100.31.111")
        except Exception as exc:
            rc, out, err = 1, "", str(exc)
        post_callback(
            cb_url,
            token,
            {
                "job_id": job_id,
                "sensor_id": sensor_id,
                "exit_code": rc,
                "stdout": out[:32000],
                "stderr": err[:8000],
                "cwd": cwd,
                "rtr_version": RTR_VERSION,
                "core_source": args.source,
                "duration_ms": int((time.time() - t0) * 1000),
            },
        )
        return

    cmd_b64 = str(rtr.get("cmd_b64") or "").strip()
    if not cmd_b64:
        return
    try:
        cmd = base64.b64decode(cmd_b64.encode("ascii")).decode("utf-8", errors="replace")
    except Exception:
        return

    if "\x00" in cmd or any(rx.search(cmd) for rx in DANGEROUS_PATTERNS):
        post_callback(
            cb_url,
            token,
            {
                "job_id": job_id,
                "sensor_id": sensor_id,
                "exit_code": 126,
                "stdout": "",
                "stderr": "BLOCKED_BY_RESPONDER_GUARD: Dangerous or malformed command rejected.",
                "cwd": cwd,
                "rtr_version": RTR_VERSION,
                "core_source": args.source,
                "duration_ms": 1,
            },
        )
        return

    if not os.path.isdir(cwd):
        cwd = "/"

    t0 = time.time()
    stdout = ""
    stderr = ""
    exit_code = 0
    new_cwd = cwd
    wrapped = f'{cmd}\n__rc=$?\necho "___RASTRO_CWD___:$(pwd)"\nexit $__rc'
    try:
        p = subprocess.run(
            ["/bin/bash", "-c", wrapped],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=max(3, min(30, timeout_sec)),
        )
        out = p.stdout or ""
        if "___RASTRO_CWD___:" in out:
            body, _, tail = out.rpartition("___RASTRO_CWD___:")
            stdout = body.rstrip("\n")
            cand = tail.strip().splitlines()[0].strip() if tail.strip() else cwd
            if cand:
                new_cwd = cand
        else:
            stdout = out
        stderr = p.stderr or ""
        exit_code = int(p.returncode)
    except subprocess.TimeoutExpired as te:
        stdout = te.stdout.decode("utf-8", "replace") if isinstance(te.stdout, bytes) else (te.stdout or "")
        stderr = f"Command timed out after {timeout_sec}s"
        exit_code = 124
    except Exception as e:
        stderr = str(e)
        exit_code = 1

    post_callback(
        cb_url,
        token,
        {
            "job_id": job_id,
            "sensor_id": sensor_id,
            "exit_code": exit_code,
            "stdout": stdout[:32000],
            "stderr": stderr[:8000],
            "cwd": new_cwd,
            "rtr_version": RTR_VERSION,
            "core_source": args.source,
            "duration_ms": int((time.time() - t0) * 1000),
        },
    )


if __name__ == "__main__":
    main()
