#!/usr/bin/env python3
"""Virtus EDR Real Time Response (RTR) Core Engine v2.0.0 (Linux/macOS).
Supports auto-sync over /var/ossec/etc/shared/, ping capability probe, self_update, and stateful shell."""
import argparse
import base64
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.request

RTR_VERSION = "2.0.0"


def post_callback(cb_url, token, payload):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(
        cb_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Virtus-RTR-Token": token},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, context=ctx, timeout=8)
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
        srv = str(rtr.get("server_ip") or "10.100.31.111").strip()
        upd_cmd = f"curl -skL 'https://{srv}/virtus-assets/virtus-self-update.sh' | bash -s -- --server {srv}"
        t0 = time.time()
        p = subprocess.run(["/bin/bash", "-c", upd_cmd], capture_output=True, text=True, timeout=25)
        post_callback(
            cb_url,
            token,
            {
                "job_id": job_id,
                "sensor_id": sensor_id,
                "exit_code": int(p.returncode),
                "stdout": (p.stdout or "")[:32000],
                "stderr": (p.stderr or "")[:8000],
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

    if not os.path.isdir(cwd):
        cwd = "/"

    t0 = time.time()
    stdout = ""
    stderr = ""
    exit_code = 0
    new_cwd = cwd
    wrapped = f'{cmd}\n__rc=$?\necho "___VIRTUS_CWD___:$(pwd)"\nexit $__rc'
    try:
        p = subprocess.run(
            ["/bin/bash", "-c", wrapped],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=max(3, min(30, timeout_sec)),
        )
        out = p.stdout or ""
        if "___VIRTUS_CWD___:" in out:
            body, _, tail = out.rpartition("___VIRTUS_CWD___:")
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
