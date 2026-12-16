#!/usr/bin/env bash
# Virtus EDR Real Time Response (RTR) Linux/macOS Active Response Handler
# Receives JSON Active Response alert payload via stdin, runs command, and posts output back to Virtus SIEM API.
set -u

IFS= read -r RAW_LINE || exit 0
if [[ -z "${RAW_LINE:-}" ]]; then
  exit 0
fi

python3 - "$RAW_LINE" <<'PYEOF'
import base64
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.request

try:
    msg = json.loads(sys.argv[1])
except Exception:
    sys.exit(0)

# Only run on "add" action (Active Response protocol)
if str(msg.get("command") or "").lower() not in ("add", ""):
    sys.exit(0)

params = msg.get("parameters") or {}
alert = params.get("alert") or {}
data = alert.get("data") or {}
rtr = data.get("rtr") or params.get("extra_args") or {}
if isinstance(rtr, list) and rtr:
    try:
        rtr = json.loads(rtr[0])
    except Exception:
        rtr = {}
if not isinstance(rtr, dict):
    sys.exit(0)

job_id = str(rtr.get("job_id") or "").strip()
cmd_b64 = str(rtr.get("cmd_b64") or "").strip()
cwd = str(rtr.get("cwd") or "/tmp").strip() or "/tmp"
cb_url = str(rtr.get("callback_url") or "").strip()
token = str(rtr.get("token") or "").strip()
timeout_sec = int(rtr.get("timeout") or 15)

if not job_id or not cmd_b64 or not cb_url:
    sys.exit(0)

try:
    cmd = base64.b64decode(cmd_b64.encode("ascii")).decode("utf-8", errors="replace")
except Exception:
    sys.exit(0)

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
    stdout = (te.stdout.decode("utf-8", "replace") if isinstance(te.stdout, bytes) else (te.stdout or ""))
    stderr = f"Command timed out after {timeout_sec}s"
    exit_code = 124
except Exception as e:
    stderr = str(e)
    exit_code = 1

dur_ms = int((time.time() - t0) * 1000)
payload = json.dumps({
    "job_id": job_id,
    "exit_code": exit_code,
    "stdout": stdout[:32000],
    "stderr": stderr[:8000],
    "cwd": new_cwd,
    "duration_ms": dur_ms,
}).encode("utf-8")

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

req = urllib.request.Request(
    cb_url,
    data=payload,
    headers={"Content-Type": "application/json", "X-Virtus-RTR-Token": token},
    method="POST",
)
try:
    urllib.request.urlopen(req, context=ctx, timeout=8)
except Exception:
    pass
PYEOF
