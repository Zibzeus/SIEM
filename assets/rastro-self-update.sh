#!/usr/bin/env bash
# Rastro EDR Self-Updater (Linux/macOS) — Pulls Ed25519+SHA-256 verified RTR responders.
set -euo pipefail

SERVER_IP="10.100.31.111"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER_IP="${2:-}"; shift 2 ;;
    *) shift ;;
  esac
done

if [[ ! "$SERVER_IP" =~ ^[A-Za-z0-9.-]{1,253}$ || "$SERVER_IP" == -* || "$SERVER_IP" == *".."* ]]; then
  echo "[ERR] Invalid --server value: $SERVER_IP" >&2
  exit 1
fi

AR_BIN="/var/ossec/active-response/bin"
[[ -d "$AR_BIN" ]] || exit 0

TMP_DIR="$(mktemp -d /tmp/rastro-upd.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

MAN_TMP="${TMP_DIR}/manifest.json"
curl -skL --max-time 8 "https://${SERVER_IP}/rastro-assets/rastro-rtr-manifest.json" -o "$MAN_TMP" || exit 0
[[ -s "$MAN_TMP" ]] || exit 0

VERIFY_META="$(python3 - "$MAN_TMP" "$AR_BIN" <<'PY'
import base64, hashlib, hmac, json, os, sys
man_path, ar_bin = sys.argv[1], sys.argv[2]
with open(man_path, "r", encoding="utf-8") as f:
    m = json.load(f)
sig_b64 = str(m.get("ed25519_sig") or "").strip()
pub_b64 = str(m.get("ed25519_pubkey_b64") or "").strip()
if not sig_b64 or not pub_b64:
    print("ERR|Manifest missing Ed25519 signature", file=sys.stderr)
    sys.exit(2)
pinned = ""
for cand in ("/etc/rastrosoc/update_signing.pub", os.path.join(ar_bin, "update_signing.pub")):
    if os.path.exists(cand):
        pinned = open(cand, "r", encoding="ascii").read().strip()
        if pinned:
            break
if pinned and not hmac.compare_digest(pinned, pub_b64):
    print("ERR|Manifest public key mismatch against pinned key", file=sys.stderr)
    sys.exit(3)
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:
    print("ERR|python3-cryptography missing for Ed25519 check", file=sys.stderr)
    sys.exit(4)
clean = {k: v for k, v in m.items() if k not in ("ed25519_sig", "ed25519_pubkey_b64")}
canon = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64, validate=True)).verify(
    base64.b64decode(sig_b64, validate=True), canon
)
print(f"{m.get('rtr_version','')}|{m.get('sha256_py','')}|{m.get('sha256_sh','')}|{pub_b64}")
PY
)"

IFS='|' read -r REMOTE_VER REMOTE_SHA_PY REMOTE_SHA_SH REMOTE_PUB <<< "$VERIFY_META"
[[ -n "$REMOTE_VER" && ${#REMOTE_SHA_PY} -eq 64 ]] || exit 1

LOCAL_MAN="${AR_BIN}/rastro-rtr-manifest.json"
NEED_UPD=1
if [[ -f "$LOCAL_MAN" && -f "${AR_BIN}/rastro-rtr-core.py" && -f "${AR_BIN}/rastro-rtr" ]]; then
  CUR_VER="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("rtr_version",""))' "$LOCAL_MAN" 2>/dev/null || true)"
  CUR_SHA="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("sha256_py",""))' "$LOCAL_MAN" 2>/dev/null || true)"
  if [[ "$CUR_VER" == "$REMOTE_VER" && "$CUR_SHA" == "$REMOTE_SHA_PY" ]]; then
    NEED_UPD=0
  fi
fi

if [[ "$NEED_UPD" == "1" ]]; then
  SH_TMP="${TMP_DIR}/rastro-rtr"
  PY_TMP="${TMP_DIR}/rastro-rtr-core.py"
  curl -skL --max-time 10 "https://${SERVER_IP}/rastro-assets/rastro-rtr.sh" -o "$SH_TMP"
  curl -skL --max-time 10 "https://${SERVER_IP}/rastro-assets/rastro-rtr-core.py" -o "$PY_TMP"

  python3 - "$PY_TMP" "$REMOTE_SHA_PY" "$SH_TMP" "$REMOTE_SHA_SH" <<'PY'
import hashlib, hmac, sys
py_p, py_exp, sh_p, sh_exp = sys.argv[1], sys.argv[2].lower(), sys.argv[3], sys.argv[4].lower()
py_act = hashlib.sha256(open(py_p, "rb").read()).hexdigest().lower()
if not hmac.compare_digest(py_act, py_exp):
    raise SystemExit(f"SHA-256 mismatch for rastro-rtr-core.py: expected {py_exp}, got {py_act}")
if len(sh_exp) == 64:
    sh_act = hashlib.sha256(open(sh_p, "rb").read()).hexdigest().lower()
    if not hmac.compare_digest(sh_act, sh_exp):
        raise SystemExit(f"SHA-256 mismatch for rastro-rtr.sh: expected {sh_exp}, got {sh_act}")
PY

  install -m 750 "$SH_TMP" "${AR_BIN}/rastro-rtr"
  install -m 750 "$PY_TMP" "${AR_BIN}/rastro-rtr-core.py"
  chown root:wazuh "${AR_BIN}/rastro-rtr" "${AR_BIN}/rastro-rtr-core.py" 2>/dev/null || true
  if [[ ! -f "${AR_BIN}/update_signing.pub" && -n "$REMOTE_PUB" ]]; then
    printf '%s\n' "$REMOTE_PUB" > "${AR_BIN}/update_signing.pub"
    chmod 644 "${AR_BIN}/update_signing.pub"
  fi
  install -m 640 "$MAN_TMP" "$LOCAL_MAN"
  echo "[OK] Verified Ed25519 + SHA-256 and self-updated to RTR v${REMOTE_VER} on $(hostname -s)"
else
  echo "[OK] Rastro Sensor already at verified RTR v${REMOTE_VER} on $(hostname -s)"
fi

if [[ -d /etc/cron.hourly && ! -f /etc/cron.hourly/rastro-edr-update ]]; then
  UPD_TMP="${TMP_DIR}/rastro-self-update.sh"
  curl -skL --max-time 10 "https://${SERVER_IP}/rastro-assets/rastro-self-update.sh" -o "$UPD_TMP"
  install -m 750 "$UPD_TMP" "${AR_BIN}/rastro-self-update.sh"
  cat > /etc/cron.hourly/rastro-edr-update <<EOF
#!/usr/bin/env bash
/var/ossec/active-response/bin/rastro-self-update.sh --server '${SERVER_IP}' >/dev/null 2>&1 || true
EOF
  chmod 755 /etc/cron.hourly/rastro-edr-update
fi
