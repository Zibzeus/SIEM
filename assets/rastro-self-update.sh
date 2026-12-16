#!/usr/bin/env bash
# Rastro EDR Self-Updater (Linux/macOS) — Pulls latest RTR responders if SIEM server is reachable.
set -u
SERVER_IP="10.100.31.111"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER_IP="$2"; shift 2 ;;
    *) shift ;;
  esac
done

AR_BIN="/var/ossec/active-response/bin"
[[ -d "$AR_BIN" ]] || exit 0

REMOTE_JSON="$(curl -skL --max-time 8 "https://${SERVER_IP}/rastro-assets/rastro-rtr-manifest.json" || true)"
[[ -n "$REMOTE_JSON" ]] || exit 0

REMOTE_VER="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("rtr_version",""))' "$REMOTE_JSON" 2>/dev/null || true)"
REMOTE_SHA="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("sha256_py",""))' "$REMOTE_JSON" 2>/dev/null || true)"
[[ -n "$REMOTE_VER" ]] || exit 0

LOCAL_MAN="${AR_BIN}/rastro-rtr-manifest.json"
NEED_UPD=1
if [[ -f "$LOCAL_MAN" && -f "${AR_BIN}/rastro-rtr-core.py" && -f "${AR_BIN}/rastro-rtr" ]]; then
  CUR_VER="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("rtr_version",""))' "$LOCAL_MAN" 2>/dev/null || true)"
  CUR_SHA="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("sha256_py",""))' "$LOCAL_MAN" 2>/dev/null || true)"
  if [[ "$CUR_VER" == "$REMOTE_VER" && "$CUR_SHA" == "$REMOTE_SHA" ]]; then
    NEED_UPD=0
  fi
fi

if [[ "$NEED_UPD" == "1" ]]; then
  curl -skL --max-time 10 "https://${SERVER_IP}/rastro-assets/rastro-rtr.sh" -o "${AR_BIN}/rastro-rtr" || true
  curl -skL --max-time 10 "https://${SERVER_IP}/rastro-assets/rastro-rtr-core.py" -o "${AR_BIN}/rastro-rtr-core.py" || true
  chmod 750 "${AR_BIN}/rastro-rtr" "${AR_BIN}/rastro-rtr-core.py" 2>/dev/null || true
  chown root:wazuh "${AR_BIN}/rastro-rtr" "${AR_BIN}/rastro-rtr-core.py" 2>/dev/null || true
  printf '%s' "$REMOTE_JSON" > "$LOCAL_MAN"
  echo "[OK] Rastro Sensor self-updated to RTR v${REMOTE_VER} on $(hostname -s)"
else
  echo "[OK] Rastro Sensor already at latest RTR v${REMOTE_VER} on $(hostname -s)"
fi

if [[ -d /etc/cron.hourly && ! -f /etc/cron.hourly/rastro-edr-update ]]; then
  curl -skL --max-time 10 "https://${SERVER_IP}/rastro-assets/rastro-self-update.sh" -o "${AR_BIN}/rastro-self-update.sh" || true
  chmod 750 "${AR_BIN}/rastro-self-update.sh" 2>/dev/null || true
  printf '#!/usr/bin/env bash\n/var/ossec/active-response/bin/rastro-self-update.sh --server %s >/dev/null 2>&1 || true\n' "$SERVER_IP" > /etc/cron.hourly/rastro-edr-update
  chmod 755 /etc/cron.hourly/rastro-edr-update
fi
