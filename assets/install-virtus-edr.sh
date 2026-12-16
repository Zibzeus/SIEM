#!/usr/bin/env bash
# Virtus EDR Sensor Installer for Linux (Ubuntu/Debian & RHEL/Rocky/CentOS)
# Enrolls sensor + configures auditd execve full command-line telemetry capture.
set -euo pipefail

SERVER_IP="10.100.31.111"
SENSOR_NAME="$(hostname -s)"
GROUP="default"
WITH_AUDITD="1"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER_IP="$2"; shift 2 ;;
    --name) SENSOR_NAME="$2"; shift 2 ;;
    --group) GROUP="$2"; shift 2 ;;
    --no-auditd) WITH_AUDITD="0"; shift ;;
    *) shift ;;
  esac
done

echo "=== Virtus EDR Linux Sensor Deployment ==="
echo "Target SIEM: ${SERVER_IP} | Sensor Name: ${SENSOR_NAME} | Group: ${GROUP}"

ARCH="$(uname -m)"
if [[ "$ARCH" == "aarch64" || "$ARCH" == "arm64" ]]; then
  DEB_ARCH="arm64"; RPM_ARCH="aarch64"
else
  DEB_ARCH="amd64"; RPM_ARCH="x86_64"
fi

if command -v apt-get >/dev/null 2>&1; then
  TMP_DEB="/tmp/virtus-edr-sensor.deb"
  curl -fsSL "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.10-1_${DEB_ARCH}.deb" -o "$TMP_DEB"
  WAZUH_MANAGER="${SERVER_IP}" WAZUH_AGENT_NAME="${SENSOR_NAME}" WAZUH_AGENT_GROUP="${GROUP}" WAZUH_REGISTRATION_SERVER="${SERVER_IP}" dpkg -i "$TMP_DEB"
  rm -f "$TMP_DEB"
  if [[ "$WITH_AUDITD" == "1" ]]; then
    apt-get update -qq && apt-get install -y -qq auditd audispd-plugins >/dev/null 2>&1 || true
  fi
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PKG_MGR="$(command -v dnf || command -v yum)"
  TMP_RPM="/tmp/virtus-edr-sensor.rpm"
  curl -fsSL "https://packages.wazuh.com/4.x/yum/wazuh-agent-4.14.10-1.${RPM_ARCH}.rpm" -o "$TMP_RPM"
  WAZUH_MANAGER="${SERVER_IP}" WAZUH_AGENT_NAME="${SENSOR_NAME}" WAZUH_AGENT_GROUP="${GROUP}" WAZUH_REGISTRATION_SERVER="${SERVER_IP}" rpm -Uvh "$TMP_RPM"
  rm -f "$TMP_RPM"
  if [[ "$WITH_AUDITD" == "1" ]]; then
    "$PKG_MGR" install -y -q audit >/dev/null 2>&1 || true
  fi
else
  echo "Unsupported package manager (apt/dnf/yum required)." >&2
  exit 1
fi

if [[ "$WITH_AUDITD" == "1" ]] && command -v auditctl >/dev/null 2>&1; then
  mkdir -p /etc/audit/rules.d
  cat <<'EOF' > /etc/audit/rules.d/99-virtus-edr.rules
-a always,exit -F arch=b64 -S execve -F auid!=4294967295 -k virtus_execve
-a always,exit -F arch=b32 -S execve -F auid!=4294967295 -k virtus_execve
-a always,exit -F arch=b64 -S ptrace -k virtus_kernel_inject
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k virtus_kernel_mod
-a always,exit -F arch=b64 -S setuid,setgid -F auid!=4294967295 -k virtus_kernel_priv
-w /etc/shadow -p rwa -k virtus_cred_access
-w /etc/sudoers -p wa -k virtus_priv_esc
-w /etc/cron.d -p wa -k virtus_persistence
-w /etc/systemd/system -p wa -k virtus_persistence
EOF
  augenrules --load >/dev/null 2>&1 || auditctl -R /etc/audit/rules.d/99-virtus-edr.rules >/dev/null 2>&1 || true
  systemctl enable --now auditd >/dev/null 2>&1 || service auditd restart >/dev/null 2>&1 || true
fi

mkdir -p /var/ossec/active-response/bin
curl -skL "https://${SERVER_IP}/virtus-assets/virtus-rtr.sh" -o /var/ossec/active-response/bin/virtus-rtr || true
curl -skL "https://${SERVER_IP}/virtus-assets/virtus-rtr-core.py" -o /var/ossec/active-response/bin/virtus-rtr-core.py || true
curl -skL "https://${SERVER_IP}/virtus-assets/virtus-self-update.sh" -o /var/ossec/active-response/bin/virtus-self-update.sh || true
curl -skL "https://${SERVER_IP}/virtus-assets/virtus-rtr-manifest.json" -o /var/ossec/active-response/bin/virtus-rtr-manifest.json || true
chmod 750 /var/ossec/active-response/bin/virtus-rtr /var/ossec/active-response/bin/virtus-rtr-core.py /var/ossec/active-response/bin/virtus-self-update.sh 2>/dev/null || true
chown root:wazuh /var/ossec/active-response/bin/virtus-rtr /var/ossec/active-response/bin/virtus-rtr-core.py 2>/dev/null || true
if [[ -d /etc/cron.hourly ]]; then
  printf '#!/usr/bin/env bash\n/var/ossec/active-response/bin/virtus-self-update.sh --server %s >/dev/null 2>&1 || true\n' "${SERVER_IP}" > /etc/cron.hourly/virtus-edr-update
  chmod 755 /etc/cron.hourly/virtus-edr-update
fi

systemctl daemon-reload
systemctl enable wazuh-agent >/dev/null 2>&1 || true
systemctl restart wazuh-agent
echo "[OK] Virtus EDR Sensor '${SENSOR_NAME}' is active and streaming auditd command telemetry to ${SERVER_IP}!"
