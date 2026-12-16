#!/usr/bin/env bash
# Virtus EDR Sensor Installer for macOS (Apple Silicon arm64 & Intel x86_64)
set -euo pipefail

SERVER_IP="10.100.31.111"
SENSOR_NAME="$(scutil --get ComputerName 2>/dev/null || hostname -s)"
GROUP="default"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER_IP="$2"; shift 2 ;;
    --name) SENSOR_NAME="$2"; shift 2 ;;
    --group) GROUP="$2"; shift 2 ;;
    *) shift ;;
  esac
done

ARCH="$(uname -m)"
if [[ "$ARCH" == "arm64" ]]; then
  PKG_URL="https://packages.wazuh.com/4.x/macos/wazuh-agent-4.14.10-1.arm64.pkg"
else
  PKG_URL="https://packages.wazuh.com/4.x/macos/wazuh-agent-4.14.10-1.intel64.pkg"
fi

echo "=== Virtus EDR macOS Sensor Deployment ==="
echo "WAZUH_MANAGER='${SERVER_IP}' WAZUH_AGENT_NAME='${SENSOR_NAME}' WAZUH_AGENT_GROUP='${GROUP}'" > /tmp/wazuh_envs
curl -fsSL "$PKG_URL" -o /tmp/virtus-edr-sensor.pkg
installer -pkg /tmp/virtus-edr-sensor.pkg -target /
rm -f /tmp/virtus-edr-sensor.pkg /tmp/wazuh_envs
/Library/Ossec/bin/wazuh-control start
echo "[OK] Virtus EDR macOS Sensor '${SENSOR_NAME}' active -> ${SERVER_IP}"
