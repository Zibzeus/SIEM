#!/usr/bin/env bash
# Virtus Enterprise SIEM & Agentic SOC — Automated Deployment Script (Ubuntu/Debian)
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (e.g. sudo ./deploy/install.sh)" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "=== Installing Virtus SIEM from ${REPO_ROOT} ==="

mkdir -p /opt/virtus-siem/templates /opt/virtus-siem/skills /opt/virtus-siem/docs-src \
         /etc/virtus-siem /var/lib/virtus-siem /var/www/virtus-assets /var/www/virtus-docs

# 1. Python dependencies
pip3 install --quiet -r "${REPO_ROOT}/backend/requirements.txt"

# 2. Backend, UI templates, Skills & Assets
cp "${REPO_ROOT}/backend/"*.py /opt/virtus-siem/
cp "${REPO_ROOT}/backend/templates/"*.html /opt/virtus-siem/templates/
cp "${REPO_ROOT}/backend/skills/"*.md /opt/virtus-siem/skills/
cp "${REPO_ROOT}/assets/"* /var/www/virtus-assets/
cp -r "${REPO_ROOT}/docs/"* /opt/virtus-siem/docs-src/

# 3. Initial Config & Env (preserve existing secrets if already present)
if [[ ! -f /etc/virtus-siem/config.json ]]; then
  cp "${REPO_ROOT}/config.example.json" /etc/virtus-siem/config.json
  chmod 640 /etc/virtus-siem/config.json
  echo "[!] Created /etc/virtus-siem/config.json from template — customize API tokens & AI keys."
fi

if [[ ! -f /etc/virtus-siem/virtus.env ]]; then
  cp "${REPO_ROOT}/.env.example" /etc/virtus-siem/virtus.env
  chmod 600 /etc/virtus-siem/virtus.env
  echo "[!] Created /etc/virtus-siem/virtus.env — set VIRTUS_INDEXER_PASS & VIRTUS_ENDPOINT_API_PASS."
fi

# 4. ClickHouse Schema (if ClickHouse HTTP is reachable locally)
if curl -fsS http://127.0.0.1:8123/ping >/dev/null 2>&1; then
  echo "[+] Applying ClickHouse schema..."
  curl -fsS http://127.0.0.1:8123/ --data-binary @"${REPO_ROOT}/clickhouse/schema.sql"
fi

# 5. Build Docs-as-Code static portal if mkdocs is installed
if command -v mkdocs >/dev/null 2>&1; then
  echo "[+] Building MkDocs portal -> /var/www/virtus-docs..."
  mkdocs build --strict -f /opt/virtus-siem/docs-src/mkdocs.yml -d /var/www/virtus-docs
fi

# 6. Detection Rules & Endpoint Shared Policy (if /var/ossec exists)
if [[ -d /var/ossec/etc ]]; then
  cp "${REPO_ROOT}/detection-rules/decoders/"*.xml /var/ossec/etc/decoders/ 2>/dev/null || true
  cp "${REPO_ROOT}/detection-rules/rules/"*.xml /var/ossec/etc/rules/ 2>/dev/null || true
  cp "${REPO_ROOT}/detection-rules/agent.conf" /var/ossec/etc/shared/default/agent.conf 2>/dev/null || true
fi

# 7. Systemd Services & Nginx
cp "${REPO_ROOT}/deploy/systemd/"*.service /etc/systemd/system/
if [[ -d /etc/nginx/sites-available && ! -f /etc/nginx/sites-available/virtus-siem ]]; then
  cp "${REPO_ROOT}/deploy/nginx/virtus-siem" /etc/nginx/sites-available/virtus-siem
  ln -sf /etc/nginx/sites-available/virtus-siem /etc/nginx/sites-enabled/virtus-siem
fi

systemctl daemon-reload
systemctl enable virtus-ch-ingestor virtus-siem-api virtus-scheduler
systemctl restart virtus-ch-ingestor virtus-siem-api virtus-scheduler
if nginx -t >/dev/null 2>&1; then
  systemctl reload nginx
fi

echo "=== Virtus SIEM installation complete! ==="
