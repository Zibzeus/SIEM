#!/usr/bin/env bash
# Rastro Enterprise SIEM & Agentic SOC — Automated Deployment Script (Ubuntu/Debian)
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (e.g. sudo ./deploy/install.sh)" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "=== Installing RastroSOC from ${REPO_ROOT} ==="

mkdir -p /opt/rastrosoc/templates/partials /opt/rastrosoc/api/routers /opt/rastrosoc/skills \
         /opt/rastrosoc/docs-src /opt/rastrosoc/clickhouse/migrations /opt/rastrosoc/bin \
         /etc/rastrosoc /var/lib/rastrosoc/nats-jetstream /var/www/rastro-assets /var/www/rastro-docs

# 1. Python venv & pinned dependencies
if [[ ! -x /opt/rastrosoc/.venv/bin/pip ]]; then
  python3 -m venv /opt/rastrosoc/.venv
fi
/opt/rastrosoc/.venv/bin/pip install --quiet -r "${REPO_ROOT}/backend/requirements.txt"

# 2. Backend, UI templates/partials, Skills & Assets
cp "${REPO_ROOT}/backend/"*.py /opt/rastrosoc/
cp -r "${REPO_ROOT}/backend/api/"* /opt/rastrosoc/api/
cp -r "${REPO_ROOT}/backend/templates/"* /opt/rastrosoc/templates/
cp "${REPO_ROOT}/backend/skills/"*.md /opt/rastrosoc/skills/
find "${REPO_ROOT}/assets" -maxdepth 1 -type f -exec cp -f {} /var/www/rastro-assets/ \;
cp -r "${REPO_ROOT}/docs/"* /opt/rastrosoc/docs-src/
cp "${REPO_ROOT}/clickhouse/migrate.py" /opt/rastrosoc/clickhouse/
cp "${REPO_ROOT}/clickhouse/migrations/"*.sql /opt/rastrosoc/clickhouse/migrations/
cp "${REPO_ROOT}/deploy/nats/nats-server.conf" /etc/rastrosoc/nats-server.conf

# 3. Initial Config & Env (preserve existing secrets if already present)
if [[ ! -f /etc/rastrosoc/config.json ]]; then
  cp "${REPO_ROOT}/config.example.json" /etc/rastrosoc/config.json
  chmod 640 /etc/rastrosoc/config.json
  echo "[!] Created /etc/rastrosoc/config.json from template — customize API tokens & AI keys."
fi

if [[ ! -f /etc/rastrosoc/rastro.env ]]; then
  cp "${REPO_ROOT}/.env.example" /etc/rastrosoc/rastro.env
  chmod 600 /etc/rastrosoc/rastro.env
  echo "[!] Created /etc/rastrosoc/rastro.env — set RASTRO_INDEXER_PASS & RASTRO_ENDPOINT_API_PASS."
fi

# 4. Versioned ClickHouse Schema Migrations (if ClickHouse HTTP is reachable locally)
if curl -fsS http://127.0.0.1:8123/ping >/dev/null 2>&1; then
  echo "[+] Running versioned ClickHouse migrations..."
  /opt/rastrosoc/.venv/bin/python3 /opt/rastrosoc/clickhouse/migrate.py
fi

# 5. Build Docs-as-Code static portal if mkdocs is installed
if command -v mkdocs >/dev/null 2>&1; then
  echo "[+] Building MkDocs portal -> /var/www/rastro-docs..."
  mkdocs build --strict -f /opt/rastrosoc/docs-src/mkdocs.yml -d /var/www/rastro-docs
fi

# 6. Detection Rules & Endpoint Shared Policy (if /var/ossec exists)
if [[ -d /var/ossec/etc ]]; then
  cp "${REPO_ROOT}/detection-rules/decoders/"*.xml /var/ossec/etc/decoders/ 2>/dev/null || true
  cp "${REPO_ROOT}/detection-rules/rules/"*.xml /var/ossec/etc/rules/ 2>/dev/null || true
  cp "${REPO_ROOT}/detection-rules/zz-rastro_ioa_rules.xml" /var/ossec/etc/rules/ 2>/dev/null || true
  cp "${REPO_ROOT}/detection-rules/agent.conf" /var/ossec/etc/shared/default/agent.conf 2>/dev/null || true
fi

# 7. Systemd Services & Nginx
cp "${REPO_ROOT}/deploy/systemd/"*.service /etc/systemd/system/
if [[ -d /etc/nginx/sites-available && ! -f /etc/nginx/sites-available/rastrosoc ]]; then
  cp "${REPO_ROOT}/deploy/nginx/rastrosoc" /etc/nginx/sites-available/rastrosoc
  ln -sf /etc/nginx/sites-available/rastrosoc /etc/nginx/sites-enabled/rastrosoc
fi

systemctl daemon-reload
systemctl enable nats-server rastro-ch-ingestor rastrosoc-api rastro-worker rastro-scheduler
systemctl restart nats-server rastro-ch-ingestor rastrosoc-api rastro-worker rastro-scheduler
if nginx -t >/dev/null 2>&1; then
  systemctl reload nginx
fi

echo "=== RastroSOC installation complete! ==="
