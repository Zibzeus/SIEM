# RastroSOC — Unified 6-in-1 Open-Source Security & Agentic SOC Platform

**RastroSOC** is an open-source, single-console **6-in-1 Unified Security Platform** combining **SIEM**, **EDR & Active Response (RTR)**, **Exposure & Vulnerability Management**, **CNAPP/CWPP (Kubernetes, Serverless & Cloud Identity)**, **Post-Quantum Cryptography (PQC) Readiness & CycloneDX 1.6 CBOM**, and **Agentic SOC Workflows** — powered by **NATS JetStream** durable telemetry/job buffering, **ClickHouse OLAP (`29` versioned ZSTD tables, `~24x` compression)**, modular Flask + Pydantic v2 API routers (`backend/api/routers/`), and **Rust (`rastro-ingestor` v2.0.0, `rastro-agent` v1.4.0, `rastro-serverless-ext`)**.

All telemetry, timelines, histograms, correlated stories, provenance reports, and AI context default cleanly to **WIB (`Asia/Jakarta`, UTC+7)**, and unavailable metrics report **`Not recorded`** (zero fabricated or dummy data).

---

## Architecture Overview

```mermaid
flowchart TB
  NDR["ExtraHop Reveal(x) NDR<br/>CEF / Syslog :5514"] --> ING_P["rastro-ingestor v2.0.0 (Producer)<br/>:5514 Syslog · alerts.json Tailer"]
  RA["rastro-agent v1.4.0 (Linux & Windows)<br/>RTR (Ed25519/4-Eyes) · SBOM · CIS · FIM · PQC · CWPP"] --> ING_API["API Ingest & Async Router<br/>(/agent/events · /ingest/* · ?async=1)"]
  K8S["Kubernetes Audit + DaemonSet<br/>& Serverless Ext (Lambda / Cloud Run)"] --> ING_API
  CLD["Cloud Identity & Probe<br/>Entra ID · GWS · CloudTrail · TLS 1.3 ML-KEM / SSH Probe"] --> EXP["Exposure, PQC & CWPP Engines<br/>OSV.dev · CISA KEV · EPSS · FIPS 203/204"]

  ING_P -->|"JetStream PubAck"| NATS[("NATS JetStream (:4222 / :8222)<br/>RASTRO_TELEMETRY · RASTRO_JOBS · RASTRO_DLQ")]
  ING_API -->|"nats_or_ch_insert · publish_job"| NATS
  NATS -->|"Batch Pull (500) + Backoff / DLQ"| ING_C["rastro-ingestor v2.0.0 (Consumer)<br/>:9108/metrics Backpressure"]
  NATS -->|"RASTRO_JOBS Pull"| WRK["rastro-worker.service<br/>Async Exposure · PQC · Reports · RAG"]
  ING_C --> CH[("ClickHouse OLAP<br/>29 Versioned ZSTD Tables (~24x)")]
  EXP --> CH
  WRK --> CH

  CH --> UI["RastroSOC Console (Cmd+K)<br/>Agentic SOC · SIEM · EDR/RTR · Exposure · CWPP · PQC"]
  CH --> RTR["Real Time Response (RTR)<br/>4-Eyes Approval · Ed25519 OTA Update"]
  SEAMS["Split REST & MCP Seams<br/>OAuth 2.0 · Static · Rotating Session Auth"] --> AI["L1–L3 Agent Studio & SKILL.md<br/>/v1/models Discovery · RAG · Web Intel · 29 MCP Tools"]
  CH --> AI
  AI --> HITL{"HITL Approval Gate<br/>Safe-Stop · RBAC · 2FA · Telegram"}
  SOAR["SOAR Playbooks & Ticketing<br/>Jira · ServiceNow · TheHive"] --> HITL
  RTR <-->|"HTTPS Poll / Callback"| RA
  HITL --> AUD["SHA-256 Hash-Chained Audit Ledger<br/>& Provenance Reports / .pptx"]
```

---

## What RastroSOC Can Do & How To Use Each Feature

### 1. Agentic SOC (Workflows, Triage, Investigations & Briefings)
- **Mission Control (`Agentic SOC → Mission Control`):** Displays **Waiting for You** (HITL approvals), **Running Cases**, **Recommended by Triage**, **Recent Verdicts**, **Runs That Stopped With an Error**, plus a right-hand health rail (`Agents`, `Connections`, `Estate`, `Today WIB` AI spend & median time to verdict).
- **Human-First Triage (`Agentic SOC → Triage`):** Switch between **Grouped by Device** (highlighting *What is new* against the 7d–24h baseline + 7-stage **Kill Chain** progress bar across 5 buckets: `Recommended`, `Needs a look`, `Watching`, `Not a concern`, `Investigating`) and **Single Detections Ranked Queue**. Escalate to a case with **Investigate**, monitor with **Watch**, or snooze for **30 days**. Nothing starts automatically without human action.
- **3-Column Investigations (`Agentic SOC → Investigations`):** Structured forensic workspace with a lifecycle stepper (`1. Planned → 2. Investigating → 3. Verdict`), `L / E / N / P` source badges, **Brief** (Verdict + Confidence % + supporting/contradicting counts, **Next Steps** wired to HITL, **Measured Telemetry**, **Hypotheses & Falsification Criteria**, **Claim-by-Claim Verification**, **Method Steps**), middle **Agents on This Case** (`Ran` / `Didn't run`) + **`Would Settle It`** missing-evidence callout, and collapsible **Transcript** for ClickHouse-grounded follow-up Q&A.
- **Hunt & Bounded Deep Hunt (`Agentic SOC → Hunt & Deep Hunt`):** Every check runs **on demand** with an explicit **"What this checks & What it cannot see"** disclosure. Run 5 standard hunts (`Indicators`, `Attack Map`, `Shadow AI`, `New & Rare Connections`, `Top 10 Rules`), multi-round **Deep Hunts** with configurable `Max Rounds` & `$ Budget Cap`, or 3-step **Metric Comparisons**.
- **Zoomable Context Graph (`Agentic SOC → Context Graph`):** Estate-wide multi-ring graph (`Device / Workload`, `IP Address`, `User / Domain`, `Critical`, `Path Highlight`) with **mouse-wheel zoom**, **drag pan**, `- / + / Fit / Reset` controls, **Graph | Table** toggle, and **Shortest Hop Path Analysis**.
- **Playbooks & Custom Agents (`Agentic SOC → Playbooks & Agents`):** L1–L3 specialist orchestration, `SKILL.md` SOPs, per-agent tool/seam allowlists, **RAG Knowledge Base** document ingestion, and optional **Live Internet Intel** fallback.
- **Reports, Slides (`.pptx`) & Replay (`Agentic SOC → Reports / Slides / Replay`):**
  - Freeze immutable **Provenance-Verified Reports** stamped with dual SHA-256 checksums (`source_checksum` & `document_checksum`) that detect post-publication case drift, or generate 1d–90d Unified HTML/PDF/JSON exports.
  - Build 4-slide **Executive PowerPoint Decks (`.pptx`)** from one or multiple cases complete with expandable **Speaker Notes** and honest `Not recorded` business-metric markers.
  - Audit chronological WIB tool calls, policy decisions, and RTR commands in **Replay**.

### 2. SIEM & Threat Intel
- **Zero-Loss NATS + Rust Ingestion (`rastro-ingestor` v2.0.0):** Syslog (`5514/TCP+UDP`), `alerts.json` tailer, and API ingest endpoints publish durably into **NATS JetStream** (`RASTRO_TELEMETRY`) with `PubAck`; batches of up to 500 rows flush to ClickHouse with exponential-backoff `-NAK` retries on transient DB restarts and automatic **Dead-Letter Queue (`RASTRO_DLQ`)** quarantine for malformed payloads, while exposing `:9108/metrics` backpressure telemetry.
- **Log Explorer:** Sub-second ClickHouse Simple Search DSL (`source:ndr`, `sev:critical`, `ip:10.100.31.111`, `mitre:T1071`, `risk:>=70`), collapsible left **Facet Filter Sidebar**, 96px WIB SVG histogram, and **Slide-Over Forensic Drawer**.
- **Tuning & Rules (`Tuning & Rules`):** Interactive 5-stage collapsible **Attack Mindmap** (starts collapsed at root sensors with `+N` branch expansion, mouse-wheel zoom & pan), WIB Incident Stories, cross-source Correlation & Retrospection rules, RBA Entity Leaderboard, and **Sigma YAML 30d Dry-Run**.
- **NDR, MITRE ATT&CK & IOCs:** ExtraHop Reveal(x) CEF telemetry, 14-tactic MITRE ATT&CK heatmap, and STIX/MISP IOC watchlist sweeps.

### 3. EDR & Active Response (`EDR & RTR`)
- **Unified Rust Sensor (`rastro-agent` v1.4.0, Linux & Windows, ~8 MB RSS):** Modular workspace crate (`config/`, `collectors/`, `rtr/`, `updater/`, `transport/`) capturing executed commands & kernel syscalls (`auditd` / Sysmon64 + EventID `4688`/`4104`), **13 Behavioral IOAs**, Native FIM & Persistence Watcher, hosted one-liner installers, and **Ed25519 signature + SHA-256** verified OTA Self-Update.
- **Real Time Response (RTR):** Interactive remote console (`sysinfo`, `ps`, `netstat`, `ifconfig`, `hotfixes`, `fim`, `history`, `ioa`, `ls`, `cat`, `kill`, `run`, `runscript`, `blockip`, `isolate`) protected by strict command allowlisting, argument sanitization, Policy Gate, immutable audit logging, and **Four-Eyes (two-person) approval** (`/rastro-api/rtr/approvals`) for destructive actions.

### 4. Exposure, CWPP & Posture / PQC (CBOM)
- **Exposure & Vulnerability Management:** OS packages + App SBOM-Lite (`npm`/`PyPI`/`Packagist`/`Go`), CISA KEV + FIRST EPSS prioritization, CIS hardening benchmarks, RFC1918 defensive TCP/TLS/HTTP probe, Nuclei/Trivy/SARIF import, and **Exposure Drift (`EXP-DRIFT`)**. Supports optional `?async=1` / `{"async": true}` (`HTTP 202`) execution via `rastro-worker`.
- **Hybrid CNAPP / CWPP:** Kubernetes `rastro-agent` DaemonSet (`deploy/kubernetes/rastro-agent-daemonset.yaml`), `kube-apiserver` Audit Webhook (`K8S-001`–`007`), **Serverless Extension (`rastro-serverless-ext`)** for AWS Lambda/Cloud Run (`SLS-001`–`005`), and read-only Entra ID / Google Workspace / AWS CloudTrail pollers wired into NATS JetStream (`nats_or_ch_insert`).
- **Posture & PQC Audit (CBOM):** Raw TLS 1.3 ML-KEM hybrid probe (`X25519MLKEM768`) & SSH KEXINIT probe (`mlkem768x25519-sha256`), host Crypto BOM, NIST FIPS 203/204/205 & CNSA 2.0 readiness scoring, **CycloneDX 1.6 CBOM** export, plus on-demand **Certificates**, **Cyber Hygiene**, and **Telemetry Coverage** sub-tabs.

### 5. Platform, Ingestion, Background Workers & Governance
- **Async Background Worker (`rastro-worker.service`):** Decouples heavy scans, reports, and RAG ingestion onto NATS JetStream (`RASTRO_JOBS`, pull consumer `rastro_worker`, DLQ `rastro.dlq.jobs`) with job status polling via `/rastro-api/jobs` and `/rastro-api/jobs/<job_id>`.
- **ClickHouse Versioned Migrations (`clickhouse/migrate.py`):** Numbered idempotent SQL migrations (`0001_init.sql`–`0004_async_jobs_and_optimizations.sql`) tracking applied state in `rastrosoc.schema_migrations` with ZSTD codecs, skip indexes, and `ttl_only_drop_parts = 1`.
- **Modular Backend & CI:** Domain Blueprint routers under `backend/api/routers/` with Pydantic v2 validation (`HTTP 422`), `pyproject.toml`, and GitHub Actions CI (`.github/workflows/ci.yml`: `ruff`, `pytest`, `bandit`, `cargo clippy`, `cargo test`).
- **Split Integrations & Dynamic Auth (`Integrations & Seams` & `Settings`):** Separate REST API & MCP connector forms supporting **OAuth 2.0**, **Static Token / Custom Headers**, and **Rotating Session Tokens** (auto-refresh & retry on `401`), plus dynamic `/v1/models` and Ollama `/api/tags` discovery.
- **Governance & Compliance Matrix:** **11 Compliance Frameworks (63 live controls)** (ISO 27001, NIST CSF 2.0, CIS v8, SOC 2, PCI-DSS, NIST 800-53, HIPAA, GDPR/NIS2, UU PDP, OJK POJK 11, NIST PQC/CNSA 2.0), MSSP multi-tenant RBAC + Native Auth & TOTP 2FA, FinOps USD budget circuit breaker, YAML SOAR playbooks + Jira/ServiceNow/TheHive ticketing, and **SHA-256 Hash-Chained Audit Ledger**.
- **Built-In Docs-as-Code Portal (MkDocs Material):** Served live at `/rastro-docs/`.

---

## Repository Structure

```text
.
├── backend/
│   ├── app.py                # Slim Flask application factory & WSGI entry point
│   ├── api/                  # Domain Blueprints (auth, siem, edr_rtr, exposure, pqc, compliance, agents_mcp, cases, jobs) + Pydantic schemas
│   ├── nats_bus.py           # Pure-Python NATS JetStream client & async_jobs ledger
│   ├── worker_daemon.py      # NATS JetStream background worker daemon (rastro-worker)
│   ├── skills/               # Built-in SOC SKILL.md SOP playbooks
│   └── templates/            # Carbon/Blueprint Console (Cmd+K) & Login UI
├── rust/                     # Unified Cargo Workspace (rust/Cargo.toml)
│   ├── rastro-ingestor/      # Rust v2.0.0 NATS JetStream + ClickHouse ingestor (:5514, :9108/metrics)
│   ├── rastro-agent/         # Unified Sensor v1.4.0 (config, collectors, rtr, updater, transport)
│   └── rastro-serverless-ext/# Serverless CWPP Extension (AWS Lambda Telemetry API & Cloud Run Sidecar)
├── clickhouse/
│   ├── migrations/           # Numbered idempotent SQL migrations (0001..0004)
│   ├── migrate.py            # Automated ClickHouse schema migration runner
│   ├── schema.sql            # Full reference ClickHouse DDL snapshot
│   └── rastrosoc-perf.xml    # Server memory/ZSTD performance tuning
├── detection-rules/          # Endpoint agent.conf policy, CEF/ExtraHop decoders & canonical IOA/Correlation rules
├── assets/                   # UI CSS/JS, branding icons, Ed25519/SHA-256 signed update & RTR scripts
├── deploy/                   # install.sh, nats/, kubernetes/, serverless/, nginx/ & systemd/
├── docs/                     # Docs-as-Code Markdown guides + mkdocs.yml
├── tests/                    # Automated Pytest suite (auth, RTR 4-eyes, Ed25519, NATS/jobs, migrations, route parity)
├── pyproject.toml            # Python project dependencies, Ruff, Bandit & Pytest configuration
└── .github/workflows/ci.yml  # Security & Quality CI (ruff, pytest, bandit, cargo clippy, cargo test)
```

---

## Quick Deployment (Ubuntu / Debian)

1. Ensure prerequisites are running on the SIEM host: **ClickHouse Server (`8123`)**, **Nginx**, **Python 3.10+**, **NATS Server (`4222`/`8222`, JetStream enabled)**, and **Rust toolchain** (or prebuilt `/opt/rastrosoc/bin/rastro-ingestor`).
2. Clone this repository and run the installer (which applies `clickhouse/migrate.py` and installs all systemd units including `nats-server` and `rastro-worker`):

```bash
git clone https://github.com/Zibzeus/SIEM.git
cd SIEM
chmod +x deploy/install.sh
sudo ./deploy/install.sh
```

3. Configure your credentials (never committed to Git):

```bash
sudo nano /etc/rastrosoc/rastro.env
sudo nano /etc/rastrosoc/config.json
sudo /opt/rastrosoc/.venv/bin/python3 /opt/rastrosoc/clickhouse/migrate.py
sudo systemctl restart nats-server rastro-ch-ingestor rastrosoc-api rastro-worker rastro-scheduler
```

4. Access the console at **`https://<YOUR-SERVER-IP>/rastro/`** and documentation at **`https://<YOUR-SERVER-IP>/rastro-docs/`**.

---

## Testing & Local Verification

```bash
# Python lint, SAST, and automated test suite
ruff check backend/ clickhouse/ tests/
bandit -r backend/ clickhouse/ -ll -c pyproject.toml
pytest -v

# Rust workspace lint & unit tests
cargo clippy --workspace --all-targets --manifest-path rust/Cargo.toml -- -D warnings
cargo test --workspace --manifest-path rust/Cargo.toml
```

---

## Docs-as-Code Local Build

```bash
pip install mkdocs-material
mkdocs serve -f docs/mkdocs.yml
# Or build static output strictly:
mkdocs build --strict -f docs/mkdocs.yml -d /tmp/rastro-docs-site
```

---

## License

Licensed under the [MIT License](LICENSE).
