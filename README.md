# RastroSOC — Unified 6-in-1 Open-Source Security & Agentic SOC Platform

**RastroSOC** is an open-source, single-console **6-in-1 Unified Security Platform** combining **SIEM**, **EDR & Active Response (RTR)**, **Exposure & Vulnerability Management**, **CNAPP/CWPP (Kubernetes, Serverless & Cloud Identity)**, **Post-Quantum Cryptography (PQC) Readiness & CycloneDX 1.6 CBOM**, and **Agentic SOC Workflows** — built on **ClickHouse OLAP (`~24x` ZSTD compression across 25 tables)** and **Rust (`rastro-ingestor`, `rastro-agent` v1.4.0, `rastro-serverless-ext`)**.

All telemetry, timelines, histograms, correlated stories, provenance reports, and AI context default cleanly to **WIB (`Asia/Jakarta`, UTC+7)**, and unavailable metrics report **`Not recorded`** (zero fabricated or dummy data).

---

## Architecture Overview

```mermaid
flowchart TB
  NDR["ExtraHop Reveal(x) NDR\nCEF / Syslog :5514"] --> ING["rastro-ingestor (Rust)\n:5514 Syslog · :9108 Metrics"]
  RA["rastro-agent v1.4.0 (Linux & Windows)\nRTR · OS/App SBOM · CIS · FIM · PQC CBOM · K8s CWPP"] --> EXP["Exposure, PQC & CWPP Engines\nOSV.dev · CISA KEV · EPSS · FIPS 203/204 · Rules"]
  K8S["Kubernetes Audit + DaemonSet\n& Serverless Ext (Lambda / Cloud Run)"] --> EXP
  CLD["Cloud Identity & Probe\nEntra ID · GWS · CloudTrail · TLS 1.3 ML-KEM / SSH Probe"] --> EXP
  ING --> CH[("ClickHouse OLAP\n25 ZSTD Tables (~24x)")]
  EXP --> CH
  CH --> UI["RastroSOC Console (Cmd+K)\nAgentic SOC · SIEM · EDR/RTR · Exposure · CWPP · PQC"]
  CH --> RTR["Real Time Response (RTR)\nInteractive Shell · SHA-256 Self-Update"]
  SEAMS["Split REST & MCP Seams\nOAuth 2.0 · Static · Rotating Session Auth"] --> AI["L1–L3 Agent Studio & SKILL.md\n/v1/models Discovery · RAG · Web Intel · 29 MCP Tools"]
  CH --> AI
  AI --> HITL{"HITL Approval Gate\nSafe-Stop · RBAC · 2FA · Telegram"}
  SOAR["SOAR Playbooks & Ticketing\nJira · ServiceNow · TheHive"] --> HITL
  RTR <-->|"HTTPS Poll / Callback"| RA
  HITL --> AUD["SHA-256 Hash-Chained Audit Ledger\n& Provenance Reports / .pptx"]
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
- **Log Explorer:** Sub-second ClickHouse Simple Search DSL (`source:ndr`, `sev:critical`, `ip:10.100.31.111`, `mitre:T1071`, `risk:>=70`), collapsible left **Facet Filter Sidebar**, 96px WIB SVG histogram, and **Slide-Over Forensic Drawer**.
- **Tuning & Rules (`Tuning & Rules`):** Interactive 5-stage collapsible **Attack Mindmap** (starts collapsed at root sensors with `+N` branch expansion, mouse-wheel zoom & pan), WIB Incident Stories, cross-source Correlation & Retrospection rules, RBA Entity Leaderboard, and **Sigma YAML 30d Dry-Run**.
- **NDR, MITRE ATT&CK & IOCs:** ExtraHop Reveal(x) CEF telemetry, 14-tactic MITRE ATT&CK heatmap, and STIX/MISP IOC watchlist sweeps.

### 3. EDR & Active Response (`EDR & RTR`)
- **Unified Rust Sensor (`rastro-agent` v1.4.0, Linux & Windows, ~8 MB RSS):** Executed commands & kernel syscalls (`auditd` / Sysmon64 + EventID `4688`/`4104`), **13 Behavioral IOAs**, Native FIM & Persistence Watcher, hosted one-liner installers, and SHA-256 OTA Self-Update.
- **Real Time Response (RTR):** Interactive remote console (`sysinfo`, `ps`, `netstat`, `ifconfig`, `hotfixes`, `fim`, `history`, `ioa`, `ls`, `cat`, `kill`, `run`, `runscript`, `blockip`, `isolate`) with Policy Gate protection.

### 4. Exposure, CWPP & Posture / PQC (CBOM)
- **Exposure & Vulnerability Management:** OS packages + App SBOM-Lite (`npm`/`PyPI`/`Packagist`/`Go`), CISA KEV + FIRST EPSS prioritization, CIS hardening benchmarks, RFC1918 defensive TCP/TLS/HTTP probe, Nuclei/Trivy/SARIF import, and **Exposure Drift (`EXP-DRIFT`)**.
- **Hybrid CNAPP / CWPP:** Kubernetes `rastro-agent` DaemonSet (`deploy/kubernetes/rastro-agent-daemonset.yaml`), `kube-apiserver` Audit Webhook (`K8S-001`–`007`), **Serverless Extension (`rastro-serverless-ext`)** for AWS Lambda/Cloud Run (`SLS-001`–`005`), and read-only Entra ID / Google Workspace / AWS CloudTrail pollers.
- **Posture & PQC Audit (CBOM):** Raw TLS 1.3 ML-KEM hybrid probe (`X25519MLKEM768`) & SSH KEXINIT probe (`mlkem768x25519-sha256`), host Crypto BOM, NIST FIPS 203/204/205 & CNSA 2.0 readiness scoring, **CycloneDX 1.6 CBOM** export, plus on-demand **Certificates**, **Cyber Hygiene**, and **Telemetry Coverage** sub-tabs.

### 5. Platform, Integrations & Governance
- **Split Integrations & Dynamic Auth (`Integrations & Seams` & `Settings`):** Separate REST API & MCP connector forms supporting **OAuth 2.0**, **Static Token / Custom Headers**, and **Rotating Session Tokens** (auto-refresh & retry on `401`).
- **Dynamic AI Model Discovery:** Automatic `/v1/models` and Ollama `/api/tags` discovery powering Settings and L1–L3 Agent dropdowns.
- **Governance & Compliance Matrix:** **11 Compliance Frameworks (63 live controls)** (ISO 27001, NIST CSF 2.0, CIS v8, SOC 2, PCI-DSS, NIST 800-53, HIPAA, GDPR/NIS2, UU PDP, OJK POJK 11, NIST PQC/CNSA 2.0), MSSP multi-tenant RBAC + Native Auth & TOTP 2FA, FinOps USD budget circuit breaker, YAML SOAR playbooks + Jira/ServiceNow/TheHive ticketing, and **SHA-256 Hash-Chained Audit Ledger**.
- **Built-In Docs-as-Code Portal (MkDocs Material):** Served live at `/rastro-docs/`.

---

## Repository Structure

```text
.
├── backend/                  # Flask API, Agentic Workflows, Reporting/PPTX, PQC, Exposure, CWPP, SOAR & Auth
│   ├── skills/               # Built-in SOC SKILL.md SOP playbooks
│   └── templates/            # Carbon/Blueprint Console (Cmd+K) & Login UI
├── rust/                     # Native high-performance Rust components
│   ├── rastro-ingestor/      # Ultra-low-memory Syslog :5514 ingestor & :9108 metrics exporter
│   ├── rastro-agent/         # Unified Sensor v1.4.0 (RTR, FIM, Exposure/SBOM, PQC CBOM, CWPP)
│   └── rastro-serverless-ext/# Serverless CWPP Extension (AWS Lambda Telemetry API & Cloud Run Sidecar)
├── assets/                   # UI CSS/JS, branding icons & Windows/Linux/macOS bootstrap installers
├── clickhouse/               # Full ClickHouse OLAP schema DDL (25 ZSTD tables) & rastrosoc-perf.xml
├── detection-rules/          # Endpoint agent.conf policy, CEF/ExtraHop decoders & IOA/Correlation rules
├── deploy/                   # install.sh, kubernetes/, serverless/, nginx/ & systemd/
├── docs/                     # Docs-as-Code Markdown guides + mkdocs.yml
├── config.example.json       # Sanitized platform configuration template
├── .env.example              # Environment variables template for service credentials
└── .github/workflows/        # CI workflow validating MkDocs documentation build
```

---

## Quick Deployment (Ubuntu / Debian)

1. Ensure prerequisites are running on the SIEM host: **ClickHouse Server (`8123`)**, **Nginx**, **Python 3.10+**, and **Rust toolchain** (or prebuilt `/var/www/rastro-assets` binaries).
2. Clone this repository and run the installer:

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
sudo systemctl restart rastrosoc-api rastro-ch-ingestor rastro-scheduler
```

4. Access the console at **`https://<YOUR-SERVER-IP>/rastro/`** and documentation at **`https://<YOUR-SERVER-IP>/rastro-docs/`**.

---

## Docs-as-Code Local Build

```bash
pip install mkdocs-material
mkdocs serve -f docs/mkdocs.yml
# Or build static output:
mkdocs build --strict -f docs/mkdocs.yml -d site
```

---

## License

Licensed under the [MIT License](LICENSE).
