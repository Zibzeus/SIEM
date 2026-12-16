# RastroSOC — Personal Open-Source Agentic SOC & SIEM

**RastroSOC** is a personal open-source **Agentic SOC** platform built around **ClickHouse SIEM**, **Unified Rust Sensor (`rastro-agent` v1.3.0)**, **Exposure & Vulnerability Management + Drift Alerting**, **SOAR Playbooks & Ticketing**, **Kubernetes/Serverless/Cloud Identity Telemetry**, **Real Time Response (RTR)**, **24 MCP AI tools**, **Human-in-the-Loop (HITL) governance**, and **MITRE ATT&CK correlation**.

All timestamps across dashboards, histograms, correlation stories, exported reports, and AI context default cleanly to **WIB (`Asia/Jakarta`, UTC+7)**.

---

## Architecture Overview

```mermaid
flowchart TB
  NDR["ExtraHop Reveal(x) NDR\nCEF / Syslog :514"] --> CORR["Correlation & Kernel IOA Engine\n101060-101068 · 102000-102015"]
  WIN["Windows Sensors\nSysmon · 4688 · PS 4104"] --> CORR
  LIN["Linux Sensors (auditd)\nexecve · ptrace · setuid · init_module"] --> CORR
  CORR --> ING["ClickHouse Ingestor\nIP/MAC · Kernel Cols"]
  ING --> CH[("ClickHouse OLAP\n14 Tables")]
  CH --> UI["RastroSOC Command Center\nSearch · Threat Graph · Kernel Deep-Dive"]
  CH --> RTR["Real Time Response (RTR)\nInteractive Shell · Cloud Scripts"]
  SEAMS["Pull Seam Registry\nNDR · EDR · Identity · CDR · TI"] --> AI["AI Agent Studio & SKILL.md\nFinOps Guard · 19 MCP Tools"]
  CH --> AI
  AI --> HITL{"HITL Approval Gate\nSafe-Stop · RBAC · Telegram"}
  RTR --> HITL
  RTR -->|"!rastro-rtr Callback"| WIN
  RTR -->|"!rastro-rtr Callback"| LIN
  HITL --> CONN["Firewall / EDR Connectors\nFortiGate · Palo Alto · MikroTik"]
```

---

## Core Capabilities

- **ClickHouse Fast Search & Stacked SVG Histogram (WIB):** Millisecond Simple Search (`source:ndr`, `source:10.100.31.101`, `sev:critical`, `risk:>=70`, `mitre:T1071`, free text) with zero-filled contiguous WIB severity timeline charts.
- **ExtraHop Reveal(x) NDR & Syslog CEF Integration:** Custom CEF/ODS decoders and correlation rules separating Source Sensor IP, Network Src/Dst IP & MAC addresses, and Risk Scores.
- **Rastro EDR Fleet, One-Click Installers, Kernel Capture & Real Time Response (RTR):**
  - Hosted bootstrap scripts for **Windows** (`install-rastro-edr.ps1` + Sysmon64 + EventID `4688` CommandLine + PowerShell `4104` + `rastro-rtr`), **Linux** (`install-rastro-edr.sh` + `auditd` `execve`/`ptrace`/`setuid`/`init_module` + `rastro-rtr`), and **macOS**.
  - **Per-Sensor Kernel & Command Deep-Dive + Falcon Process Execution Tree** (`proc_cmd`, `kernel_syscall`, `kernel_ppid`, `kernel_uid`, `kernel_cwd`, `kernel_exe`) with a **Slide-Over Forensic Inspector Drawer**.
  - **Rastro RTR (CrowdStrike Falcon-style Real Time Response):** Interactive browser command console (`sysinfo`, `ps`, `netstat`, `ifconfig`, `hotfixes`, `fim`, `history`, `ioa`, `ls`, `cat`, `kill`, `run`, `runscript`, `blockip`, `isolate`) backed by Cloud Scripts, RBAC guardrails & ClickHouse audit persistence.
  - **13 Behavioral IOA (Indicators of Attack) Signatures** (`IOA-001`–`IOA-013`, including kernel `ptrace`/`init_module`/`setuid`).
- **Real-Time & Retrospection Correlation Engine + Interactive Falcon Threat Graph:**
  - Streaming correlation rules (`101060–101068`, `102000–102015`) + ClickHouse historical retrospection connecting cross-source **NDR + Endpoint** stories.
  - **CrowdStrike Falcon-style 5-Stage Interactive Threat Graph** (`Sensor → Parent → Process/Kernel → IOA/Target IP → MITRE`), **Entity Risk-Based Alerting (RBA)** leaderboard, and **Sigma YAML Importer + 30d Historical Dry-Run**.
- **Retroactive IOC Sweep & Pull-Based Seam Registry:**
  - Import IOCs in plain text, CSV, **STIX 2.1**, or **MISP JSON** and sweep 30d/90d ClickHouse history.
  - On-demand contextual pull across **NDR, EDR, Identity, CDR, NGFW, and Threat Intel (VT / AbuseIPDB / OTX)**.
- **Incident Case Management, SLA & Branded HTML/Print-PDF Reports:**
  - Full case lifecycle (`OPEN` → `INVESTIGATING` → `CONTAINED` → `RESOLVED`), automatic **MTTA / MTTR SLA**, and standalone printable HTML reports with embedded logo and SVG graphs.
- **Unified Exposure & Vulnerability Management (Agent + Defensive Network Probe):**
  - **1-Sensor Agent Collection (`rastro-agent` v1.3.0, Linux & Windows + SHA-256 Self-Update + Native FIM):** Software/OS package & hotfix inventory (`dpkg`/`rpm`/Registry Uninstall+KB), App SBOM-Lite (`npm`/`PyPI`/`Packagist`/`Go`), listening open ports, CIS Host Hardening checks matched against **OSV.dev + CISA KEV + FIRST EPSS**, plus Native FIM/Persistence Watcher & automated **Exposure Drift Alerting**.
  - **Defensive Agentless Network/TLS/HTTP Probe & Importer:** RFC1918-scoped port/banner discovery, X.509/TLS inspection, HTTP security header audit, Passive Banner-to-CVE matching, and Nuclei JSONL / Trivy JSON / SARIF importer with HITL RTR remediation queuing.
- **SOAR Playbooks, Ticketing & Cloud / Kubernetes / Serverless Connectors:**
  - YAML/UI SOAR playbooks (`open_case`, `rtr_triage_readonly`, `notify_channels`, `create_ticket` for Jira/ServiceNow/TheHive/Webhook, `queue_hitl_containment`).
  - Kubernetes API Audit webhook (`K8S-001`–`K8S-007`) + node DaemonSet (`deploy/kubernetes/`), Serverless telemetry ingestion (`SLS-001`–`SLS-005` AWS Lambda/GCP Functions/Cloudflare Workers), and Cloud Identity push/poller (Entra ID, Google Workspace, AWS CloudTrail).
- **SKILL.md Studio, Custom AI Agent Studio & 24-Tool MCP Server:**
  - Create/upload `SKILL.md` SOP playbooks, build custom AI SOC Agents bound to specific skills & read-only tools, and expose **24 read-only MCP tools** via `/rastro-mcp` for Claude Desktop, Gemini CLI, or Codex.
- **Per-Company MSSP Governance, HITL, FinOps & Immutable Audit:**
  - Independent Policy & Compliance profiles per company/tenant (**ISO 27001:2022**, **NIST CSF 2.0**, **UU PDP 27/2022 & BSSN**, **OJK POJK 11/2022**, **PCI-DSS 4.0**, **SOC 2 Type II**, **HIPAA**) with 1-click industry presets & custom controls.
  - Tier-2 **Human-in-the-Loop (HITL)** approval gate, live firewall/EDR connectors (`FortiGate`, `Palo Alto`, `MikroTik`, `Webhook`), Telegram inline approvals, AI FinOps token circuit breaker, and **SHA-256 hash-chained audit ledger**.
- **Built-In Docs-as-Code Portal (MkDocs Material):** Served directly inside the app at `/rastro-docs/`.

---

## Repository Structure

```text
.
├── backend/                # Flask API, AI Agent Studio, EDR/IOA, Reports, Scheduler & UI templates
│   ├── skills/             # Built-in SOC SKILL.md SOP playbooks
│   └── templates/          # Console & Login HTML UI
├── assets/                 # Branding images & Windows/Linux/macOS EDR bootstrap installers
├── clickhouse/             # Full ClickHouse OLAP schema DDL (12 tables)
├── detection-rules/        # Endpoint agent.conf policy, CEF/ExtraHop decoders & IOA/Correlation rules
├── deploy/                 # install.sh, systemd unit files & Nginx reverse proxy template
├── docs/                   # Docs-as-Code Markdown guides + mkdocs.yml
├── config.example.json     # Sanitized platform configuration template
├── .env.example            # Environment variables template for service credentials
└── .github/workflows/      # CI workflow validating MkDocs documentation build
```

---

## Quick Deployment (Ubuntu / Debian)

1. Ensure prerequisites are running on the SIEM host: **ClickHouse Server (`8123`)**, **Nginx**, **Python 3.10+**, and the **Endpoint/Telemetry Collector Engine (`514`, `1514`, `1515`, `55000`)**.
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
sudo systemctl restart rastrosoc-api rastro-scheduler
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
