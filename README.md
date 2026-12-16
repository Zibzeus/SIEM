# RastroSOC — Personal Open-Source Agentic SOC & SIEM

**RastroSOC** is a personal open-source **Agentic SOC** platform built around **ClickHouse SIEM ZSTD (~24x compression)**, **Rust Ingestor (`rastro-ingestor` `:5514` / `:9108`)**, **Unified Rust Sensor (`rastro-agent` v1.4.0)**, **Post-Quantum Cryptography (PQC) Readiness & CycloneDX 1.6 CBOM Audit**, **Hybrid CNAPP/CWPP (Kubernetes DaemonSet + Serverless Extension `rastro-serverless-ext`)**, **SOAR Playbooks & Ticketing**, **Real Time Response (RTR)**, **26 MCP AI tools**, **Native Auth + TOTP 2FA**, and **MITRE ATT&CK correlation**.

All timestamps across dashboards, histograms, correlation stories, exported reports, and AI context default cleanly to **WIB (`Asia/Jakarta`, UTC+7)**.

---

## Architecture Overview

```mermaid
flowchart TB
  NDR["ExtraHop Reveal(x) NDR\nCEF / Syslog :5514"] --> ING["rastro-ingestor (Rust)\n:5514 Syslog · :9108 Metrics"]
  RA["rastro-agent v1.4.0 (Linux & Windows)\nRTR · OS/App SBOM · CIS · FIM · PQC CBOM · K8s CWPP"] --> EXP["Exposure, PQC & CWPP Engines\nOSV.dev · CISA KEV · EPSS · FIPS 203/204 · Rules"]
  K8S["Kubernetes Audit + DaemonSet\n& Serverless Ext (Lambda / Cloud Run)"] --> EXP
  CLD["Cloud Identity & Probe\nEntra ID · GWS · CloudTrail · TLS 1.3 PQC / SSH Probe"] --> EXP
  ING --> CH[("ClickHouse OLAP\n21 ZSTD Tables (~24x)")]
  EXP --> CH
  CH --> UI["RastroSOC Command Center (⌘K)\nSearch · Exposure & PQC · Falcon Graph · Kernel · Docs"]
  CH --> RTR["Real Time Response (RTR)\nInteractive Shell · SHA-256 Self-Update"]
  SEAMS["Pull Seam Registry\nNDR · EDR · Identity · CDR · TI"] --> AI["AI Agent Studio & SKILL.md\nFinOps Guard · 26 Read-Only MCP Tools"]
  CH --> AI
  AI --> HITL{"HITL Approval Gate\nSafe-Stop · RBAC · 2FA · Telegram"}
  SOAR["SOAR Playbooks & Ticketing\nJira · ServiceNow · TheHive"] --> HITL
  RTR --> HITL
  RTR <-->|"HTTPS Poll / Callback"| RA
  HITL --> AUD["SHA-256 Hash-Chained Audit Ledger\n& Firewall Connectors"]
```

---

## Core Capabilities

- **ClickHouse ZSTD (~24x Compression) & Rust Ingestor (`rastro-ingestor`):** High-throughput Rust syslog/alert pipeline (`:5514` UDP/TCP, `:9108/metrics` Prometheus), ClickHouse `DoubleDelta + ZSTD` & `T64` codecs, millisecond Simple Search DSL (`source:ndr`, `sev:critical`, `risk:>=70`, `mitre:T1071`), and contiguous WIB SVG histograms.
- **Unified Rust Sensor (`rastro-agent` v1.4.0, Linux & Windows) & Real Time Response (RTR):**
  - Low-footprint Rust binary (~8 MB RSS) combining **RTR Live Shell** (`sysinfo`, `ps`, `netstat`, `ifconfig`, `hotfixes`, `fim`, `history`, `ioa`, `ls`, `cat`, `kill`, `run`, `runscript`, `blockip`, `isolate`), **Native FIM & Persistence Watcher**, and **SHA-256 verified OTA Self-Update**.
  - Hosted installers (`install-rastro-edr.ps1` + Sysmon64 + EventID `4688`/`4104`, `install-rastro-edr.sh` + `auditd` kernel syscalls, macOS).
- **Post-Quantum Cryptography (PQC) Readiness Audit & CycloneDX 1.6 CBOM:**
  - **Active Network PQC Probe:** Raw TLS 1.3 ClientHello hybrid key-exchange probe (`X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519Kyber768Draft00`), symmetric Grover strength check, X.509 certificate metadata audit, and read-only `SSH_MSG_KEXINIT` probe (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`, SHA-1 detection).
  - **Host CBOM Inventory:** Collects OpenSSL (`3.5+` / `oqsprovider`), OpenSSH, Go (`1.24+`), Python `cryptography`, public X.509/SSH `.pub` keys (never touching private keys), and Nginx/SSHD configs.
  - **Quantum Scoring & CycloneDX 1.6 Export:** Scores `Hybrid-PQC Ready` vs `Crypto-Agile` vs `HNDL High Risk` vs `Deprecated / Critical` against **NIST FIPS 203/204/205 & NSA CNSA 2.0**, with 1-click **CycloneDX 1.6 CBOM JSON** export.
- **Unified Exposure Management, App SBOM-Lite & Drift Alerting:**
  - OS packages (`dpkg`/`rpm`/Windows Registry+KB), App SBOM (`npm`/`PyPI`/`Packagist`/`Go` + high-profile CVE watchlist including React2Shell, Next.js middleware bypass, PHP2Shell, Log4Shell, regreSSHion), CIS Hardening checks, RFC1918 Defensive Network/TLS/HTTP Probe, Nuclei/Trivy/SARIF importer, **CISA KEV + FIRST EPSS**, and **Exposure Drift (`EXP-DRIFT`)** alerting.
- **Hybrid CNAPP / CWPP (Kubernetes, Serverless & Cloud Identity):**
  - **Kubernetes CWPP:** `rastro-agent` v1.4.0 DaemonSet (`deploy/kubernetes/rastro-agent-daemonset.yaml`) inspects live containers/pods via `containerd`/`docker` CRI (flagging `privileged`, `hostPID`, `hostNetwork`, `runAsRoot`, mounted runtime sockets) paired with `kube-apiserver` Audit Webhook (`K8S-001`–`K8S-007`).
  - **Serverless CWPP Extension (`rastro-serverless-ext`):** Lightweight Rust AWS Lambda Telemetry API Extension & Cloud Run/Fargate Sidecar monitoring `/tmp/` executables, IMDS, and egress (`SLS-001`–`SLS-005`) with zero app code changes.
  - **Cloud Identity (CSPM/ITDR):** Read-only Entra ID, Google Workspace, and AWS CloudTrail connectors.
- **Falcon Threat Graph, Behavioral IOAs, IOC Sweep, SOAR & Cases:**
  - 5-stage **Falcon Attack Graph**, **13 Behavioral IOAs**, **Sigma YAML 30d Dry-Run**, **STIX/MISP IOC Sweep**, automated **YAML SOAR Playbooks + Ticketing** (Jira/ServiceNow/TheHive), and **Incident Case Management** with HTML/PDF reports.
- **AI Advisor, `SKILL.md` Studio, 26 MCP Tools & Enterprise Governance:**
  - Custom AI agents bound to `SKILL.md` SOPs, **26 read-only MCP tools** at `/rastro-mcp`, **Native Auth (SQLite + bcrypt + TOTP 2FA)**, MSSP per-tenant policies (**ISO 27001, NIST CSF 2.0, UU PDP, OJK POJK 11/2022, PCI-DSS, SOC 2, HIPAA**), FinOps budget guard, and **SHA-256 hash-chained audit ledger**.
- **Built-In Docs-as-Code Portal (MkDocs Material):** Visual architecture docs served live at `/rastro-docs/`.

---

## Repository Structure

```text
.
├── backend/                  # Flask API, PQC Engine, Exposure, Cloud/CWPP, SOAR, EDR/IOA, Auth & UI
│   ├── skills/               # Built-in SOC SKILL.md SOP playbooks
│   └── templates/            # Graphite-Obsidian Console (⌘K) & 2FA Login UI
├── rust/                     # Native high-performance Rust components
│   ├── rastro-ingestor/      # Ultra-low-memory Syslog :5514 ingestor & :9108 metrics exporter
│   ├── rastro-agent/         # Unified Sensor v1.4.0 (RTR, FIM, Exposure/SBOM, PQC CBOM, CWPP)
│   └── rastro-serverless-ext/# Serverless CWPP Extension (AWS Lambda Telemetry API & Cloud Run Sidecar)
├── assets/                   # Branding images & Windows/Linux/macOS bootstrap installers
├── clickhouse/               # Full ClickHouse OLAP schema DDL (21 ZSTD tables) & rastrosoc-perf.xml
├── detection-rules/          # Endpoint agent.conf policy, CEF/ExtraHop decoders & IOA/Correlation rules
├── deploy/
│   ├── install.sh            # Automated Ubuntu/Debian server installer
│   ├── kubernetes/           # rastro-agent-daemonset.yaml & k8s-audit-webhook.yaml
│   ├── serverless/           # build-lambda-layer.sh & cloud-run-sidecar.yaml
│   ├── nginx/                # Reverse proxy & gzip/keepalive performance tuning
│   └── systemd/              # rastrosoc-api, rastro-ch-ingestor, rastro-agent & scheduler services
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
