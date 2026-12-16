# RastroSOC — Agentic SOC & SIEM

<div class="rastro-hero" markdown>
<h2>Platform Operasi Keamanan Generasi Baru Berbasis ClickHouse ZSTD, Rust Sensor v1.3.0, Exposure Mgmt &amp; SOAR</h2>
<p>Menggabungkan analitik OLAP ClickHouse (~24x ZSTD compression), Rust Ingestor berlatensi rendah, Unified Rust Sensor <b>rastro-agent v1.3.0</b> (RTR, OS/App SBOM CVE, CIS Posture, Native FIM &amp; SHA-256 Self-Update), konektor <b>Kubernetes/Serverless/Cloud</b>, serta <b>24 MCP AI Tools</b> dalam zona waktu seragam <b>WIB (Asia/Jakarta, UTC+7)</b>.</p>
<a href="quickstart/" class="md-button md-button--primary">Quickstart 5 Menit</a>
<a href="exposure-management/" class="md-button">Exposure &amp; CVE</a>
<a href="soar-playbooks/" class="md-button">SOAR &amp; Self-Update</a>
<a href="api-mcp-reference/" class="md-button">API &amp; 24 MCP Tools</a>
</div>

---

## Arsitektur End-to-End Platform

```mermaid
flowchart TB
  subgraph SRC["1. Endpoint, Network & Cloud Sources"]
    NDR["ExtraHop Reveal(x) NDR\nCEF / Syslog :5514"]
    RA["Unified Rust Sensor v1.3.0 (Linux & Windows)\nRTR · OS/App SBOM · CIS · Open Ports · FIM"]
    K8S["Kubernetes Audit + DaemonSet\nServerless (Lambda / Workers)"]
    CLD["Cloud Identity & Probe\nEntra ID · Google Workspace · Network/TLS Probe"]
  end

  subgraph DET["2. Rust Ingestion & Enrichment Pipelines"]
    ING["rastro-ingestor (Rust :5514 & :9108)\nIP/MAC Split · Kernel Fields · WIB"]
    EXP["exposure_engine.py + cloud_connectors.py\nOSV.dev · CISA KEV · EPSS · K8S/SLS Rules"]
  end

  subgraph CORE["3. ClickHouse OLAP (19 ZSTD Tables) & Pull Seams"]
    CH[("ClickHouse (ZSTD(3)/ZSTD(6)/DoubleDelta/T64)\nalerts · exposure_* · playbook_runs · audit_ledger")]
    SEAMS["Agentic Seam Registry (Pull)\nNDR · EDR · Identity · CDR · TI"]
  end

  subgraph UI["4. RastroSOC Command Center (Ctrl/Cmd+K)"]
    CMD["Fast Search · Exposure & Drift\nFalcon Attack Graph · EDR Kernel"]
    RTR["Real Time Response (RTR)\nShell · SHA-256 Self-Update"]
    SOAR["SOAR Playbooks & Ticketing\nJira · ServiceNow · TheHive"]
    AI["AI Advisor & Custom Agents\n24 MCP Tools · SKILL.md · FinOps"]
  end

  subgraph RESP["5. Policy Gate & Live Containment"]
    HITL{"HITL Approval Gate\nSafe-Stop · RBAC · 2FA · Telegram"}
    AUD["SHA-256 Hash-Chained Audit Ledger"]
  end

  NDR --> ING --> CH
  RA & K8S & CLD --> EXP --> CH
  CH --> CMD & RTR & SOAR & AI
  SEAMS --> AI
  SOAR --> HITL
  AI --> HITL
  RTR --> HITL
  HITL --> AUD
```

---

## Kapabilitas Utama Platform

<div class="grid cards" markdown>

-   :material-flash:{ .lg .middle } **ClickHouse ZSTD & Rust Ingestor**

    ---

    Kompresi log hingga ~24x dengan codec `DoubleDelta + ZSTD` & `T64`, didukung `rastro-ingestor` Rust (~10 MB RSS) dan Simple Search DSL **WIB (UTC+7)**.

    [:octicons-arrow-right-24: Fast Search & Timeline](search-timeline.md)

-   :material-shield-bug-outline:{ .lg .middle } **Exposure Mgmt, CVE & Drift Alerting**

    ---

    1 sensor Rust mengumpulkan OS packages, App SBOM-Lite (`npm`/`PyPI`/`Packagist`/`Go`), Open Ports & CIS Hardening, dipadukan CISA KEV + EPSS + Defensive Network/TLS Probe.

    [:octicons-arrow-right-24: Exposure & Vuln Management](exposure-management.md)

-   :material-console-line:{ .lg .middle } **RTR Console, FIM & Self-Update**

    ---

    Terminal RTR real-time, Native FIM & Persistence Watcher, serta distribusi update binary Linux/Windows terverifikasi SHA-256 manifest.

    [:octicons-arrow-right-24: RTR Console](rtr-console.md) &nbsp;|&nbsp; [:octicons-arrow-right-24: SOAR & FIM](soar-playbooks.md)

-   :material-kubernetes:{ .lg .middle } **Kubernetes, Serverless & Cloud Identity**

    ---

    Audit webhook `kube-apiserver` (`K8S-001`–`007`), `rastro-agent` DaemonSet, AWS Lambda / Cloudflare Workers (`SLS-001`–`005`), dan Entra ID / Google Workspace.

    [:octicons-arrow-right-24: Cloud, K8s & Serverless](cloud-k8s-serverless.md)

-   :material-graph-outline:{ .lg .middle } **Falcon Attack Graph & Behavioral IOA**

    ---

    Grafik proses 5-tahap, *Slide-Over Forensic Drawer*, korelasi cross-source, entity RBA leaderboard, dan Sigma YAML 30d Dry-Run.

    [:octicons-arrow-right-24: Falcon Graph & Correlations](correlations-graph.md)

-   :material-robot-outline:{ .lg .middle } **AI Studio, 24 MCP Tools & Native Auth**

    ---

    24 read-only MCP tools, custom `SKILL.md`, SQLite Native Auth + TOTP 2FA, kebijakan MSSP per-tenant, FinOps budget guard, dan SHA-256 Audit Ledger.

    [:octicons-arrow-right-24: REST API & 24 MCP Tools](api-mcp-reference.md)

</div>

---

## Akses Portal & Port Jaringan

| Komponen | Alamat / Port | Fungsi |
| :--- | :--- | :--- |
| **RastroSOC Console** | `https://10.100.31.111/rastro/` | Command Center, Search, Exposure Mgmt, SOAR, EDR Kernel, RTR & AI (`⌘K`) |
| **Docs Portal** | `https://10.100.31.111/rastro-docs/` | Dokumentasi visual interaktif (MkDocs Material + Mermaid) |
| **MCP Server (JSON-RPC 2.0)** | `https://10.100.31.111/rastro-mcp` | Endpoint read-only (`24` tools) untuk Claude Desktop / Gemini CLI / Codex |
| **Rust Syslog & Agent Channel** | `5514/TCP+UDP` & `443/HTTPS` | Stream NDR ExtraHop CEF + long-poll / exposure / FIM sensor Rust |
| **Scheduler & Prometheus** | `:9108/metrics` | Metrik `rastro-ingestor` + daemon heartbeat, KEV sync, drift & cloud poll |
