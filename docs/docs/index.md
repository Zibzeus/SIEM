# RastroSOC — Agentic SOC & SIEM

<div class="rastro-hero" markdown>
<h2>Platform Operasi Keamanan Generasi Baru Berbasis ClickHouse ZSTD, Rust Sensor v1.4.0, PQC CBOM, CWPP &amp; SOAR</h2>
<p>Menggabungkan analitik OLAP ClickHouse (~24x ZSTD compression, 21 tabel), Rust Ingestor berlatensi rendah, Unified Rust Sensor <b>rastro-agent v1.4.0</b> (RTR, OS/App SBOM CVE, PQC CBOM, K8s Container CWPP, CIS Posture, Native FIM &amp; SHA-256 Self-Update), <b>rastro-serverless-ext</b>, serta <b>26 MCP AI Tools</b> dalam zona waktu seragam <b>WIB (Asia/Jakarta, UTC+7)</b>.</p>
<a href="quickstart/" class="md-button md-button--primary">Quickstart 5 Menit</a>
<a href="quantum-pqc-cbom/" class="md-button">Quantum / PQC Audit</a>
<a href="cloud-k8s-serverless/" class="md-button">Hybrid CNAPP/CWPP</a>
<a href="api-mcp-reference/" class="md-button">API &amp; 26 MCP Tools</a>
</div>

---

## Arsitektur End-to-End Platform

```mermaid
flowchart TB
  subgraph SRC["1. Endpoint, Network & Cloud Sources"]
    NDR["ExtraHop Reveal(x) NDR\nCEF / Syslog :5514"]
    RA["Unified Rust Sensor v1.4.0 (Linux & Windows)\nRTR · OS/App SBOM · CIS · PQC CBOM · K8s CWPP"]
    K8S["Kubernetes Audit + DaemonSet\nServerless CWPP Ext (Lambda / Cloud Run)"]
    CLD["Cloud Identity & PQC Probe\nEntra ID · GWS · TLS 1.3 ML-KEM · SSH KEX"]
  end

  subgraph DET["2. Rust Ingestion & Enrichment Pipelines"]
    ING["rastro-ingestor (Rust :5514 & :9108)\nIP/MAC Split · Kernel Fields · WIB"]
    EXP["exposure_engine.py + pqc_engine.py + cloud_connectors\nOSV.dev · KEV · EPSS · FIPS 203/204 · CWPP"]
  end

  subgraph CORE["3. ClickHouse OLAP (21 ZSTD Tables) & Pull Seams"]
    CH[("ClickHouse (ZSTD(3)/ZSTD(6)/DoubleDelta/T64)\nalerts · exposure_pqc_audit · cwpp_workloads · audit_ledger")]
    SEAMS["Agentic Seam Registry (Pull)\nNDR · EDR · Identity · CDR · TI"]
  end

  subgraph UI["4. RastroSOC Command Center (Ctrl/Cmd+K)"]
    CMD["Fast Search · Exposure & Drift\nFalcon Attack Graph · EDR Kernel"]
    RTR["Real Time Response (RTR)\nShell · SHA-256 Self-Update"]
    SOAR["SOAR Playbooks & Ticketing\nJira · ServiceNow · TheHive"]
    AI["AI Advisor & Custom Agents\n26 MCP Tools · SKILL.md · FinOps"]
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

-   :material-shield-bug-outline:{ .lg .middle } **Exposure Mgmt, PQC (CBOM) & Drift**

    ---

    1 sensor Rust mengumpulkan OS/App SBOM CVE, Open Ports, CIS Hardening & Host Crypto BOM (OpenSSL/OpenSSH/Certs), dipadukan probe TLS 1.3 ML-KEM & ekspor CycloneDX 1.6.

    [:octicons-arrow-right-24: Exposure & CVE](exposure-management.md) &nbsp;|&nbsp; [:octicons-arrow-right-24: Quantum / PQC Audit](quantum-pqc-cbom.md)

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

-   :material-robot-outline:{ .lg .middle } **AI Studio, 26 MCP Tools & Native Auth**

    ---

    26 read-only MCP tools, custom `SKILL.md`, SQLite Native Auth + TOTP 2FA, kebijakan MSSP per-tenant, FinOps budget guard, dan SHA-256 Audit Ledger.

    [:octicons-arrow-right-24: REST API & 26 MCP Tools](api-mcp-reference.md)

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
