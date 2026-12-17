# RastroSOC — Unified 6-in-1 Security & Agentic SOC Platform

<div class="rastro-hero" markdown>
<h2>SIEM · EDR &amp; RTR · Exposure Management · CWPP · PQC (CBOM) · Agentic SOC</h2>
<p>Powered by <b>NATS JetStream</b> durable buffering, <b>ClickHouse OLAP</b> (<code>29</code> versioned ZSTD tables via <code>clickhouse/migrate.py</code>), <b>rastro-ingestor v2.0.0</b> (<code>:5514</code>/<code>:9108</code>), <b>rastro-worker</b> async job executor, <b>rastro-agent v1.4.0</b> (4-Eyes RTR &amp; Ed25519 OTA updates), <b>11 Compliance Frameworks (63 Live Controls)</b>, and <b>29 MCP AI Tools</b> — standardized on <b>WIB (Asia/Jakarta, UTC+7)</b>.</p>
<a href="quickstart/" class="md-button md-button--primary">5-Minute Quickstart</a>
<a href="agentic-soc-workflows/" class="md-button">Agentic SOC Workflows</a>
<a href="quantum-pqc-cbom/" class="md-button">PQC Audit (CBOM)</a>
<a href="api-mcp-reference/" class="md-button">API &amp; 29 MCP Tools</a>
</div>

---

## End-to-End Platform Architecture

```mermaid
flowchart TB
  subgraph SRC["[1] Endpoint, Network & Cloud Sources"]
    NDR["ExtraHop Reveal(x) NDR<br/>CEF / Syslog :5514"]
    RA["Unified Rust Sensor v1.4.0 (Linux & Windows)<br/>RTR (4-Eyes/Ed25519) · SBOM · CIS · PQC CBOM · K8s CWPP"]
    K8S["Kubernetes Audit + DaemonSet<br/>Serverless CWPP Ext (Lambda / Cloud Run)"]
    CLD["Cloud Identity & Probe<br/>Entra ID · GWS · CloudTrail · TLS 1.3 ML-KEM · SSH KEX"]
  end

  subgraph DET["[2] Durable NATS JetStream & Rust/Async Pipelines"]
    ING_P["rastro-ingestor v2.0.0 (Producer)<br/>:5514 Syslog · alerts.json Tailer"]
    NATS[("NATS JetStream (:4222 / :8222)<br/>RASTRO_TELEMETRY · RASTRO_JOBS · RASTRO_DLQ")]
    ING_C["rastro-ingestor v2.0.0 (Consumer)<br/>500-Batch Flush · Exponential Backoff · :9108/metrics"]
    WRK["rastro-worker.service<br/>Async Exposure · PQC · Reports · RAG (?async=1)"]
    EXP["Exposure, PQC & CWPP Engines<br/>OSV.dev · KEV · EPSS · FIPS 203/204 · Rules"]
  end

  subgraph CORE["[3] ClickHouse OLAP (29 Versioned ZSTD Tables) & Pull Seams"]
    CH[("ClickHouse (Migrations 0001..0004)<br/>alerts · cases · triage_state · deep_hunts · report_snapshots · async_jobs")]
    SEAMS["Agentic Seam Registry (REST / MCP / OAuth 2.0 / Rotating Auth)"]
  end

  subgraph UI["[4] RastroSOC Console (Cmd/Ctrl+K) — Modular Fast API Routers"]
    AG["Agentic SOC<br/>Mission Control · Triage · 3-Col Cases · Deep Hunt · Context Graph · Slides (.pptx) · Replay"]
    SIEM["SIEM, EDR & Exposure<br/>Log Explorer · Attack Mindmap · RTR · Exposure/KEV · CWPP · PQC CBOM"]
    AI["Playbooks, Custom Agents & AI<br/>29 MCP Tools · /v1/models Discovery · RAG · Web Intel · FinOps"]
  end

  subgraph RESP["[5] Policy Gate & Human-in-the-Loop Containment"]
    HITL{"HITL & 4-Eyes Approval Gate<br/>Safe-Stop · RBAC · 2FA · Telegram"}
    AUD["SHA-256 Hash-Chained Audit Ledger & Provenance Snapshots"]
  end

  NDR --> ING_P -->|"PubAck"| NATS
  RA & K8S & CLD -->|"nats_or_ch_insert"| NATS
  RA & K8S & CLD --> EXP --> CH
  NATS --> ING_C --> CH
  NATS --> WRK --> CH
  CH --> AG & SIEM & AI
  SEAMS --> AI
  AG & AI --> HITL
  HITL --> AUD
```

---

## What RastroSOC Can Do (Feature & Workflow Guide)

| Navigation Group | Module | What It Can Do & How Operators Use It | Guide |
| :--- | :--- | :--- | :--- |
| **Agentic SOC** | **Mission Control, Triage & 3-Col Cases** | Workload queues, Device Kill-Chain triage (`Recommended` / `Watch` / `Snooze 30d`), 3-col Epistemic Case Briefs with *Would Settle It* gaps & hideable Transcript. | [Agentic SOC Workflows](agentic-soc-workflows.md) |
| **Agentic SOC** | **Hunt, Deep Hunt & Context Graph** | On-demand Indicators/Shadow-AI/Rare-Connections hunts, bounded multi-round Deep Hunt (`Max Rounds` & `$ Budget`), plus zoomable multi-ring Context Graph with shortest-path tracing. | [Agentic SOC Workflows](agentic-soc-workflows.md) |
| **Agentic SOC** | **Provenance Reports, Slides (`.pptx`) & Replay** | Dual SHA-256 checksummed snapshots with drift detection, 4-slide executive `.pptx` generator with Speaker Notes, `?async=1` worker offloading, and chronological WIB Replay. | [Cases & Reports](cases-reports.md) |
| **Agentic SOC** | **Playbooks, Custom Agents & Tech Stack** | L1–L3 AI orchestration, dynamic `/v1/models` binding, `SKILL.md` SOPs, RAG documents, live Web Intel fallback, and in-app Architecture page. | [AI Agents & Skills](ai-agents-skills.md) |
| **SIEM & Threat Intel** | **Log Explorer, Correlations & NDR** | Zero-loss NATS JetStream + Rust ingestion, Simple Search DSL (`source:ndr sev:high risk:>=70`), WIB SVG histogram + left facet filters, interactive collapsible 5-stage Attack Mindmap, Sigma 30d Dry-Run, ExtraHop NDR, MITRE 14 tactics, STIX/MISP IOC Sweep. | [Fast Search](search-timeline.md) |
| **EDR & Active Response** | **EDR Fleet & RTR** | Rust sensor v1.4.0 (`ps`, `netstat`, `history`, `ioa`, `fim`, `runscript`, `blockip`, `isolate`), kernel syscall inspection, strict allowlist sanitization, **Four-Eyes Approval**, and **Ed25519 + SHA-256** OTA Self-Update. | [RTR Console](rtr-console.md) |
| **Exposure, CWPP & PQC** | **Exposure, CWPP & Posture/PQC (CBOM)** | OS/App SBOM CVE + CISA KEV + EPSS prioritization, CIS hardening, K8s DaemonSet & Lambda Extension CWPP, TLS 1.3 ML-KEM / SSH PQC audit, CycloneDX 1.6 CBOM, `?async=1` jobs, and on-demand Certificates/Hygiene/Coverage checks. | [PQC Audit](quantum-pqc-cbom.md) |
| **Platform** | **Seams, Async Jobs, Governance & Settings** | Split REST/MCP connectors with OAuth 2.0 / Static / Rotating Session auth, `/rastro-api/jobs` worker monitor, YAML SOAR + Jira/ServiceNow/TheHive, 11-framework Compliance Matrix (63 live controls), RBAC + TOTP 2FA, and Docs Portal. | [Governance & MSSP](governance-mssp.md) |

---

## Portal Endpoints & Ports

| Component | URL / Port | Purpose |
| :--- | :--- | :--- |
| **RastroSOC Console** | `https://10.100.31.111/rastro/` | Full 6-in-1 Agentic SOC & SIEM Console (`Ctrl/Cmd+K`) |
| **Docs Portal** | `https://10.100.31.111/rastro-docs/` | Built-in MkDocs Material + Mermaid Operator Docs |
| **MCP Server (JSON-RPC 2.0)** | `https://10.100.31.111/rastro-mcp` | Read-only MCP endpoint exposing **29 MCP Tools** |
| **Rust Syslog & Agent Channel** | `5514/TCP+UDP` & `443/HTTPS` | High-speed CEF/syslog ingestion + RTR / Exposure / FIM / CWPP |
| **NATS JetStream & Monitor** | `127.0.0.1:4222` & `:8222/jsz` | Durable telemetry/DLQ/job buffer (`RASTRO_TELEMETRY`, `RASTRO_DLQ`, `RASTRO_JOBS`) |
| **Ingestor Prometheus Metrics** | `127.0.0.1:9108/metrics` | Real-time `rastro-ingestor` throughput, backoff retries, DLQ & RSS telemetry |
| **Async Background Worker** | `/rastro-api/jobs` (`rastro-worker`) | Asynchronous execution of heavy Exposure, PQC, Report & RAG tasks (`202`) |
