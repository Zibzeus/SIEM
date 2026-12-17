# RastroSOC — Unified 6-in-1 Security & Agentic SOC Platform

<div class="rastro-hero" markdown>
<h2>SIEM · EDR &amp; RTR · Exposure Management · CWPP · PQC (CBOM) · Agentic SOC</h2>
<p>Powered by ClickHouse OLAP (~24x ZSTD compression, 25 tables), low-footprint Rust Ingestor (<code>:5514</code>/<code>:9108</code>), Unified Rust Sensor <b>rastro-agent v1.4.0</b>, <b>rastro-serverless-ext</b>, <b>11 Compliance Frameworks (63 Live Controls)</b>, and <b>29 MCP AI Tools</b> — standardized on <b>WIB (Asia/Jakarta, UTC+7)</b>.</p>
<a href="quickstart/" class="md-button md-button--primary">5-Minute Quickstart</a>
<a href="agentic-soc-workflows/" class="md-button">Agentic SOC Workflows</a>
<a href="quantum-pqc-cbom/" class="md-button">PQC Audit (CBOM)</a>
<a href="api-mcp-reference/" class="md-button">API &amp; 29 MCP Tools</a>
</div>

---

## End-to-End Platform Architecture

```mermaid
flowchart TB
  subgraph SRC["1. Endpoint, Network & Cloud Sources"]
    NDR["ExtraHop Reveal(x) NDR\nCEF / Syslog :5514"]
    RA["Unified Rust Sensor v1.4.0 (Linux & Windows)\nRTR · OS/App SBOM · CIS · PQC CBOM · K8s CWPP"]
    K8S["Kubernetes Audit + DaemonSet\nServerless CWPP Ext (Lambda / Cloud Run)"]
    CLD["Cloud Identity & Probe\nEntra ID · GWS · CloudTrail · TLS 1.3 ML-KEM · SSH KEX"]
  end

  subgraph DET["2. Rust Ingestion & Enrichment Pipelines"]
    ING["rastro-ingestor (Rust :5514 & :9108)\nIP/MAC Split · Kernel Fields · WIB"]
    EXP["exposure_engine.py + pqc_engine.py + cloud_connectors\nOSV.dev · KEV · EPSS · FIPS 203/204 · CWPP"]
  end

  subgraph CORE["3. ClickHouse OLAP (25 ZSTD Tables) & Pull Seams"]
    CH[("ClickHouse (ZSTD / DoubleDelta / T64)\nalerts · cases · triage_state · deep_hunts · report_snapshots · slide_decks")]
    SEAMS["Agentic Seam Registry (REST / MCP / OAuth 2.0 / Rotating Auth)"]
  end

  subgraph UI["4. RastroSOC Console (Cmd/Ctrl+K) — 5 Navigation Groups"]
    AG["Agentic SOC\nMission Control · Triage · 3-Col Cases · Deep Hunt · Context Graph · Slides (.pptx) · Replay"]
    SIEM["SIEM, EDR & Exposure\nLog Explorer · Attack Mindmap · RTR · Exposure/KEV · CWPP · PQC CBOM"]
    AI["Playbooks, Custom Agents & AI\n29 MCP Tools · /v1/models Discovery · RAG · Web Intel · FinOps"]
  end

  subgraph RESP["5. Policy Gate & Human-in-the-Loop Containment"]
    HITL{"HITL Approval Gate\nSafe-Stop · RBAC · 2FA · Telegram"}
    AUD["SHA-256 Hash-Chained Audit Ledger & Provenance Snapshots"]
  end

  NDR --> ING --> CH
  RA & K8S & CLD --> EXP --> CH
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
| **Agentic SOC** | **Provenance Reports, Slides (`.pptx`) & Replay** | Dual SHA-256 checksummed snapshots with drift detection, 4-slide executive `.pptx` generator with Speaker Notes, and chronological WIB Replay. | [Cases & Reports](cases-reports.md) |
| **Agentic SOC** | **Playbooks, Custom Agents & Tech Stack** | L1–L3 AI orchestration, dynamic `/v1/models` binding, `SKILL.md` SOPs, RAG documents, live Web Intel fallback, and in-app Architecture page. | [AI Agents & Skills](ai-agents-skills.md) |
| **SIEM & Threat Intel** | **Log Explorer, Correlations & NDR** | Sub-second ClickHouse Simple Search DSL (`source:ndr sev:high risk:>=70`), WIB SVG histogram + left facet filters, interactive collapsible 5-stage Attack Mindmap, Sigma 30d Dry-Run, ExtraHop NDR, MITRE 14 tactics, STIX/MISP IOC Sweep. | [Fast Search](search-timeline.md) |
| **EDR & Active Response** | **EDR Fleet & RTR** | Rust sensor v1.4.0 (`ps`, `netstat`, `history`, `ioa`, `fim`, `runscript`, `blockip`, `isolate`), kernel syscall inspection, and SHA-256 OTA Self-Update. | [RTR Console](rtr-console.md) |
| **Exposure, CWPP & PQC** | **Exposure, CWPP & Posture/PQC (CBOM)** | OS/App SBOM CVE + CISA KEV + EPSS prioritization, CIS hardening, K8s DaemonSet & Lambda Extension CWPP, TLS 1.3 ML-KEM / SSH PQC audit, CycloneDX 1.6 CBOM, and on-demand Certificates/Hygiene/Coverage checks. | [PQC Audit](quantum-pqc-cbom.md) |
| **Platform** | **Seams, SOAR, Governance & Settings** | Split REST/MCP connectors with OAuth 2.0 / Static / Rotating Session auth, YAML SOAR + Jira/ServiceNow/TheHive, 11-framework Compliance Matrix (63 live controls), RBAC + TOTP 2FA, and Docs Portal. | [Governance & MSSP](governance-mssp.md) |

---

## Portal Endpoints & Ports

| Component | URL / Port | Purpose |
| :--- | :--- | :--- |
| **RastroSOC Console** | `https://10.100.31.111/rastro/` | Full 6-in-1 Agentic SOC & SIEM Console (`Ctrl/Cmd+K`) |
| **Docs Portal** | `https://10.100.31.111/rastro-docs/` | Built-in MkDocs Material + Mermaid Operator Docs |
| **MCP Server (JSON-RPC 2.0)** | `https://10.100.31.111/rastro-mcp` | Read-only MCP endpoint exposing **29 MCP Tools** |
| **Rust Syslog & Agent Channel** | `5514/TCP+UDP` & `443/HTTPS` | High-speed CEF/syslog ingestion + RTR / Exposure / FIM / CWPP |
| **Prometheus Metrics** | `:9108/metrics` | Real-time `rastro-ingestor` throughput, queue & memory telemetry |
