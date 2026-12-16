# Virtus Next-Gen SIEM & Agentic SOC

<div class="virtus-hero" markdown>
<h2>Platform Operasi Keamanan Generasi Baru Berbasis ClickHouse, Kernel EDR, RTR & Agentic AI</h2>
<p>Menggabungkan analitik OLAP sub-detik, telemetri proses &amp; syscall level kernel, kontrol endpoint <b>Real Time Response (RTR)</b>, grafik serangan gaya CrowdStrike Falcon, serta tata kelola <b>Human-in-the-Loop (HITL)</b> dalam zona waktu seragam <b>WIB (Asia/Jakarta, UTC+7)</b>.</p>
<a href="quickstart/" class="md-button md-button--primary">Quickstart 5 Menit</a>
<a href="edr-ioa/" class="md-button">EDR Kernel &amp; IOA</a>
<a href="rtr-console/" class="md-button">RTR Console</a>
<a href="api-mcp-reference/" class="md-button">API &amp; 19 MCP Tools</a>
</div>

---

## Arsitektur End-to-End Platform

```mermaid
flowchart TB
  subgraph SRC["1. Telemetry & Signal Sources"]
    NDR["ExtraHop Reveal(x) NDR\nCEF / Syslog :514"]
    WIN["Windows Sensors\nSysmon EID 1/3/10 · 4688 · PS 4104"]
    LIN["Linux / macOS Sensors\nauditd (execve · ptrace · setuid · init_module)"]
    FW["Syslog / Firewall / IAM"]
  end

  subgraph DET["2. Real-Time Detection & Ingestion Pipeline"]
    RULES["Correlation & IOA Engine\nRules 101060-101068 · IOA-001..013"]
    ING["ClickHouse Stream Ingestor\nIP/MAC Split · Kernel Fields · WIB"]
  end

  subgraph CORE["3. High-Speed Storage & Pull Seams"]
    CH[("ClickHouse OLAP\nalerts · incidents · cases\nrtr_commands · audit_ledger")]
    SEAMS["Agentic Seam Registry (Pull)\nNDR · EDR · Identity · CDR · TI"]
  end

  subgraph UI["4. Virtus Falcon Command Center"]
    SEARCH["Fast Search & WIB Histogram"]
    GRAPH["Falcon Process & Attack Graph\nSlide-Over Kernel Drawer"]
    RTR["Real Time Response (RTR)\nShell · Scripts · Live Telemetry"]
    AI["AI Advisor & Custom Agent Studio\nSKILL.md · FinOps Guard"]
  end

  subgraph RESP["5. Policy Gate & Live Containment"]
    HITL{"HITL Approval Gate\nSafe-Stop · RBAC · Telegram"}
    CONN["Live Connectors & Responders\nFortiGate · Palo Alto · MikroTik · EDR"]
    AUD["SHA-256 Hash-Chained Audit Ledger"]
  end

  NDR --> RULES
  WIN --> RULES
  LIN --> RULES
  FW --> RULES
  RULES --> ING --> CH

  CH --> SEARCH
  CH --> GRAPH
  CH --> RTR
  CH --> AI
  SEAMS --> AI

  AI --> HITL
  RTR --> HITL
  HITL -->|"Approved"| CONN
  RTR -->|"RTR Session / Callback"| WIN
  RTR -->|"RTR Session / Callback"| LIN
  HITL --> AUD
  CONN --> AUD
```

---

## Kapabilitas Utama Platform

<div class="grid cards" markdown>

-   :material-flash:{ .lg .middle } **ClickHouse OLAP & Histogram WIB**

    ---

    Pencarian jutaan event dalam hitungan milidetik memakai Simple Search DSL dan histogram stacked per jam **WIB (UTC+7)**.

    [:octicons-arrow-right-24: Fast Search & Timeline](search-timeline.md)

-   :material-shield-search:{ .lg .middle } **Kernel EDR & Behavioral IOA**

    ---

    Menangkap eksekusi command lengkap hingga level syscall kernel (`execve`, `ptrace`, `setuid`, `Sysmon EID 1`) serta 13 tanda bahaya Behavioral IOA.

    [:octicons-arrow-right-24: EDR Fleet, Kernel & IOA](edr-ioa.md)

-   :material-console-line:{ .lg .middle } **Real Time Response (RTR)**

    ---

    Terminal interaktif langsung dari console untuk memeriksa proses/jaringan (`sysinfo`, `ps`, `netstat`, `fim`) hingga eksekusi shell jarak jauh & Cloud Scripts.

    [:octicons-arrow-right-24: RTR Console Guide](rtr-console.md)

-   :material-graph-outline:{ .lg .middle } **Falcon Attack Graph & Sigma**

    ---

    Grafik interaktif 5-tahap (*Sensor → Parent → Process/Kernel → IOA/Target → MITRE ATT&CK*) plus *Slide-Over Forensic Drawer* dan Sigma 30d Dry-Run.

    [:octicons-arrow-right-24: Falcon Graph & Correlations](correlations-graph.md)

-   :material-robot-outline:{ .lg .middle } **AI Agents, SKILL.md & FinOps**

    ---

    Kustomisasi Agent AI & playbook `SKILL.md`, 2-stage triage hemat token dengan *Dedup Cache*, *Circuit Breaker*, dan fallback Ollama lokal.

    [:octicons-arrow-right-24: AI Advisor & Agent Studio](ai-agents-skills.md)

-   :material-scale-balance:{ .lg .middle } **MSSP Governance, SLA & Audit**

    ---

    Kebijakan per-tenant (`OJK`, `UU PDP/BSSN`, `ISO 27001`, `PCI-DSS`, `HIPAA`), laporan HTML/Print-PDF berlogo Virtus, serta *SHA-256 Audit Ledger*.

    [:octicons-arrow-right-24: Governance & Compliance](governance-mssp.md)

</div>

---

## Akses Portal & Port Jaringan

| Komponen | Alamat / Port | Fungsi |
| :--- | :--- | :--- |
| **Virtus SIEM Console** | `https://10.100.31.111/virtus/` | Command Center, Fast Search, Falcon Graph, EDR Kernel, RTR & AI |
| **Docs Portal** | `https://10.100.31.111/virtus-docs/` | Dokumentasi visual interaktif (MkDocs Material + Mermaid) |
| **MCP Server (JSON-RPC 2.0)** | `https://10.100.31.111/virtus-mcp` | Endpoint read-only (`19` tools) untuk Claude Desktop / Gemini CLI / Codex |
| **EDR Enrollment & Stream** | `1515/TCP` & `1514/TCP` | Zero-touch enrollment sensor endpoint & streaming TLS |
| **NDR & Syslog Collector** | `514/TCP` & `514/UDP` | Ingest deteksi ExtraHop CEF & perangkat jaringan |

!!! info "Standar Waktu & Integritas Audit"
    Seluruh tampilan waktu pada antarmuka, grafik serangan, log RTR, dan laporan ekspor menggunakan **WIB (`Asia/Jakarta`, UTC+7)**, sedangkan hash-chain SHA-256 pada `audit_ledger` menjaga validitas integritas audit tetap terverifikasi (`valid: true`).
