# Agentic SOC Workflows — What It Can Do & How To Use It

The **Agentic SOC** sidebar group consolidates the complete analyst workflow from autonomous detection grouping and human-first triage through multi-column forensic investigation, bounded deep hunting, shortest-path context analysis, provenance-verified reporting, and board-ready slide briefings.

Every figure in RastroSOC is queried live from ClickHouse (`rastrosoc.*`), Rust EDR sensors, ExtraHop NDR, or configured pull seams — unavailable metrics explicitly state **`Not recorded`** instead of using placeholder numbers.

---

## End-to-End Agentic SOC Lifecycle

```mermaid
flowchart LR
  MC["[1] Mission Control<br/>Waiting · Running · Verdicts · Errors"] --> TR["[2] Human-First Triage<br/>Device Kill Chain & Ranked Queue"]
  TR -->|"Investigate (Human Approved)"| INV["[3] 3-Column Investigations<br/>Planned -> Investigating -> Verdict"]
  TR -->|"Watch / Not a Concern 30d"| SUP["Suppressed / Monitored<br/>Auto-expires at TTL"]
  INV -->|"CONTAIN / REMEDIATE"| HITL{"[4] HITL Approvals Gate<br/>Policy Gate · Safe-Stop · Telegram"}
  INV --> REP["[5] Reports, Slides & Replay<br/>SHA-256 Provenance · .pptx · Audit Trail"]
  HUNT["Hunt & Deep Hunt<br/>Bounded Rounds & USD Budget"] --> INV
  CG["Context Graph<br/>Zoomable Multi-Ring & Path Analysis"] --> INV
```

---

## 1. Mission Control (`Mission Control`)

**What it can do:**
- Surfaces immediate analyst workload in a 3-card operational strip: **Waiting for You** (pending HITL approvals), **Running Cases**, and **Recommended by Triage**.
- Shows **Recent Verdicts** across cases and AI advisories alongside **Runs That Stopped With an Error** (failed RTR or SOAR executions).
- Displays real-time health in the right rail: **Agents** (`rastro-agent` sensors + Custom AI Agents), **Connections** (Pull Seams, Remote MCP, Native MCP domains, Containment connectors), **Estate** (exposure assets, 24h alerts, Crit/High, NDR), and **Today (UTC+7 / WIB)** model spend and median time to verdict.

**How to use it:**
1. Open **Agentic SOC → Mission Control** (default landing view).
2. Review the top banner: *Triage recommends; nothing starts until you approve.*
3. Click **Open Triage Queue** to inspect new flagged entities, **HITL Approvals** to approve/reject pending actions, or any row in **Recent Verdicts** to jump straight into the corresponding case or SIEM IP pivot.

---

## 2. Human-First Triage (`Triage`)

**What it can do:**
- **Grouped by Device/Entity** across 5 buckets (`Recommended`, `Needs a look`, `Watching`, `Not a concern`, `Investigating`) with:
  - **What is new**: rules seen in the active window that did not fire for that entity in the prior 7d–24h baseline.
  - **7-Stage Kill Chain bar**: `Recon → Exploit → Credential → Lateral → C2 → Exfil → Impact`.
- **Single Detections Ranked Queue**: master-detail table ranked by risk score and severity showing **Why surfaced**, **Source**, **Scope**, **Signals behind it**, and **Entities involved**.

**How to use it:**
1. Toggle between **Grouped by Device** and **Single Detections** in the top-right toolbar.
2. On any device card, choose one explicit human action:
   - **Investigate (Open Case)**: escalates attached detections into a new Investigation Case.
   - **Watch**: moves the entity to continuous observation without opening a case.
   - **Not a concern (30d)**: snoozes benign noise until `snooze_until` expires automatically.
   - **Show detections**: pivots straight to **SIEM Log Explorer** filtered to `ip:<entity>`.

---

## 3. Three-Column Forensic Investigations (`Investigations`)

**What it can do:**
- Tracks each case along a visible stepper (`1. Planned → 2. Investigating → 3. Verdict`) with `L / E / N / P` evidence-source badges (`Logs`, `EDR`, `NDR`, `Posture`) and a **Recently ended** rail.
- **Left/Main Column**: `Brief` (Agent & Analyst Verdict + Confidence % + explicit `X supporting · Y contradicting` counts, **Next Steps** wired directly to HITL, **Measured Telemetry**, **Hypotheses & Falsification Criteria**, **Claim-by-Claim Verification**, and **Method Steps**), plus sub-tabs `Evidence`, `Approvals`, `Activity`, `Agents`, `Charts`, `Files`, `Cost`, and `Ask`.
- **Middle Column**: **Agents on This Case** showing honest `Ran` vs `Didn't run` status, the **Would Settle It** missing-evidence callout (e.g., missing NDR wire telemetry or EDR process trace), and recent audit activity.
- **Right Column (`Transcript`)**: collapsible (`Hide transcript`) analyst-to-agent follow-up thread backed by ClickHouse case evidence.

**How to use it:**
1. Click **+ New Investigation** or escalate an entity from **Triage** or **Tuning & Rules → Incident Stories**.
2. Adjust verdict and confidence under **Agent & Analyst Verdict → Save Verdict & Confidence**.
3. Click **Send to HITL** on any **Next Step** to propose firewall block or host isolation through Policy Gate.
4. Expand **Case Metadata Editor, Detection Collector & Notes** at the bottom whenever you need to attach additional Correlation/Retrospection stories or edit SLA/assignee fields.

---

## 4. Hunt, Bounded Deep Hunt & Metric Comparison (`Hunt & Deep Hunt`)

**What it can do:**
- Every Hunt view runs **on demand** (never silent background polling) and includes an expandable **"What this checks & What it cannot see"** boundary disclosure.
- **Indicators & Standard Hunt** supports 5 modes: `Indicators & Anomalies`, `Attack Map (Src → Dst)`, `Shadow AI & LLM Exfil`, `New & Rare Connections` (14-day baseline diff), and `Top 10 Active Rules`.
- **Deep Hunt (Multi-Round)**: executes bounded ClickHouse hunting rounds with configurable **Max Rounds** (1–5) and **FinOps Budget Cap ($ USD)**, surfacing 7 structured inspection tabs (`Indicators`, `Waiting`, `Did not meet tests`, `Repeats`, `Coverage`, `Rounds`, `The request`).
- **Metric Comparison**: 3-step current vs. prior period delta table (`total_alerts`, `critical_alerts`, `high_alerts`, `unique_source_ips`).

**How to use it:**
1. Choose **Indicators & Standard Hunt**, select a **Hunt Focus**, optionally enter an IP/keyword/MITRE filter, and click **Run On-Demand Hunt**.
2. Switch to **Deep Hunt (Multi-Round)**, enter a hypothesis (e.g., *Check lateral SSH and credential access over 7d*), set `Max Rounds` and `Budget Cap ($)`, and click **Start Deep Hunt**.

---

## 5. Zoomable Context Graph & Path Analysis (`Context Graph`)

**What it can do:**
- Renders an estate-wide multi-ring relationship graph across `Device / Workload`, `IP Address`, `User / Domain`, `Critical` nodes, and `Drift / Shortest Path` highlights, plus a synchronized **Graph | Table** toggle.
- Supports smooth **mouse-wheel zoom toward cursor**, **click-and-drag pan**, toolbar **`-` / `+` / `Fit` / `Reset`** controls, and **Shortest Hop Path Analysis** between any two entities.

**How to use it:**
1. Filter by **Time Window** (`24h` / `7d` / `30d`), **Scope** (`All Traffic & Alerts` or `Critical / High Only`), **Entity Type**, or search text.
2. Scroll wheel to zoom in (`35%`–`400%`), drag empty canvas to pan, or click **Fit** / **Reset**.
3. Click any node (circle or table row) to view **Peak Risk**, **Telemetry Events**, and pivot into **Search in SIEM** or **Triage**.
4. Pick a **Source Node** and **Target Node** in **Path Analysis** and click **Find Shortest Path** to trace and highlight the connecting path on the graph.

---

## 6. Provenance Reports, Executive Slides (`.pptx`) & Forensic Replay

**What they can do:**
- **Reports (`Reports`)**:
  - **Provenance-Verified Snapshots (3-Col)**: stores immutable HTML snapshots stamped with dual SHA-256 checksums (`source_checksum` and `document_checksum`) and automatically warns (`DRIFT DETECTED`) if underlying case state changes later.
  - **Unified Multi-Module Export (1d–30d / custom 1–90d)**: exports all security domains as HTML/Print PDF or JSON.
- **Slides (`Slides (.pptx)`)**: builds 4-slide executive/board briefings (*What Happened*, *Why It Took This Long*, *What Actually Broke*, *The Ask*) from 1 or multiple cases with per-slide **Speaker Notes**, explicit `Not recorded` business-metric markers, and **Download PowerPoint (`.pptx`)**.
- **Replay (`Replay`)**: displays chronological WIB audit-ledger, policy-gate, and RTR execution steps filterable by Case ID.

**How to use it:**
1. Open **Agentic SOC → Reports**, pick `Unified Platform Snapshot` or `Single Case Snapshot`, and click **+ Write Snapshot** to freeze a verifiable SHA-256 report.
2. Open **Agentic SOC → Slides (.pptx)**, check one or more investigation cases, enter a deck title/audience, click **Generate Slide Deck**, review Speaker Notes, and click **Download PowerPoint (.pptx)**.
3. Open **Agentic SOC → Replay** (or click **Open Replay** inside any Case or Report) to audit exact chronological actions.
