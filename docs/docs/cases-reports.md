# Investigations (3-Column Workspace), Provenance Reports, Slides (.pptx) & Replay

RastroSOC unifies forensic investigation tracking (**MTTA**, **MTTR**, per-tenant **SLA**), immutable **SHA-256 Provenance Report Snapshots**, multi-case **Executive PowerPoint (`.pptx`) Slide Decks** with speaker notes, and chronological **Replay**.

---

## Investigation Case Lifecycle (WIB)

```mermaid
stateDiagram-v2
  [*] --> Planned : Case opened manually / escalated from Triage or Correlation Story
  Planned --> Investigating : Analyst / Agents attach telemetry (MTTA recorded WIB)
  Investigating --> Contained : HITL containment / isolation approved
  Contained --> Verdict : Verdict + Confidence calibrated & falsification checked (MTTR WIB)
  Planned --> Verdict : False Positive / Closed directly
  Verdict --> [*]
```

---

## 1. Three-Column Forensic Investigation Workspace

1. **Stepper & Header:** Displays `1. Planned → 2. Investigating → 3. Verdict`, owner, severity, SLA status, entity pivot chips, source SHA-256 digest, and `L / E / N / P` evidence-source badges across the case list.
2. **Left/Main Column:**
   - **Brief Tab:** Agent & Analyst Verdict, Confidence `%` calibration bar, explicit epistemic count (`X findings support · Y contradict`), HITL-wired **Next Steps** (`Send to HITL`), **Measured Telemetry**, **Hypotheses & Falsification Criteria**, **Claim-by-Claim Verification**, and **Method Steps** (`Initial Access`, `Scope`, `Attribution`, `Impact`, `Peer / Host Identity`, `What Changed Before It Began`).
   - **Additional Sub-Tabs:** `Evidence`, `Approvals`, `Activity`, `Agents`, `Charts` (WIB hourly SVG histogram), `Files`, `Cost` (FinOps tokens/USD), and `Ask`.
3. **Middle Column:** Shows **Agents on This Case** (`Ran` vs `Didn't run` honesty), **`Would Settle It`** (missing NDR/EDR/Exposure/HITL telemetry gaps), and recent case activity linking to **Replay**.
4. **Right Column (`Transcript`):** Collapsible (`Hide transcript`) follow-up console backed directly by ClickHouse evidence.

---

## 2. Provenance-Verified Reports & Unified Export

Under **Agentic SOC → Reports**, two workflows operate side by side:

| Mode | Purpose | Verification / Export |
| :--- | :--- | :--- |
| **Provenance-Verified Snapshots (3-Col)** | Freeze immutable `Single Case` or `Unified Platform` HTML reports in `rastrosoc.report_snapshots`. | Computes dual SHA-256 checksums (`source_checksum` & `document_checksum`); automatically raises **DRIFT DETECTED** if case data changes after publication. |
| **Unified Multi-Module Export (1d–30d / 1–90d)** | Real-time printable aggregate across SIEM/NDR, EDR/RTR, Exposure/CIS, PQC CBOM, CWPP, MITRE/SOAR & Governance. | View preview, **Open HTML / Print PDF** (`@media print`), **Download `.html`**, or **Download `.json`**. |

=== "Create & Verify a Provenance Snapshot"
    1. Open **Agentic SOC → Reports → Provenance-Verified Case & Platform Reports**.
    2. Select **Unified Platform Snapshot** or **Single Case Snapshot** (pick the Case ID) and time window (`1d` / `7d` / `14d` / `30d`).
    3. Click **+ Write Snapshot** to persist the report and verify both `Document Integrity: VERIFIED` and `Source State: CURRENT` in the right **Provenance & Integrity** rail.

=== "Download via API (Automation)"
    ```bash
    curl -sk -b cookies.txt "https://10.100.31.111/rastro-api/reports/executive.html?range=24h&tenant_id=rastro-hq&download=1" -o rastro-exec-report.html
    ```

---

## 3. Executive Slide Decks (`.pptx`) & Forensic Replay

- **Slides (`.pptx`):** Open **Agentic SOC → Slides (.pptx)**, select one or multiple Investigation Cases, enter title & audience (`Board & Executive Leadership`), and click **Generate Slide Deck**.
  - Generates 4 structured slides (**1. What Happened**, **2. Why It Took This Long & Root Cause**, **3. What Actually Broke**, **4. The Ask**) with expandable per-slide **Speaker Notes** and explicit **`Not recorded`** markers whenever financial or business downtime impact is unrecorded in telemetry.
  - Click **Download PowerPoint (`.pptx`)** (`/rastro-api/slides/<deck_id>.pptx`) for an OOXML deck complete with native PowerPoint Speaker Notes (`ppt/notesSlides/notesSlideN.xml`).
- **Forensic Replay:** Open **Agentic SOC → Replay** (or click **Open Replay** from any Case/Report) to inspect the chronological WIB stream across `audit_ledger` and `rtr_commands`.
