# 5-Minute Operator Quickstart

A step-by-step operational walkthrough of the daily **Agentic SOC & SIEM** workflow in **RastroSOC Console** from login to executive briefing.

---

## End-to-End Investigation Flow

```mermaid
flowchart LR
  S1["[1] Login & Select Tenant<br/>/rastro/ (RBAC + TOTP 2FA)"] --> S2["[2] Mission Control<br/>Waiting · Running · NATS/Ingestor Health"]
  S2 --> S3["[3] Human-First Triage<br/>Kill Chain & Ranked Queue"]
  S3 --> S4["[4] 3-Col Case Workspace<br/>Brief · Would Settle It · Transcript"]
  S4 --> S5{"Live Host / Network Check?"}
  S5 -->|"Host"| S6["[5A] EDR & RTR Console<br/>Allowlisted Commands + 4-Eyes Approval"]
  S5 -->|"Lateral / SIEM"| S7["[5B] Log Explorer & Context Graph<br/>ClickHouse Search + Shortest Path"]
  S6 --> S8["[6] HITL Gate & Export<br/>Approve · SHA-256 Report · Slides (.pptx)"]
  S7 --> S8
```

---

## Step-by-Step Operator Checklist

1. **Sign In & Verify Telemetry Bar**
   - Open `https://10.100.31.111/rastro/` and select the active **Tenant** in the top bar (or open **Cmd+K** / **Quick Jump** to jump to any view).
   - Confirm ClickHouse (`CH`), **NATS JetStream (`connected: true`)**, `Rust Ingestor` (`127.0.0.1:9108/metrics`), and your configured AI model slot show healthy status in the top telemetry strip / `/rastro-api/health`.

2. **Check Mission Control (`Agentic SOC → Mission Control`)**
   - Inspect **Waiting for You** (pending HITL & Four-Eyes RTR approvals), **Running Cases**, and **Recommended by Triage**.
   - Remember: *Triage recommends; nothing executes until you approve.*

3. **Triage Flagged Devices (`Agentic SOC → Triage`)**
   - Review the **Recommended** tab for entities with **What is new** alerts or multi-stage **Kill Chain** hits (`Recon → Exploit → Credential → Lateral → C2 → Exfil → Impact`).
   - Click **Investigate (Open Case)** to escalate into a structured case, **Watch** to monitor, **Not a concern (30d)** to snooze benign noise, or **Show detections** to inspect raw ClickHouse events.

4. **Investigate in the 3-Column Case Workspace (`Agentic SOC → Investigations`)**
   - Inspect the case **Brief** (`Verdict`, `Agent Confidence %`, supporting vs. contradicting count, **Hypotheses**, **Claim-by-Claim Verification**, **Method Steps**).
   - Check the middle column's **Agents on This Case** (`Ran` vs `Didn't run`) and **Would Settle It** gaps before trusting a verdict.
   - Ask follow-up questions in the right **Transcript** panel (grounded exclusively in ClickHouse case telemetry).

5. **Pivot Across Context Graph, SIEM Search, RTR & Async Scans**
   - Use **Agentic SOC → Context Graph** to zoom, pan, inspect node risk/events, and trace **Shortest Hop Paths** between devices, IPs, users, and workloads.
   - Use **SIEM & Threat Intel → Log Explorer** (`source:ndr sev:critical`, `ip:10.100.22.35`, `mitre:T1059`, `risk:>=70`) and click any row to open the **Slide-Over Forensic Drawer**.
   - Use **EDR & Active Response → EDR & RTR** to run live diagnostic commands (`sysinfo`, `ps`, `netstat`, `history`, `ioa`) on enrolled Rust sensors. Destructive actions queue for **Four-Eyes peer approval** (`/rastro-api/rtr/approvals`) when `require_two_person_rtr` is enabled.
   - For heavy Exposure/PQC/Report API runs, pass `?async=1` or `{"async": true}` to queue work onto `rastro-worker` (`HTTP 202`) and poll `/rastro-api/jobs/<job_id>` without blocking console latency.

6. **Execute HITL Containment & Generate Provenance Artifacts**
   - Propose firewall blocks or host isolation via **Send to HITL** inside a case, then approve or reject in **HITL Approvals** (or via Telegram inline HITL cards).
   - Freeze an immutable SHA-256 checksummed report in **Reports → + Write Snapshot**, or build a board-ready PowerPoint deck in **Slides (.pptx)**.

=== "Daily SIEM Search Queries"
    ```text
    source:ndr sev:critical
    ip:10.100.22.35
    mitre:T1059
    source:endpoint sudo
    risk:>=70
    ```

=== "Most Used RTR Commands"
    ```text
    sysinfo
    ps powershell
    netstat established
    history
    ioa
    runscript triage-linux-quick
    ```
