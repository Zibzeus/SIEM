# SOAR Playbooks, Ticketing & Rust Agent Self-Update / FIM

RastroSOC menyediakan mesin otomasi **SOAR ringan berbasis YAML**, integrasi tiket eksternal (**Jira, ServiceNow, TheHive, Webhook**), serta kapabilitas **Native FIM** dan **SHA-256 Self-Update** di dalam `rastro-agent` v1.3.0.

---

## Alur Eksekusi SOAR Playbook & HITL Guardrail

```mermaid
flowchart LR
  TRIG["Trigger Event<br/>EXP-DRIFT · FIM · K8S · Serverless"] --> EVAL{"Match Playbook<br/>Source + Min Level"}
  EVAL -->|"Matched"| ACT1["open_case<br/>Case Management SLA"]
  EVAL -->|"Matched"| ACT2["rtr_triage_readonly<br/>Rust RTR: ps / netstat"]
  EVAL -->|"Matched"| ACT3["notify_channels<br/>Telegram / Slack / Webhook"]
  EVAL -->|"Matched"| ACT4["create_ticket<br/>Jira / ServiceNow / TheHive"]
  EVAL -->|"Matched"| ACT5["queue_hitl_containment<br/>Pending Approval Queue"]
  ACT1 & ACT2 & ACT3 & ACT4 & ACT5 --> LOG[("ClickHouse<br/>playbook_runs & audit_ledger")]
```

---

## Playbook Bawaan (`DEFAULT_PLAYBOOKS`)

| ID Playbook | Trigger Sumber | Min Level | Aksi Otomatis |
| :--- | :--- | :---: | :--- |
| **`PB-KEV-HIGH-RISK`** | `exposure_drift`, `exposure` | `10` | Open Case, Notify Channels, Create Ticket, Queue HITL Containment |
| **`PB-FIM-TAMPER`** | `rastro_fim` | `8` | Open Case, Tier-0 RTR Triage (`ps`), Notify Channels |
| **`PB-K8S-PRIV-ESC`** | `kubernetes` | `10` | Open Case, Notify Channels, Create Ticket |
| **`PB-SERVERLESS-ABUSE`** | `serverless` | `10` | Open Case, Notify Channels, Create Ticket |

=== "Contoh Playbook YAML"
    ```yaml
    id: PB-CUSTOM-K8S
    name: Kubernetes Privilege Escalation Response
    trigger_sources: [kubernetes]
    min_level: 10
    actions:
      - open_case
      - notify_channels
      - create_ticket
    ```

---

## Native FIM & Persistence Watcher (`rastro-agent` v1.3.0)

- **Linux:** Menghitung SHA-256 file krusial (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/ssh/sshd_config`, `/etc/crontab`, `/etc/hosts`) serta mtime/size direktori `/etc/sudoers.d`, `/etc/cron.d`, `/etc/systemd/system` tiap 60 detik.
- **Windows:** Memantau SHA-256 file `hosts`, registry persistence `HKLM/HKCU\...\Run`, serta non-Microsoft Scheduled Tasks.
- Perubahan dikirim ke `/rastro-api/agent/events` sebagai sumber `rastro_fim`, memicu alert & playbook `PB-FIM-TAMPER`.

---

## Remote Self-Update Terverifikasi SHA-256

1. Server menerbitkan manifest di `/rastro-assets/rastro-agent-manifest.json` berisi `version`, `linux_amd64_sha256`, dan `windows_amd64_sha256`.
2. Dari tab **SOAR, Drift & Cloud → Heartbeats & Fleet Update**, klik **Push Self-Update** (`POST /rastro-api/agent/self-update`) atau kirim perintah RTR **`self_update`**.
3. Agent memverifikasi SHA-256 binary yang diunduh sebelum melakukan penggantian atomik dan restart otomatis (systemd / Windows Scheduled Task `SYSTEM`).
