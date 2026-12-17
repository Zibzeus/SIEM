# Fast Search, Timeline WIB & Arsitektur ClickHouse

Halaman **Fast Search** menggantikan query bahasa lama yang kompleks dengan **Simple Search DSL** di atas database analitik kolom **ClickHouse**, dilengkapi **Histogram Volume Alert (WIB)** serta integrasi **Slide-Over Forensic Drawer**.

---

## Pipeline Ingesti hingga Kueri WIB

```mermaid
sequenceDiagram
  autonumber
  participant SRC as NDR / EDR / Auditd
  participant ENG as Rules & IOA Engine
  participant ING as rastro-ingestor (Rust + NATS JetStream)
  participant CH as ClickHouse OLAP (UTC Storage)
  participant API as Rastro Search API
  participant UI as Console & Histogram (WIB UTC+7)

  SRC->>ENG: Kirim syslog CEF / WinEvent / auditd
  ENG->>ING: Tulis alerts.json (enriched MITRE & rule_id)
  ING->>ING: Ekstrak src_ip, dst_ip, MAC, proc_cmd & kernel_*
  ING->>CH: Batch INSERT (500 rows) ke rastrosoc.alerts
  UI->>API: GET /rastro-api/search?q=source:ndr sev:high&range=24h
  API->>CH: Parameterized SQL Query + toTimezone(ts, 'Asia/Jakarta')
  CH-->>API: Hasil hit + 24 bucket timeline WIB
  API-->>UI: Render tabel + Stacked SVG Bar Chart WIB
```

---

## Struktur Relasi Tabel ClickHouse (`rastrosoc`)

```mermaid
erDiagram
  ALERTS ||--o{ AI_ADVISORIES : "triaged_by"
  ALERTS ||--o{ CORRELATED_INCIDENTS : "linked_into"
  CORRELATED_INCIDENTS ||--o| CASES : "escalated_to"
  CASES ||--o{ APPROVAL_QUEUE : "triggers_hitl"
  IOC_WATCHLIST ||--o{ IOC_SWEEPS : "swept_over"
  RTR_SESSIONS ||--o{ RTR_COMMANDS : "executes"
  ALERTS {
    DateTime64 ts
    String alert_id
    String source_ip
    String src_ip
    String dst_ip
    String proc_cmd
    String kernel_syscall
    String kernel_exe
    String ioa_id
  }
  RTR_SESSIONS {
    String session_id
    String sensor_id
    String operator
    String cwd
    String status
  }
  RTR_COMMANDS {
    String cmd_id
    String session_id
    String command
    String tier
    Int32 exit_code
    String policy_decision
  }
  CASES {
    String case_id
    String tenant_id
    String severity
    String status
    UInt32 sla_minutes
  }
```

---

## Kamus Sintaks Simple Search DSL

| Sintaks | Arti & Kolom ClickHouse | Contoh |
| :--- | :--- | :--- |
| `<kata kunci>` | Pencarian bebas di `det_title`, `rule_description`, `proc_cmd`, `full_log` | `telegram` |
| `source:<ip\|tipe>` | Filter pengirim (`ndr`, `endpoint`, `syslog`, atau IP sensor pengirim) | `source:10.100.31.101` |
| `ip:<ipv4>` | Cocokkan `src_ip`, `dst_ip`, atau `source_ip` | `ip:10.100.22.35` |
| `sev:<level>` | Filter tingkat keparahan (`critical` ≥12, `high` ≥8, `medium` ≥5, `low`) | `sev:critical` |
| `risk:>=<skor>` | Filter skor risiko NDR (`det_risk_score`) | `risk:>=70` |
| `mitre:<id>` | Filter teknik MITRE ATT&CK pada array `mitre_ids` | `mitre:T1071` |
| `rule:<id>` | Filter ID rule spesifik | `rule:102013` |
| `cat:<kategori>` | Filter kategori deteksi CEF / rule group | `cat:sec.c2` |

=== "Contoh Pencarian NDR"
    ```text
    source:ndr risk:>=70 sev:high
    source:10.100.31.101 cat:sec.c2
    ```

=== "Contoh Pencarian Endpoint & Kernel"
    ```text
    source:endpoint sudo
    source:endpoint rule:102013
    mitre:T1059.001
    ```

!!! note "Pemisahan IP dan MAC ExtraHop"
    Deteksi jaringan Layer-2 tetap mempertahankan `src_mac`/`dst_mac` pada kolom MAC tersendiri sehingga kolom `src_ip`/`dst_ip` tidak pernah tercampur alamat MAC saat melakukan korelasi RBA maupun IOC Sweep.
