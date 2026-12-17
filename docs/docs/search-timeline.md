# Fast Search, Timeline WIB & Arsitektur ClickHouse

Halaman **Fast Search** menggantikan query bahasa lama yang kompleks dengan **Simple Search DSL** di atas database analitik kolom **ClickHouse**, dilengkapi **Histogram Volume Alert (WIB)** serta integrasi **Slide-Over Forensic Drawer**.

---

## Pipeline Ingesti Zero-Loss (NATS JetStream + Rust) hingga Kueri WIB

```mermaid
sequenceDiagram
  autonumber
  participant SRC as NDR / EDR / Auditd / API Ingest
  participant ING_P as rastro-ingestor (Producer v2.0.0)
  participant NATS as NATS JetStream (:4222)
  participant ING_C as rastro-ingestor (Consumer)
  participant DLQ as RASTRO_DLQ (rastro.dlq.telemetry)
  participant CH as ClickHouse OLAP (UTC Storage)
  participant API as Rastro Search API
  participant UI as Console & Histogram (WIB UTC+7)

  SRC->>ING_P: Kirim syslog CEF (:5514), alerts.json, atau /rastro-api/ingest/*
  ING_P->>ING_P: Ekstrak src_ip, dst_ip, MAC, proc_cmd & kernel_*
  ING_P->>NATS: Publish durable PubAck (RASTRO_TELEMETRY)
  ING_P->>ING_P: Persist alerts.json offset hanya setelah PubAck sukses
  NATS->>ING_C: Pull batch (hingga 500 rows) oleh consumer ch_ingestor
  alt ClickHouse Online
    ING_C->>CH: Batch INSERT JSONEachRow ke rastrosoc.alerts
    ING_C->>NATS: +ACK batch
  else ClickHouse Restart / Transient Error
    ING_C->>NATS: -NAK exponential backoff (retry_count++) — nol event hilang
  else Payload Poison-Pill / Malformed (4xx)
    ING_C->>DLQ: Quarantine pesan invalid + reason + +TERM
  end
  UI->>API: GET /rastro-api/search?q=source:ndr sev:high&range=24h
  API->>CH: Parameterized SQL Query + toTimezone(ts, 'Asia/Jakarta')
  CH-->>API: Hasil hit + 24 bucket timeline WIB
  API-->>UI: Render tabel + Stacked SVG Bar Chart WIB
```

---

## Migrasi Skema ClickHouse Berversi & Optimasi Storage

Skema ClickHouse (`rastrosoc` — 29 tabel) kini dikelola melalui file migrasi SQL idempoten bernomor di `clickhouse/migrations/` yang dicatat pada tabel `rastrosoc.schema_migrations`:

| Migrasi | Cakupan & Optimasi |
| :--- | :--- |
| `0001_init.sql` | Tabel inti SIEM/EDR (`alerts`, `ai_advisories`, `approval_queue`, `cases`, `audit_ledger`, `rtr_*`, `mitre_coverage`, dll.) |
| `0002_exposure_pqc_cwpp.sql` | Tabel Exposure Management, CIS hardening, PQC/CBOM (`exposure_pqc_audit`), dan Hybrid CWPP (`cwpp_workloads`) |
| `0003_workflows_rag_artifacts.sql` | Tabel Agentic SOC Workflows (`triage_state`, `deep_hunts`, `report_snapshots`, `slide_decks`, `rag_documents`, `rag_chunks`) |
| `0004_async_jobs_and_optimizations.sql` | Tabel `rastrosoc.async_jobs`, codec kompresi `ZSTD(3)`/`ZSTD(6)`, skip indexes, dan `ttl_only_drop_parts = 1` |

```bash
# Cek status migrasi, dry-run, atau terapkan ke ClickHouse:
python3 clickhouse/migrate.py --status
python3 clickhouse/migrate.py --dry-run
python3 clickhouse/migrate.py
```

Metrik backpressure `rastro-ingestor` dapat dipantau real-time pada `http://127.0.0.1:9108/metrics` (`nats_connected`, `stream_pending`, `retry_count`, `current_backoff_ms`, `dlq_published`, `batches_flushed`, `rss_mb`).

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
