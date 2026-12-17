# Governance per Perusahaan, HITL, MSSP & Watchdog

Setiap perusahaan/tenant di **RastroSOC** memiliki kebijakan otonom: batas SLA, residensi data AI, daftar *Protected Assets*, framework kepatuhan, serta gerbang persetujuan manusia (**Human-in-the-Loop / HITL**) sebelum aksi respons dieksekusi ke firewall maupun EDR.

---

## Alur Persetujuan Human-in-the-Loop (HITL) & Eksekusi Live

```mermaid
sequenceDiagram
  autonumber
  participant AG as AI Agent / Operator RTR
  participant PG as Policy Gate (Protected Assets & Safe-Stop)
  participant Q as ClickHouse approval_queue
  participant TG as Telegram Inline Card / Console Queue
  participant HM as Containment Approver (Human)
  participant CN as Live Connectors (FortiGate/PaloAlto/MikroTik/EDR)
  participant AL as SHA-256 Audit Ledger

  AG->>PG: Usul aksi containment (block_ip / isolate_host)
  alt Safe-Stop ON atau Target di Protected Assets
    PG-->>AG: BLOCKED_BY_POLICY / SAFE_STOP
    PG->>AL: Catat penolakan hash-chained
  else Lolos Policy Gate
    PG->>Q: Simpan item PENDING + batas TTL
    Q->>TG: Kirim kartu Approve / Reject ke Telegram & UI
    HM->>Q: Approve + Human Verdict (True/False Positive)
    Q->>CN: Eksekusi aksi (live / manual_only policy)
    Q->>AL: Catat keputusan + Shadow Eval Scorecard
  end
```

---

## Kebijakan & Compliance Matrix per Perusahaan (MSSP)

```mermaid
flowchart TB
  TEN["Pilih Tenant Perusahaan"] --> PRE["Terapkan Industry Preset<br/>Banking FSI · Gov BSSN · Healthcare · SaaS"]
  PRE --> POL["Atur Policy Parameter<br/>SLA Critical/High · Data Residency · Max Containment/h"]
  PRE --> FWS["Aktifkan Framework Kepatuhan (11 Frameworks · 63 Kontrol Live)<br/>ISO 27001 · NIST CSF 2.0 · CIS v8 · SOC 2 · PCI-DSS · NIST 800-53 · HIPAA · GDPR/NIS2 · UU PDP/BSSN · OJK POJK 11 · NIST PQC/CNSA 2.0"]
  FWS --> CUST["Tambah Custom Company Controls<br/>(Auto-Check ClickHouse/Audit atau Manual Attestation)"]
  POL --> EVAL["Live Compliance Posture Matrix (% Pass/Warn/Gap)"]
  CUST --> EVAL
```

### Industry Presets Tersedia
| Preset ID | Target Industri | Framework Default | Residensi AI |
| :--- | :--- | :--- | :--- |
| `fsi_banking` | Perbankan & Jasa Keuangan | OJK POJK 11/2022, PCI-DSS 4.0, ISO 27001, NIST CSF 2.0, UU PDP | Dapat dikunci ke `local_only` |
| `government_bssn` | Pemerintahan & BUMN | UU PDP 27/2022 & BSSN, ISO 27001, NIST CSF 2.0 | `local_only` (Air-Gapped) |
| `healthcare` | Rumah Sakit & Healthtech | HIPAA, UU PDP 27/2022, ISO 27001 | Cloud / Local |
| `enterprise_saas` | Startup & Enterprise SaaS | SOC 2 Type II, ISO 27001, NIST CSF 2.0 | Cloud + Local Allowed |

---

## Sensor Heartbeat Watchdog & Auto-Retrospection Daemon

Layanan `rastro-scheduler` memantau seluruh sumber log secara berkala:
- **ONLINE:** Event diterima dalam ambang batas normal (default `< 30` menit).
- **DEGRADED:** Hening antara `1×` hingga `2×` ambang batas silence.
- **SILENT:** Tidak mengirim log melebihi `2×` ambang batas — memberi peringatan di Overview & Console Watchdog.
- **RBAC Roles:** `admin`, `containment_approver`, `tier1_analyst`, `executive_readonly`.
