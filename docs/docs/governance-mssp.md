# Policy, Multi-Tenant MSSP Governance, HITL, Watchdog & Connectors

## 1. Kustomisasi Policy & Governance per Perusahaan (Tenant)

Setiap klien/perusahaan dapat memiliki standar regulasi dan aturan respons berbeda di menu **Compliance & MSSP**:

1. **Tambah Perusahaan (Tenant):** Isi nama perusahaan, daftar CIDR subnet (mis. `10.200.0.0/16`), dan target SLA bawaan di panel **Multi-Tenant MSSP Workspace**.
2. **Pilih Tenant di Customizer:** Pilih perusahaan pada dropdown `#gov-ten-sel`.
3. **Terapkan Industry Preset 1-Klik (Opsional):**
   - `fsi_banking`: **OJK POJK 11/2022 + PCI-DSS 4.0 + ISO 27001 + UU PDP**, SLA kritis `15m`, wajib **Dual Approval Tier 2**, residensi AI `local_only`.
   - `government_bssn`: **UU PDP 27/2022 & BSSN + ISO 27001 + NIST CSF 2.0**, residensi `local_only`.
   - `healthcare`: **UU PDP + HIPAA + ISO 27001**.
   - `enterprise_saas`: **NIST CSF 2.0 + SOC 2 Type II + ISO 27001**.
4. **Centang Framework & Kontrol Kustom:** Tambah kontrol spesifik perusahaan beserta evaluator otomatis (`audit_valid`, `min_sensors`, `ioa_enabled`, `ioc_active`, `hitl_enforced`, `mtta_under_sla`, atau `manual_pass`), lalu klik **Save Company Policy & Governance**.

---

## 2. Policy Gate & Human-in-the-Loop (HITL)

- Setiap aksi tulis/containment (Tier 2 seperti `block_ip`, `isolate_host`) diperiksa terhadap profil perusahaan aktif: **Safe-Stop**, **Protected Assets**, **Max Containment / Hour**, dan **Dual Approval**.
- Analyst menyetujui atau menolak di menu **HITL Approvals** atau langsung dari **Telegram Inline Buttons** jika `telegram_interactive_hitl` aktif.
- Seluruh keputusan dan skor keselarasan AI-vs-Manusia terekam di **Shadow Evaluation Scorecard** dan **SHA-256 Audit Ledger** (verifikasi via **Verify Audit Hash Chain**).

---

## 3. Live Containment Connectors

Di menu **Settings & Connectors**, tersedia 5 konektor integrasi respons (`FortiGate REST`, `Palo Alto NGFW`, `MikroTik RouterOS v7 REST`, `Virtus Endpoint Active Response`, `Generic SOAR/ITSM Webhook`). Masing-masing mendukung mode `dry_run` aman atau `live` eksekusi nyata serta tombol **Test**.

---

## 4. Automation Daemon & Sensor Watchdog

Service latar belakang `virtus-scheduler` berjalan otomatis:
- **Sensor Heartbeat Watchdog** (setiap 5 menit): mengecek waktu log terakhir setiap sensor IP (`ONLINE`, `DEGRADED`, `SILENT`) di menu **Watchdog & Jobs**.
- **Scheduled Auto-Retrospection** (setiap 15 menit): menjalankan korelasi historis 24 jam secara otomatis dan mengirim notifikasi jika terdapat kondisi darurat.
- **Role-Based Access Control (RBAC):** Mendukung pemisahan hak akses `containment_approver`, `tier1_analyst`, dan `executive_readonly`.
