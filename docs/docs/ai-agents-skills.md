# AI Advisor, Custom Agents & SKILL.md Studio

Rastro menggabungkan **AI Copilot**, **Custom Agent Studio**, dan **SKILL.md SOP Playbooks** yang dioptimalkan biaya (*FinOps*) agar organisasi tetap aman menuju SOC otonom tanpa pembengkakan token API.

---

## Arsitektur 3 Fase Adopsi Agentic SOC

```mermaid
flowchart LR
  P1["Phase 1: Analyst Assist\nRead-Only MCP (19 Tools)\nDesktop Claude / Gemini / Codex"] -->|"Validasi Akurasi"| P2["Phase 2: Agentic Pilot\nAuto-Triage + Dedup Cache\nWajib Persetujuan Manusia (HITL)"]
  P2 -->|"Evaluasi Shadow Scorecard"| P3["Phase 3: Production SOC\nAuto Tier-1 + Dual-Approve Tier-2\nContinuous Adversarial Validation"]
```

---

## Optimasi Token, 2-Stage Pipeline & FinOps Circuit Breaker

```mermaid
flowchart TD
  AL["Alert Masuk / Hook"] --> DEDUP{"Dedup Cache\nTTL 900s?"}
  DEDUP -->|"Cache Hit"| SKIP["Lewati Panggilan LLM ($0)"]
  DEDUP -->|"Baru"| BUD{"FinOps Budget\n< Daily USD & Token Cap?"}
  BUD -->|"Melebihi Cap"| LOC{"Ollama Lokal\nAktif?"}
  LOC -->|"Ya"| OLL["Fallback Air-Gapped Ollama"]
  LOC -->|"Tidak"| PAUSE["Circuit Breaker Pause"]
  BUD -->|"Aman"| ST1["Stage 1: Triage Slot (Model Hemat)\nKlasifikasi Verdict + Confidence"]
  ST1 -->|"Level >= 10 atau Investigasi"| ST2["Stage 2: Investigation Slot\nPull Seams + SKILL.md + Usul HITL"]
  ST1 -->|"Low Risk"| DONE["Simpan Advisory ke ClickHouse"]
  ST2 --> DONE
```

---

## Custom AI Agents & SKILL.md Playbooks

Di **AI Advisor & Studio**, buka sub-tab:
1. **SKILL.md Playbooks:** Pilih template (*Alert Triage SOP*, *EDR & IOA Hunt SOP*, *Ransomware Containment*, *Compliance Audit SOP*) atau unggah file `.md` SOP perusahaan Anda.
2. **Custom AI Agents:** Buat agent baru dengan memilih:
   - **Model Slot:** `triage`, `investigation`, atau `local_private` (Ollama air-gapped).
   - **Tenant Scope:** `*` untuk semua perusahaan atau spesifik satu tenant MSSP.
   - **Bound Skills & Read-Only Tools:** Pilih playbook `SKILL.md` dan daftar tool read-only (`search_alerts`, `pull_seam_context`, `scan_behavioral_ioas`, `search_process_commands`, `get_compliance_posture`).

!!! info "Keamanan Data AI (Data Residency)"
    Tenant dengan kebijakan ketat (misalnya Perbankan atau Pemerintahan) dapat mengaktifkan **Local Private Only (Air-Gapped)** di *Governance & MSSP* sehingga seluruh prompt investigasi hanya diarahkan ke endpoint **Ollama lokal** tanpa pernah keluar ke cloud LLM eksternal.
