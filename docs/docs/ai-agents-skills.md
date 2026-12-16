# AI Advisor, SKILL.md Studio, Custom AI Agents & MCP

Menu **AI Advisor & Briefs** mengintegrasikan **SOC Copilot**, **SKILL.md Playbook Studio**, **Custom AI Agent Studio**, dan integrasi **MCP Desktop Client**.

---

## 1. SOC Copilot Chat & FinOps Token Hygiene

- Pilih playbook SOP dari dropdown di kanan atas panel Copilot, lalu ajukan pertanyaan investigasi.
- Seluruh jawaban dirender sebagai **HTML terstruktur**, lengkap dengan metadata badge (Model, Token, Estimasi Biaya USD, Latency) tanpa teks mentah yang mengganggu.
- Setiap pemanggilan LLM tunduk pada **AI FinOps Circuit Breaker** di Settings (`daily_budget_usd` & `daily_token_limit`) serta **Deduplication Cache**.

---

## 2. Menambah & Mengelola SOP (`SKILL.md` Studio)

Anda dapat menambah prosedur SOP baru kapan saja di panel **SOC SOP Playbooks (SKILL.md Studio)**:

1. **Buat dari Starter Template:** Isi nama skill (mis. `ransomware-ir`), pilih salah satu dari 4 template (*Alert Triage SOP*, *EDR & IOA Hunt SOP*, *Ransomware Containment*, *Compliance Audit SOP*), lalu klik **+ Create Skill**.
2. **Upload File `.md`:** Klik **Upload .md** untuk mengunggah file playbook Markdown dari komputer Anda.
3. **Edit / Hapus:** Pilih skill di dropdown, edit kontennya lalu klik **Save Skill** atau **Delete Skill**.

Setiap file tersimpan di `/opt/virtus-siem/skills/<nama>.md` dan otomatis terekspos melalui MCP `resources/list`.

---

## 3. Membuat & Menjalankan Custom AI Agent

Panel **Custom AI Agent Studio** memungkinkan tim membuat agent spesialis sendiri tanpa mengubah kode backend:

| Pengaturan Agent | Penjelasan |
| :--- | :--- |
| **Model Slot** | `triage` (hemat/cepat), `investigation` (penalaran mendalam), atau `local_private` (Ollama on-prem) |
| **Tenant Scope** | `*` untuk semua perusahaan atau ID tenant spesifik (mis. `bank-demo`) |
| **Bound SKILL.md** | Pilih 1 atau lebih SOP yang wajib dipatuhi agent |
| **Allowed Tools** | Batasi hak akses read-only tool (`search_alerts`, `list_edr_agents`, `search_process_commands`, `scan_behavioral_ioas`, `run_retrospection`, `get_entity_risk_scores`, `run_ioc_sweep`, `get_mitre_matrix`, `list_cases`, `get_compliance_posture`, `pull_seam_context`) |
| **System Prompt** | Instruksi peran, batasan, dan kriteria eskalasi agent |

Klik **Save Custom Agent**, lalu klik **Run** pada baris agent untuk menjalankannya secara interaktif dengan prompt khusus.

---

## 4. Menghubungkan Claude Desktop / Gemini CLI / Codex via MCP

Salin snippet **Desktop AI Client MCP Config (Phase 1 Read-Only)** di sisi kanan halaman ke konfigurasi AI client Anda (`https://10.100.31.111/virtus-mcp` dengan header `Authorization: Bearer <MCP_TOKEN>`).
AI client eksternal langsung dapat mengakses **19 read-only MCP tools** dan seluruh `SKILL.md` resources.
