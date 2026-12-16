# Referensi API, 19 MCP Tools & Panduan Docs-as-Code

## 1. Endpoint Utama `/virtus-api/*`

Semua endpoint memerlukan sesi terautentikasi (cookie login console) kecuali webhook ber-token internal.

| Kategori | Method & Endpoint | Fungsi |
| :--- | :--- | :--- |
| **Search & Timeline** | `GET /virtus-api/search?q=&range=24h` | Pencarian ClickHouse cepat + bucket histogram stacked WIB |
| **EDR & Commands** | `GET /virtus-api/edr/agents` | Daftar sensor EDR aktif/offline dalam WIB |
| | `POST /virtus-api/edr/installer-command` | Generator perintah bootstrap Windows/Linux/macOS |
| | `GET /virtus-api/edr/processes?q=&host=&range=30d` | Eksplorasi command-line tereksekusi per host |
| | `POST /virtus-api/edr/agents/<id>/isolate` | Ajukan isolasi host ke HITL Approval Queue |
| **Behavioral IOA** | `GET/POST /virtus-api/ioa/rules` | Daftar / tambah / edit signature IOA |
| | `POST /virtus-api/ioa/scan` | Pindai perilaku IOA terhadap histori ClickHouse |
| **Correlations & Sigma** | `GET/POST /virtus-api/correlations/rules` | Manajemen rule retrospeksi |
| | `POST /virtus-api/correlations/retrospect` | Jalankan retrospeksi & simpan `correlated_incidents` |
| | `POST /virtus-api/sigma/parse` & `.../correlations/dry-run` | Konversi Sigma YAML & simulasi 30 hari |
| | `GET /virtus-api/entities/risk` & `GET /virtus-api/graph` | Skor RBA entitas & Attack Graph SVG |
| **IOCs & Cases** | `GET/POST /virtus-api/iocs` & `POST .../iocs/sweep` | Watchlist & sweep historis STIX/MISP/CSV |
| | `GET/POST /virtus-api/cases` & `POST .../cases/from-incident` | Manajemen Case & MTTA/MTTR SLA |
| **HTML Reports** | `GET/POST /virtus-api/reports/executive.html` | Laporan eksekutif HTML berlogo Virtus (per tenant) |
| | `GET /virtus-api/reports/case/<cid>.html` | Laporan forensik Case HTML + Attack Graph + Print PDF |
| **Skills & Agents** | `GET/POST/DELETE /virtus-api/skills` | Manajemen playbook `SKILL.md` |
| | `GET/POST/DELETE /virtus-api/agents` & `POST .../agents/<id>/run` | Studio pembuatan & eksekusi Custom AI Agents |
| **Governance & Audit** | `GET/POST /virtus-api/tenants/<tid>/governance` | Kustomisasi Policy & Compliance per perusahaan |
| | `GET /virtus-api/compliance` & `GET /virtus-api/audit/verify` | Skor kepatuhan & verifikasi integritas SHA-256 |

---

## 2. Daftar 19 Read-Only MCP Tools (`/virtus-mcp`)

| No | Tool Name | Ringkasan |
| :---: | :--- | :--- |
| 1 | `search_alerts` | Pencarian Simple Search ClickHouse |
| 2 | `get_host_timeline` | Timeline alert 24 jam per host IP |
| 3 | `list_extrahop_detections` | Daftar deteksi NDR ExtraHop Reveal(x) |
| 4 | `lookup_threat_intel` | Cek reputasi IP/domain (VT, AbuseIPDB, OTX + cache) |
| 5 | `pull_seam_context` | Tarik konteks on-demand lintas Seam aktif |
| 6 | `get_mitre_matrix` | Matriks cakupan MITRE ATT&CK 14 taktik |
| 7 | `get_soc_metrics` | Metrik KPI 24h, pending HITL, & anggaran AI FinOps |
| 8 | `list_skills` | Daftar file playbook `SKILL.md` |
| 9 | `read_skill` | Baca isi file playbook `SKILL.md` |
| 10 | `run_retrospection` | Jalankan korelasi historis lintas-sumber dalam WIB |
| 11 | `list_cases` | Daftar Case insiden beserta MTTA/MTTR SLA |
| 12 | `get_entity_risk_scores` | Peringkat skor RBA entitas berisiko |
| 13 | `run_ioc_sweep` | Sapu mundur IOC watchlist terhadap histori ClickHouse |
| 14 | `get_compliance_posture` | Evaluasi skor kepatuhan per tenant |
| 15 | `list_edr_agents` | Inventori sensor endpoint Virtus EDR |
| 16 | `search_process_commands` | Pencarian perintah command-line endpoint |
| 17 | `scan_behavioral_ioas` | Evaluasi signature Behavioral IOA |
| 18 | `list_custom_agents` | Daftar Custom AI Agents beserta skill & tool-nya |
| 19 | `get_tenant_governance` | Profil kebijakan & framework regulasi per perusahaan |

---

## 3. Memelihara Dokumentasi (Docs-as-Code)

Sumber Markdown dokumentasi ini tersimpan di server pada direktori `/opt/virtus-siem/docs-src/` (`mkdocs.yml` + folder `docs/*.md`), sedangkan hasil kompilasi statis HTML disajikan Nginx di `/var/www/virtus-docs/`.

Untuk memperbarui dokumentasi setelah menambah fitur baru:
1. Edit atau tambahkan file Markdown di `/opt/virtus-siem/docs-src/docs/`.
2. Perbarui struktur menu di `mkdocs.yml` jika menambah halaman baru.
3. Build ulang static site dengan `mkdocs build --strict -d /var/www/virtus-docs/`.
