# Referensi REST API, 19 MCP Tools & Arsitektur Docs

RastroSOC menyediakan **REST API terautentikasi** untuk otomasi internal maupun SOAR, serta **MCP Server JSON-RPC 2.0 Read-Only (`/rastro-mcp`)** agar klien AI desktop (*Claude Desktop, Gemini CLI, Codex*) dapat menanyakan konteks keamanan secara aman.

---

## Protokol Komunikasi MCP Server (Read-Only JSON-RPC 2.0)

```mermaid
sequenceDiagram
  autonumber
  participant CLI as Desktop AI Client (Claude / Gemini / Codex)
  participant MCP as /rastro-mcp (Bearer Auth Guard)
  participant CH as ClickHouse OLAP & Behavioral IOA
  participant SM as Seam Registry (NDR/EDR/TI)
  participant AUD as SHA-256 Audit Ledger

  CLI->>MCP: POST initialize / tools/list
  MCP-->>CLI: Daftar 19 Read-Only Tools & SKILL.md Resources
  CLI->>MCP: POST tools/call (search_alerts / pull_seam_context / scan_behavioral_ioas)
  MCP->>CH: Query terparameter (WIB formatted)
  MCP->>SM: Tarik konteks seam on-demand
  MCP->>AUD: Log mcp_tool_call (ALLOW_TIER0_READ)
  MCP-->>CLI: Hasil JSON terstruktur
```

---

## Ringkasan REST API Utama (`/rastro-api/*`)

| Endpoint | Method | Fungsi |
| :--- | :---: | :--- |
| `/rastro-api/health` | `GET` | Status ClickHouse, model AI, phase mode, FinOps budget & pending approvals |
| `/rastro-api/search` | `GET` | Simple Search DSL + 24/N bucket WIB timeline |
| `/rastro-api/edr/agents` | `GET` | Daftar sensor EDR terdaftar beserta status keepalive WIB |
| `/rastro-api/edr/agents/<id>/telemetry` | `GET` | Riwayat perintah, kernel syscall & Falcon Process Tree per sensor |
| `/rastro-api/edr/process-tree` | `GET` | Grafik serangan & pohon proses interaktif 5-tahap |
| `/rastro-api/edr/processes` | `GET` | Pencarian command-line & kernel syscall lintas armada sensor |
| `/rastro-api/rtr/sessions` | `GET/POST` | Daftar atau buka sesi interaktif RTR ke sensor |
| `/rastro-api/rtr/exec` | `POST` | Eksekusi perintah RTR dengan RBAC, Safe-Stop & guardrail |
| `/rastro-api/rtr/history` & `/rtr/scripts` | `GET/POST` | Riwayat perintah RTR (WIB) & pengelolaan Cloud Scripts |
| `/rastro-api/rtr/callback` | `POST` | Webhook internal hasil eksekusi dari responder endpoint |
| `/rastro-api/ioa/rules` & `/ioa/scan` | `GET/POST` | Manajemen & pemindaian 13+ Behavioral IOA |
| `/rastro-api/correlations/retrospect` & `/incidents` | `GET/POST` | Retrospection scan & daftar cerita serangan terhubung |
| `/rastro-api/cases` & `/reports/executive.html` | `GET/POST` | Manajemen Case SLA & ekspor laporan HTML/PDF berlogo Rastro |
| `/rastro-api/approvals` & `/approvals/<id>/decide` | `GET/POST` | Antrean & persetujuan Human-in-the-Loop (HITL) |
| `/rastro-api/tenants/<id>/governance` & `/compliance` | `GET/POST` | Kustomisasi framework & matriks kepatuhan per perusahaan |
| `/rastro-api/audit/verify` | `GET` | Verifikasi matematis integritas SHA-256 Audit Ledger |

---

## Daftar Lengkap 19 MCP Tools (`/rastro-mcp`)

| # | Nama Tool | Deskripsi |
| :-: | :--- | :--- |
| 1 | `search_alerts` | Cari log ClickHouse memakai Simple Search DSL |
| 2 | `get_host_timeline` | Timeline 24 jam untuk satu alamat IP host |
| 3 | `list_extrahop_detections` | Daftar deteksi NDR ExtraHop terbaru dengan filter `min_risk` |
| 4 | `lookup_threat_intel` | Cek reputasi IP/domain pada cache VirusTotal, AbuseIPDB & OTX |
| 5 | `pull_seam_context` | Tarik konteks real-time lintas Seam (NDR, EDR, Identity, CDR, TI) |
| 6 | `get_mitre_matrix` | Matriks cakupan MITRE ATT&CK 14 taktik |
| 7 | `get_soc_metrics` | KPI SOC 24h, pending approvals & status budget FinOps |
| 8 | `list_skills` | Daftar seluruh SOP `SKILL.md` tersedia |
| 9 | `read_skill` | Baca isi SOP `SKILL.md` tertentu |
| 10 | `run_retrospection` | Jalankan korelasi historis lintas sumber |
| 11 | `list_cases` | Daftar incident cases beserta status SLA & MTTA/MTTR |
| 12 | `get_entity_risk_scores` | Leaderboard skor RBA entitas |
| 13 | `run_ioc_sweep` | Sapuan historis daftar IOC watchlist |
| 14 | `get_compliance_posture` | Evaluasi kepatuhan ISO 27001, NIST CSF 2.0, UU PDP, OJK |
| 15 | `list_edr_agents` | Inventori sensor EDR & status online WIB |
| 16 | `search_process_commands` | Pencarian argumen command-line & syscall kernel |
| 17 | `scan_behavioral_ioas` | Pemindaian tanda perilaku IOA pada telemetri |
| 18 | `list_custom_agents` | Daftar Custom AI Agents & playbook terikat |
| 19 | `get_tenant_governance` | Profil Policy Gate & kepatuhan khusus tenant |

=== "Contoh Konfigurasi MCP Client"
    ```json
    {
      "mcpServers": {
        "rastrosoc": {
          "url": "https://10.100.31.111/rastro-mcp",
          "headers": {
            "Authorization": "Bearer <MCP_API_TOKEN>"
          }
        }
      }
    }
    ```
