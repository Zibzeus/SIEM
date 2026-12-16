# Referensi REST API, 19 MCP Tools & Arsitektur Docs

Virtus SIEM menyediakan **REST API terautentikasi** untuk otomasi internal maupun SOAR, serta **MCP Server JSON-RPC 2.0 Read-Only (`/virtus-mcp`)** agar klien AI desktop (*Claude Desktop, Gemini CLI, Codex*) dapat menanyakan konteks keamanan secara aman.

---

## Protokol Komunikasi MCP Server (Read-Only JSON-RPC 2.0)

```mermaid
sequenceDiagram
  autonumber
  participant CLI as Desktop AI Client (Claude / Gemini / Codex)
  participant MCP as /virtus-mcp (Bearer Auth Guard)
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

## Ringkasan REST API Utama (`/virtus-api/*`)

| Endpoint | Method | Fungsi |
| :--- | :---: | :--- |
| `/virtus-api/health` | `GET` | Status ClickHouse, model AI, phase mode, FinOps budget & pending approvals |
| `/virtus-api/search` | `GET` | Simple Search DSL + 24/N bucket WIB timeline |
| `/virtus-api/edr/agents` | `GET` | Daftar sensor EDR terdaftar beserta status keepalive WIB |
| `/virtus-api/edr/agents/<id>/telemetry` | `GET` | Riwayat perintah, kernel syscall & Falcon Process Tree per sensor |
| `/virtus-api/edr/process-tree` | `GET` | Grafik serangan & pohon proses interaktif 5-tahap |
| `/virtus-api/edr/processes` | `GET` | Pencarian command-line & kernel syscall lintas armada sensor |
| `/virtus-api/rtr/sessions` | `GET/POST` | Daftar atau buka sesi interaktif RTR ke sensor |
| `/virtus-api/rtr/exec` | `POST` | Eksekusi perintah RTR dengan RBAC, Safe-Stop & guardrail |
| `/virtus-api/rtr/history` & `/rtr/scripts` | `GET/POST` | Riwayat perintah RTR (WIB) & pengelolaan Cloud Scripts |
| `/virtus-api/rtr/callback` | `POST` | Webhook internal hasil eksekusi dari responder endpoint |
| `/virtus-api/ioa/rules` & `/ioa/scan` | `GET/POST` | Manajemen & pemindaian 13+ Behavioral IOA |
| `/virtus-api/correlations/retrospect` & `/incidents` | `GET/POST` | Retrospection scan & daftar cerita serangan terhubung |
| `/virtus-api/cases` & `/reports/executive.html` | `GET/POST` | Manajemen Case SLA & ekspor laporan HTML/PDF berlogo Virtus |
| `/virtus-api/approvals` & `/approvals/<id>/decide` | `GET/POST` | Antrean & persetujuan Human-in-the-Loop (HITL) |
| `/virtus-api/tenants/<id>/governance` & `/compliance` | `GET/POST` | Kustomisasi framework & matriks kepatuhan per perusahaan |
| `/virtus-api/audit/verify` | `GET` | Verifikasi matematis integritas SHA-256 Audit Ledger |

---

## Daftar Lengkap 19 MCP Tools (`/virtus-mcp`)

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
        "virtus-siem": {
          "url": "https://10.100.31.111/virtus-mcp",
          "headers": {
            "Authorization": "Bearer <MCP_API_TOKEN>"
          }
        }
      }
    }
    ```
