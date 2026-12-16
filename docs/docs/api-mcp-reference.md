# Referensi REST API, 26 MCP Tools & Arsitektur Docs

RastroSOC menyediakan **REST API terautentikasi** untuk otomasi internal, Cloud/K8s ingestion, Exposure Management, dan SOAR, serta **MCP Server JSON-RPC 2.0 Read-Only (`/rastro-mcp`)** agar klien AI desktop (*Claude Desktop, Gemini CLI, Codex*) dapat menginspeksi seluruh telemetri secara aman.

---

## Protokol Komunikasi MCP Server (Read-Only JSON-RPC 2.0)

```mermaid
sequenceDiagram
  autonumber
  participant CLI as Desktop AI Client (Claude / Gemini / Codex)
  participant MCP as /rastro-mcp (Bearer Auth Guard)
  participant CH as ClickHouse OLAP (21 ZSTD Tables)
  participant EXP as Exposure, PQC & SOAR Engine
  participant AUD as SHA-256 Audit Ledger

  CLI->>MCP: POST initialize / tools/list
  MCP-->>CLI: Daftar 26 Read-Only Tools & SKILL.md Resources
  CLI->>MCP: POST tools/call (search_alerts / get_exposure_summary / list_soar_playbooks)
  MCP->>CH: Query terparameter FINAL (WIB formatted)
  MCP->>EXP: Tarik summary CVEs, Drifts & Playbooks
  MCP->>AUD: Log mcp_tool_call (ALLOW_TIER0_READ)
  MCP-->>CLI: Hasil JSON terstruktur
```

---

## Ringkasan REST API Utama (`/rastro-api/*`)

| Endpoint | Method | Fungsi |
| :--- | :---: | :--- |
| `/rastro-api/health` | `GET` | Status ClickHouse, rasio kompresi storage, Rust Ingestor RSS, budget & approvals |
| `/rastro-api/search` | `GET` | Simple Search DSL + bucket WIB timeline |
| `/rastro-api/edr/agents` & `/telemetry` | `GET` | Inventori armada EDR + Rust sensor (`rust_agent_online`) & telemetry kernel |
| `/rastro-api/agent/exposure` & `/events` | `POST` | Telemetry Exposure/SBOM/CIS dan event FIM/Persistence dari `rastro-agent` |
| `/rastro-api/agent/self-update` | `POST` | Push update binary terverifikasi SHA-256 ke Rust sensors online |
| `/rastro-api/exposure/summary` & `/assets` & `/findings` | `GET` | KPI, daftar aset & temuan CVE/CIS/OpenPort terprioritas KEV+EPSS |
| `/rastro-api/exposure/scan/agent` & `/scan/network` | `POST` | Scan on-demand via Rust RTR atau Defensive Network/TLS/HTTP Probe (RFC1918) |
| `/rastro-api/exposure/drifts` & `/drifts/check` | `GET/POST` | Daftar dan evaluasi Exposure Drift (`EXP-DRIFT`) |
| `/rastro-api/exposure/import` & `/remediate` | `POST` | Import Nuclei/Trivy/SARIF & antrekan perbaikan ke HITL Approval Queue |
| `/rastro-api/pqc/summary` & `/audits` & `/scan` & `/cbom` | `GET/POST` | Audit Kesiapan Quantum (TLS 1.3 ML-KEM / SSH / Host CBOM) & Export CycloneDX 1.6 |
| `/rastro-api/cwpp/workloads` & `/k8s-daemonset` | `GET` | Inventori container/pod CWPP & generator YAML DaemonSet Kubernetes pre-filled |
| `/rastro-api/ingest/k8s-audit` & `/serverless` & `/cloud-identity` | `POST` | Webhook ingest Kubernetes Audit, Serverless, dan Entra/Workspace/CloudTrail |
| `/rastro-api/playbooks` & `/<id>/run` & `/runs` | `GET/POST` | Manajemen YAML SOAR playbooks, dry-run/eksekusi & riwayat |
| `/rastro-api/ticketing/config` & `/cloud/config` | `GET/POST` | Konfigurasi Jira/ServiceNow/TheHive & Cloud Identity pollers |
| `/rastro-api/rtr/sessions` & `/rtr/exec` | `GET/POST` | Sesi interaktif & eksekusi perintah Real Time Response |
| `/rastro-api/cases` & `/approvals` & `/audit/verify` | `GET/POST` | Manajemen Case SLA, HITL Approvals & verifikasi SHA-256 Audit Ledger |

---

## Daftar Lengkap 29 MCP Tools (`/rastro-mcp` & Scoped `/rastro-mcp/<domain>`)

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
| 20 | `get_exposure_summary` | KPI Exposure Management (aset, KEV terbuka, skor hardening & risiko) |
| 21 | `list_exposure_findings` | Daftar temuan CVE, CIS posture, open port & TLS terprioritas |
| 22 | `list_exposure_drifts` | Riwayat perubahan permukaan serangan (`new_exposed_port`, `new_kev_cve`, `cis_regression`) |
| 23 | `list_soar_playbooks` | Daftar YAML SOAR playbooks aktif dan riwayat eksekusi terakhir |
| 24 | `list_cloud_k8s_alerts` | Daftar alert Kubernetes Audit, Serverless, dan Cloud Identity terbaru |
| 25 | `get_pqc_audit_summary` | Ringkasan kesiapan Post-Quantum Cryptography (NIST FIPS 203/204/205) & risiko HNDL teratas |
| 26 | `list_cwpp_workloads` | Inventori container & pod Kubernetes/Docker yang diaudit oleh `rastro-agent` CWPP |
| 27 | `search_rag_docs` | Pencarian semantik/kata kunci pada RAG Knowledge Base (`rastrosoc.rag_chunks`) |
| 28 | `web_search_intel` | Fallback Live Internet Intelligence (NVD API v2, OSV.dev, Bing RSS, GitHub Advisories) |
| 29 | `get_unified_platform_report` | Ringkasan laporan lintas modul SIEM, EDR, Exposure, CWPP, PQC, dan Governance |

### Endpoint Integrasi, Auth Dinamis & Model Discovery
- `POST /rastro-api/auth/test-connector` & `POST /rastro-api/seams/<sid>/test-auth` — Pengujian token acquisition **OAuth 2.0**, **Static Token / Custom Header / Basic**, dan **Session / Rotating Token** (dengan auto-refresh & single-retry on HTTP 401).
- `GET /rastro-api/ai/models` & `POST /rastro-api/ai/models/discover` — Penemuan model `/v1/models` (atau Ollama `/api/tags`) otomatis sebagai single source of truth untuk AI Settings & L1–L3 Agent Studio.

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
