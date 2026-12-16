# Virtus Enterprise SIEM & Agentic SOC

Selamat datang di dokumentasi resmi **Virtus SIEM & Agentic SOC Platform** — sistem analitik keamanan terpadu berbasis **ClickHouse**, **ExtraHop Reveal(x) NDR**, **Virtus EDR**, **Behavioral IOA**, **MITRE ATT&CK 14-Tactic Matrix**, dan **AI SOC Agent Studio** dengan tata kelola **Human-in-the-Loop (HITL)** dan zona waktu seragam **WIB (Asia/Jakarta, UTC+7)**.

---

## Arsitektur Singkat

```text
  [ExtraHop NDR (CEF/Syslog 514)] ──┐
  [Virtus EDR Sensors (Win/Lin/Mac)]├─▶ [Correlation & IOA Engine] ─▶ [ClickHouse OLAP]
  [Syslog / Firewall / Server Logs] ─┘                                        │
                                                                              ▼
  [Pull Seam Registry: NDR · EDR · Identity · CDR · TI] ──────▶ [Virtus AI Agents & Console UI]
                                                                              │
                                                                              ▼
                                                        [HITL Approval Gate ─▶ Firewall/EDR Connectors]
```

## Akses Portal & Layanan

| Komponen | URL / Port | Keterangan |
| :--- | :--- | :--- |
| **Virtus SIEM Console** | `https://10.100.31.111/virtus/` | Dashboard utama SOC, Search, EDR, Cases & AI |
| **Docs Portal (Docs-as-Code)** | `https://10.100.31.111/virtus-docs/` | Dokumentasi interaktif berbasis MkDocs Material |
| **MCP Server (Read-Only)** | `https://10.100.31.111/virtus-mcp` | JSON-RPC 2.0 untuk Claude Desktop / Gemini CLI / Codex (`19` tools) |
| **Sensor Enrollment & Telemetry** | `1515/TCP` & `1514/TCP` | Pendaftaran otomatis sensor EDR & pengiriman log terenkripsi |
| **NDR / Syslog Collector** | `514/TCP` & `514/UDP` | Penerimaan deteksi CEF ExtraHop & perangkat jaringan |

!!! info "Standar Waktu & Audit"
    Seluruh grafik timeline, tabel alert, kasus investigasi, dan laporan ekspor HTML/PDF menggunakan zona waktu **WIB (`Asia/Jakarta`, UTC+7)**, sedangkan integritas log internal dijaga melalui **SHA-256 Hash-Chained Audit Ledger**.
