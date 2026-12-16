# Incident Cases, SLA Tracking & HTML/PDF Reports

Modul **Incident Cases** melacak siklus hidup investigasi insiden dari awal hingga resolusi beserta metrik **MTTA** (*Mean Time to Acknowledge*), **MTTR** (*Mean Time to Resolve*), batas **SLA per-Tenant**, serta generator laporan **HTML5 / Print-PDF berlogo resmi Virtus**.

---

## Siklus Hidup Case & Perhitungan SLA (WIB)

```mermaid
stateDiagram-v2
  [*] --> OPEN : Case dibuat manual / eskalasi dari Story
  OPEN --> INVESTIGATING : Analis mengambil alih (MTTA tercatat WIB)
  INVESTIGATING --> CONTAINED : Aksi isolasi / blokir HITL disetujui
  CONTAINED --> RESOLVED : Investigasi selesai (MTTR tercatat WIB)
  OPEN --> RESOLVED : False Positive / Closed langsung
  RESOLVED --> [*]

  note right of INVESTIGATING
    SLA Watchdog memeriksa batas
    sla_critical_minutes & sla_high_minutes
    sesuai kebijakan Tenant MSSP.
  end note
```

---

## Ekspor Laporan Resmi Berlogo Virtus

Setiap laporan HTML dihasilkan lengkap dengan CSS cetak (`@media print` untuk *Save as PDF*), grafik ringkasan, skor RBA entitas, teknik MITRE ATT&CK, catatan forensik **WIB**, dan **tanpa teks mentah** seperti `[Model: ... | Tokens: ...]`.

| Jenis Laporan | Endpoint | Konten Utama |
| :--- | :--- | :--- |
| **Executive Security Briefing (24h)** | `/virtus-api/reports/executive.html` | KPI 24 jam, Tren Alert WIB, RBA Top Entities, Deteksi NDR & IOA, Ringkasan Eksekutif AI & Compliance Score |
| **Forensic Case Report** | `/virtus-api/reports/case/<cid>.html` | Kronologi kasus WIB, MTTA/MTTR vs SLA, Bukti Command/NDR, Riwayat HITL Approvals & Catatan Analis |

=== "Buka & Cetak PDF dari Browser"
    1. Pada halaman **Incident Cases**, klik tombol **HTML / Print PDF** di baris case terkait (atau **Open HTML / PDF Report** di **AI Advisor**).
    2. Tekan `Ctrl+P` lalu pilih **Save as PDF** dengan opsi *Background graphics* aktif untuk hasil terbaik.

=== "Unduh via API (Automation)"
    ```bash
    curl -sk -b cookies.txt "https://10.100.31.111/virtus-api/reports/executive.html?range=24h&tenant_id=virtus-hq&download=1" -o virtus-exec-report.html
    ```
