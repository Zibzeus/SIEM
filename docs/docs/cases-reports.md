# Incident Cases, MTTA/MTTR SLA & Branded HTML/PDF Reports

Menu **Cases & Reports** mengelola siklus hidup investigasi insiden secara terukur dan menghasilkan laporan formal siap presentasi ke manajemen maupun regulator.

## 1. Lifecycle Incident Case

Anda dapat membuat Case dengan dua cara:
- **Eskalasi 1-Klik:** Tekan **Create Case** pada cerita korelasi di menu **Correlations & Graph**.
- **Manual:** Tekan **+ New Case** di menu **Cases & Reports**.

Status lifecycle dan pelacakan SLA otomatis:

| Status | Dampak SLA |
| :--- | :--- |
| `OPEN` | Jam SLA berjalan; menampilkan status `ON_TRACK` atau `BREACHED` |
| `INVESTIGATING` | Otomatis mencatat waktu respons pertama (**MTTA / `ack_ts`** dalam WIB) |
| `CONTAINED` | Menandai ancaman terisolasi sambil melengkapi investigasi |
| `RESOLVED` | Otomatis mencatat waktu penyelesaian (**MTTR / `resolved_ts`** dalam WIB) |

Tekan **+ Note** untuk menambahkan log investigasi ber-timestamp **WIB** di dalam Case.

## 2. Branded HTML & Print-to-PDF Reports

Setiap output laporan Virtus sudah mendukung format **HTML penuh berlogo Virtus** (bukan teks mentah):

1. **Incident Case Forensic Report:**
   - Klik **HTML / Print PDF** atau **Download .html** pada baris Case mana pun (`/virtus-api/reports/case/<case_id>.html`).
   - Memuat logo Virtus tersemat offline (base64), badge SLA (`MTTA`/`MTTR`), **Visual Attack Path SVG**, narasi AI Root-Cause terformat HTML, kronologi bukti **WIB**, dan log catatan analyst.
2. **Executive Security Report (Per-Tenant):**
   - Buka menu **AI Advisor & Briefs** -> klik **Open HTML / PDF Report** (`/virtus-api/reports/executive.html?range=24h&tenant_id=<aktif>`).
   - Memuat KPI ringkas, histogram WIB SVG, analisis AI terstruktur, top deteksi & IP, serta skor Compliance regulasi perusahaan yang sedang aktif.
   - Tekan tombol **Print / Save as PDF** di pojok kanan atas laporan untuk menyimpan sebagai PDF bersih (`@media print` otomatis menyembunyikan toolbar).
