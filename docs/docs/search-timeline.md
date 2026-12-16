# Fast Search Syntax & Stacked WIB Histogram

**ClickHouse Fast Search** dirancang agar SOC Analyst tidak perlu menulis query yang rumit. Pencarian dieksekusi langsung di mesin analitik **ClickHouse OLAP** dalam hitungan milidetik.

## Sintaks Simple Search

Anda dapat menggabungkan beberapa filter dengan spasi (AND logic):

| Filter | Contoh | Fungsi |
| :--- | :--- | :--- |
| Kata kunci bebas | `telegram` | Mencari kata pada judul deteksi, deskripsi rule, IP, MAC, dan log penuh |
| `source:` / `sensor:` | `source:ndr` atau `source:10.100.31.101` | Filter berdasarkan jenis sensor (`ndr`, `endpoint`, `syslog`) atau IP sensor pengirim |
| `ip:` | `ip:10.100.22.35` | Mencari IP sebagai sumber, tujuan, atau di dalam isi log |
| `src:` / `dst:` | `src:10.100.31.110` | Filter khusus Source IP atau Destination IP |
| `mac:` | `mac:aa:bb:cc:11:22:33` | Filter alamat MAC sumber/tujuan |
| `sev:` | `sev:critical`, `sev:high`, `sev:med`, `sev:low` | Filter berdasarkan tingkat keparahan (`critical` >= lvl 12) |
| `risk:` | `risk:>=70` | Filter skor risiko deteksi NDR (`=`, `>=`, `<=`, `>`, `<`) |
| `mitre:` | `mitre:T1071` | Filter teknik MITRE ATT&CK |
| `rule:` | `rule:102001` | Filter Rule ID spesifik |
| `agent:` | `agent:juju-wsvr22` | Filter berdasarkan hostname atau ID sensor endpoint |

## Stacked SVG Histogram (WIB UTC+7)

Histogram di bagian atas hasil pencarian menggunakan agregasi `toTimeZone(..., 'Asia/Jakarta')`:

- **Kontigu & Zero-Filled:** Seluruh slot waktu tampil penuh tanpa celah kosong agar tren lonjakan terlihat akurat (`15m` per 1 menit, `1h` per 5 menit, `6h` per 15 menit, `24h` per 1 jam, `7d` per 6 jam, `30d` harian).
- **Stacked Severity Colors:** Merah (`Critical`), Oranye (`High`), Biru (`Medium`), Abu-abu (`Low`).
- **Interactive Hover Tooltip:** Arahkan mouse ke bar manapun untuk melihat rincian jumlah per tingkat keparahan beserta jam **WIB** pastinya.

## Aksi Cepat pada Setiap Baris Alert

- **Details:** Membuka payload lengkap dan link referensi deteksi (mis. URL ExtraHop).
- **Triage & Pull:** Menarik konteks langsung dari seluruh Seam yang aktif (**NDR + EDR + Threat Intel**) lalu menjalankan pipeline 2-Stage AI Harness.
- **TI:** Mengecek reputasi IP publik secara on-demand ke VirusTotal, AbuseIPDB, dan OTX dengan cache 24 jam.
