# Correlation Engine, Visual Attack Graph, RBA & Sigma Rules

Menu **Correlations & Graph** menghubungkan berbagai alert terpisah (baik dari NDR maupun Endpoint) menjadi satu kronologi insiden yang utuh dalam waktu **WIB**.

## 1. Correlation Rules Real-Time & Retrospeksi

Platform menjalankan dua lapis korelasi:

1. **Streaming Real-Time Correlation (`101060–101068`):** Memicu eskalasi seketika ketika terdeteksi burst deteksi dari satu IP dalam 10 menit, eskalasi IDS ke High/Critical NDR, ataupun login PAM endpoint diikuti deteksi NDR dalam 15 menit.
2. **ClickHouse Historical Retrospection Engine:** Menelusuri data historis (`24h`/`7d`/`30d`/`all`) untuk membentuk **Correlated Incident Stories** dengan 6 rule bawaan:
   - `corr-killchain-progression` (multi-taktik MITRE pada 1 entity)
   - `corr-ndr-endpoint-bridge` (jembatan serangan lintas-sumber ExtraHop NDR + Endpoint dalam subnet/aset sama)
   - `corr-priv-esc-lateral` (Credential/PrivEsc -> Discovery/Lateral Movement)
   - `corr-repeated-ndr-campaign` (burst deteksi NDR berulang)
   - `corr-recon-c2-exfil` (Recon -> C2 / Exfiltration)
   - `corr-high-sev-cluster` (klaster alert High/Critical dalam 60 menit)

Pada setiap cerita insiden, klik:
- **View Graph** untuk menggambar jalur relasi cerita tersebut.
- **Create Case** untuk mengeskalasi cerita menjadi Incident Case dengan SLA.
- **AI Root-Cause Analysis** untuk merangkai narasi penyebab akar dalam format HTML rapi.

## 2. Visual Attack Path Graph & Entity RBA

- **Attack Graph SVG** menampilkan empat kolom alur serangan: **Sensors → Source Entities → Target Assets → MITRE ATT&CK**. Klik IP mana saja pada tabel **Entity RBA Leaderboard** untuk langsung memfilter grafik path serangan entitas tersebut.
- **Risk-Based Alerting (RBA)** menghitung skor risiko komposit `0–100` (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW`) per entitas berdasarkan jumlah alert, keparahan maksimum, jumlah teknik MITRE unik, dan keterlibatan lintas-sensor.

## 3. Detection-as-Code: Sigma YAML Importer & 30d Dry-Run

SOC engineer dapat mengimpor aturan **Sigma YAML** standar industri di bagian **Sigma YAML Importer & 30d Historical Dry-Run**:

1. Klik **Load Sample Sigma** atau tempel YAML rule Sigma Anda.
2. Klik **Dry-Run vs 30d History** untuk melihat berapa banyak event/cerita yang akan cocok selama 30 hari terakhir beserta **Noise Rating** (`LOW` / `MEDIUM` / `HIGH`) tanpa mengganggu produksi.
3. Jika presisi sinyal bagus, klik **Activate Rule** untuk menyimpannya ke mesin korelasi.
