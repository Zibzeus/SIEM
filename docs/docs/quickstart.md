# Panduan Cepat 5 Menit (Quickstart)

Ikuti alur ini untuk mulai mengoperasikan Virtus SIEM dari nol hingga mendapatkan laporan HTML siap cetak.

## 1. Login ke Console
1. Buka `https://10.100.31.111/virtus/`.
2. Login menggunakan kredensial administrator SOC (`admin`).
3. Pilih **Tenant / Perusahaan** aktif di pojok kanan atas topbar (bawaan: `Virtus HQ (Default)`).

## 2. Cek Sensor & Pasang EDR di Endpoint Baru
1. Buka menu **4. EDR Fleet & IOA**.
2. Di panel **+ Deploy New EDR Sensor**, pilih OS target (`Windows`, `Linux`, atau `macOS`).
3. Pastikan opsi **Auto-Install Command-Line Telemetry** tercentang agar seluruh perintah PowerShell, CMD/Sysmon, maupun `auditd execve` terekam.
4. Klik **Copy Installer Command** dan jalankan sebagai **Administrator** (Windows) atau `sudo` (Linux/macOS).

## 3. Cari Kejadian & Lihat Histogram WIB
1. Buka menu **2. Fast Search**.
2. Gunakan chip filter instan (misalnya `source:ndr`, `sev:critical`, `mitre:T1071`) atau ketik kata kunci bebas.
3. Arahkan kursor ke bar **Alert Volume Histogram (WIB)** untuk melihat jumlah `Critical / High / Medium / Low` per jam atau per menit.

## 4. Jalankan Korelasi & Buat Case Insiden
1. Buka menu **Correlations & Graph** -> klik **Run Retrospection Scan**.
2. Periksa cerita serangan lintas-sumber (*NDR + Endpoint*) serta **Visual Attack Path Graph**.
3. Klik **Create Case** pada cerita yang ingin ditindaklanjuti, lalu buka menu **Cases & Reports** -> klik **HTML / Print PDF** untuk mengunduh laporan resmi berlogo Virtus.

## 5. Gunakan AI Advisor & Custom Agents
1. Buka menu **AI Advisor & Briefs**.
2. Tanya langsung ke **Virtus AI Advisor** (terformat HTML rapi) atau jalankan agent khusus di **Custom AI Agent Studio**.
3. Klik **Open HTML / PDF Report** untuk membuat Executive Security Briefing perusahaan aktif.
