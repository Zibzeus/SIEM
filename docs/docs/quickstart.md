# Quickstart 5 Menit untuk Analis SOC

Panduan ringkas alur kerja investigasi harian di **Virtus SIEM Console** dari login pertama hingga laporan insiden resmi.

---

## Alur Kerja SOC End-to-End

```mermaid
flowchart LR
  S1["1. Login & Pilih Tenant\n/virtus/ (RBAC Scope)"] --> S2["2. Cek Sensor & Deteksi\nOverview & NDR Live"]
  S2 --> S3["3. Fast Search & WIB Chart\nClickHouse < 20ms"]
  S3 --> S4["4. Falcon Graph & Kernel\nKlik Node -> Forensic Drawer"]
  S4 --> S5{"Perlu Cek Host?"}
  S5 -->|"Ya"| S6["5A. Connect RTR Console\nps · netstat · history · runscript"]
  S5 -->|"Cukup Konteks"| S7["5B. Triage & Pull Seams\nNDR + EDR + TI + AI Advisor"]
  S6 --> S8["6. HITL Gate & Case SLA\nApprove -> HTML/PDF Report"]
  S7 --> S8
```

---

## Langkah-Langkah Operasional

- [x] **1. Masuk Console & Verifikasi Status Bar** — Akses `https://10.100.31.111/virtus/`, pastikan indikator kanan atas menunjukkan ClickHouse aktif, Model AI aktif, dan pilih **Tenant MSSP** bila mengelola lebih dari satu perusahaan.
- [x] **2. Tinjau Sensor Strip di Overview** — Pada panel **Sensor Fleet & Telemetry Sources**, klik kartu sensor manapun (mis. `#000 virtus-siem-core` atau `#001 juju-wsvr22`) untuk melihat **Executed Commands**, **Kernel Syscalls**, atau langsung klik **RTR Console**.
- [x] **3. Hunting Cepat di Fast Search** — Gunakan sintaks sederhana seperti `source:ndr sev:high`, `ip:10.100.22.35`, atau `mitre:T1071`. Klik baris alert mana saja untuk membuka **Slide-Over Forensic Drawer** di sisi kanan.
- [x] **4. Telusuri Rantai Serangan di Attack Graph & Stories** — Buka **Attack Graph & Stories** → **Falcon Threat Graph**, klik entitas RBA berisiko tinggi di panel kiri untuk memfilter graph, atau jalankan **Run Retrospection Scan** pada tab *Incident Stories (WIB)*.
- [x] **5. Ambil Bukti & Kendalikan Endpoint via RTR** — Pada **EDR Fleet & Kernel → Real Time Response (RTR)**, hubungkan sesi ke sensor target dan jalankan `sysinfo`, `ps`, `netstat`, `history`, atau `ioa`.
- [x] **6. Keputusan Manusia (HITL) & Laporan Resmi** — Setiap usulan isolasi host atau blokir IP masuk ke **HITL Approvals**. Setelah penanganan selesai, eskalasi ke **Incident Cases** dan unduh **HTML / Print PDF Report**.

=== "Contoh Query Harian"
    ```text
    source:ndr sev:critical
    ip:10.100.22.35
    mitre:T1059
    source:endpoint sudo
    risk:>=70
    ```

=== "Perintah RTR Paling Sering Dipakai"
    ```text
    sysinfo
    ps powershell
    netstat established
    history
    ioa
    runscript triage-linux-quick
    ```

!!! tip "Semua Tombol & Baris Bersifat Interaktif"
    Di Virtus Console, hampir semua **baris tabel**, **kartu sensor**, **entitas RBA**, dan **node Falcon Threat Graph** dapat diklik untuk membuka panel forensik atau melakukan pivot pencarian otomatis.
