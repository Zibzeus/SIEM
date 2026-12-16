# Real Time Response (RTR) — Remote Endpoint Control

**Virtus Real Time Response (RTR)** memungkinkan operator SOC mengontrol sensor endpoint secara interaktif langsung melalui command line di console browser (mirip CrowdStrike Falcon RTR), lengkap dengan pelacakan `CWD` per sesi, **Cloud Scripts**, **RBAC Tier Guardrails**, **Safe-Stop**, dan audit permanen di ClickHouse.

---

## Arsitektur Eksekusi Dua Jalur RTR

```mermaid
sequenceDiagram
  autonumber
  participant OP as SOC Operator (Browser)
  participant API as Virtus RTR Engine (/virtus-api/rtr)
  participant CTRL as Endpoint Controller API
  participant EP as Remote Sensor (Win/Lin)
  participant CH as ClickHouse & Audit Ledger

  OP->>API: POST /rtr/sessions {sensor_id}
  API-->>OP: session_id + default cwd

  alt Perintah Telemetri Instan (sysinfo, ps, netstat, ifconfig, hotfixes, fim, history, ioa)
    OP->>API: POST /rtr/exec {command: "ps"}
    API->>CTRL: Query Syscollector / Syscheck / ClickHouse
    CTRL-->>API: JSON live inventory
    API->>CH: Log rtr_commands + SHA-256 audit_ledger
    API-->>OP: Output tabel terformat WIB
  else Perintah OS Shell Interaktif (run, runscript, ls, cat, kill) di Core #000
    OP->>API: POST /rtr/exec {command: "run uname -a"}
    API->>API: Subprocess lokal + persist session CWD
    API->>CH: Log rtr_commands + SHA-256 audit_ledger
    API-->>OP: stdout / stderr / exit_code
  else Perintah OS Shell di Remote Sensor (#001, dll.)
    OP->>API: POST /rtr/exec {command: "runscript hunt-persistence-windows"}
    API->>CTRL: PUT /active-response (!virtus-rtr / !virtus-rtr.cmd + job_id)
    CTRL->>EP: Dispatch perintah via kanal TLS 1514/TCP
    EP->>EP: Jalankan command di CWD target
    EP-->>API: POST /virtus-api/rtr/callback (X-Virtus-RTR-Token)
    API->>CH: Log rtr_commands + SHA-256 audit_ledger
    API-->>OP: stdout / stderr / exit_code + updated CWD
  end
```

---

## Matriks Keamanan 3-Tier & Policy Guardrail

```mermaid
flowchart TD
  CMD["Input Perintah RTR dari Operator"] --> SS{"Global Safe-Stop ON?"}
  SS -->|"Ya & Tier != READ"| B1["BLOCKED_BY_SAFE_STOP (rc 126)"]
  SS -->|"Tidak / READ"| RBAC{"Cek RBAC Role"}
  RBAC -->|"executive_readonly + Write"| B2["BLOCKED_BY_RBAC (rc 126)"]
  RBAC -->|"tier1_analyst + TIER2_ADMIN"| B2
  RBAC -->|"Lolos"| GUARD{"Cek Pola Destruktif\n(rm -rf /, mkfs, shutdown, format)"}
  GUARD -->|"Cocok"| B3["BLOCKED_BY_SAFETY_GUARD (rc 126)"]
  GUARD -->|"Aman"| POL{"Aset Terproteksi?\n(blockip / isolate)"}
  POL -->|"Protected CIDR/IP"| B4["BLOCKED_BY_POLICY (rc 126)"]
  POL -->|"Izinkan"| EXEC["Eksekusi Perintah + Catat Audit Ledger"]
```

---

## Referensi Perintah RTR

| Kategori | Tier | Perintah | Fungsi |
| :--- | :---: | :--- | :--- |
| **Inventory & Telemetry** | `TIER0_READ` | `sysinfo`, `uname` | Profil OS, arsitektur, CPU, RAM, & waktu scan terakhir (WIB) |
| **Process & Network** | `TIER0_READ` | `ps [filter]`, `netstat [filter]`, `ifconfig` | Proses berjalan, soket listening/established, MAC & alamat IP |
| **Software & Patches** | `TIER0_READ` | `packages [filter]`, `hotfixes` | Daftar aplikasi terinstal & patch Windows KB |
| **Forensic & IOA** | `TIER0_READ` | `fim [filter]`, `history [q]`, `ioa` | Perubahan file/registry FIM, riwayat command kernel, & deteksi IOA |
| **Filesystem & OS** | `TIER0_READ` | `whoami`, `pwd`, `cd <dir>`, `ls [dir]`, `cat <file>`, `hash <file>`, `env` | Navigasi direktori persisten, baca file & hitung hash SHA-256 |
| **Active Response** | `TIER1_ACTIVE` | `kill <pid>`, `blockip <ip>`, `unblockip <ip>`, `route-null <ip>`, `isolate`, `self-update`, `restart-sensor` | Terminasi proses, blokir IP, antre isolasi HITL, self-update responder, restart agen |
| **Admin Shell & Scripts** | `TIER2_ADMIN` | `run <cmd>`, `shell <cmd>`, `runscript <nama>` | Eksekusi arbitrer atau skrip cloud tersimpan (*Audit Logged*) |

### Mengaktifkan Live Shell, Auto-Sync 1514/TCP & Self-Updater

Virtus RTR v2.0 menggunakan arsitektur **Thin Launcher + Auto-Synced Core**:
1. **Sensor Baru:** 1-Click Installer otomatis memasang *thin launcher*, **RTR Core v2.0**, dan tugas terjadwal **Self-Updater per jam** (`VirtusEdrAutoUpdate` di Windows / `cron.hourly` di Linux).
2. **Pembaruan Otomatis via `1514/TCP`:** Klik **Push Core Sync (1514/TCP)** di header RTR Console atau jalankan `self-update` pada sensor core `#000` untuk mendorong `virtus-rtr-core.ps1`/`.py` langsung lewat kanal terenkripsi `1514/TCP` (`shared/default/merged.mg`).
3. **Sensor Lama (*Legacy Bootstrap 1 Kali*):** Untuk sensor lama yang ter-enroll sebelum RTR ada, jalankan 1 baris skrip **Legacy 1-Time Bootstrap** di bawah satu kali saja; setelah itu sensor otomatis memantau `/virtus-assets/virtus-rtr-manifest.json` setiap jam selama server utama dapat dijangkau.

```mermaid
flowchart LR
  SRV["Virtus Core (shared/default)"] -->|"Push Core v2.0 (1514/TCP)"| SH["Endpoint shared/virtus-rtr-core"]
  MAN["HTTPS Manifest\nvirtus-rtr-manifest.json"] -->|"Hourly Check / self-update"| UPD["Endpoint Self-Updater\nTask / Cron"]
  UPD -->|"Update Thin Launcher & Sysmon XML"| BIN["active-response/bin/virtus-rtr"]
  BIN -->|"Auto-Prefer Shared Core"| SH
```

=== "Windows Legacy 1-Time Bootstrap + Auto-Updater (Admin PowerShell)"
    ```powershell
    [Net.ServicePointManager]::ServerCertificateValidationCallback={$true}
    $u="$env:TEMP\virtus-self-update.ps1"
    Invoke-WebRequest -Uri "https://10.100.31.111/virtus-assets/virtus-self-update.ps1" -OutFile $u -UseBasicParsing
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $u -ServerIP "10.100.31.111"
    ```

=== "Linux / macOS Legacy 1-Time Bootstrap + Auto-Updater (sudo)"
    ```bash
    curl -skL 'https://10.100.31.111/virtus-assets/virtus-self-update.sh' | sudo bash -s -- --server 10.100.31.111
    ```

### Shortcut Keyboard Terminal RTR
- `Enter`: Jalankan perintah
- `ArrowUp` / `ArrowDown`: Telusuri histori perintah lokal sesi
- `Tab`: Autocomplete nama perintah RTR
- `Ctrl+L`: Bersihkan layar terminal
