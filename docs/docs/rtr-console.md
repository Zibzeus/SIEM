# Real Time Response (RTR) — Remote Endpoint Control

**Rastro Real Time Response (RTR)** memungkinkan operator SOC mengontrol sensor endpoint secara interaktif langsung melalui command line di console browser, lengkap dengan pelacakan `CWD` per sesi, **Cloud Scripts**, **Command Allowlist & Argument Sanitization**, **Four-Eyes Approval (Two-Person Principle)** untuk aksi destruktif, **Ed25519 + SHA-256** verifikasi OTA update, **Safe-Stop**, dan audit permanen di ClickHouse.

---

## Arsitektur Eksekusi Dua Jalur RTR

```mermaid
sequenceDiagram
  autonumber
  participant OP as SOC Operator (Browser)
  participant API as Rastro RTR Engine (/rastro-api/rtr)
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
    API->>CTRL: PUT /active-response (!rastro-rtr / !rastro-rtr.cmd + job_id)
    CTRL->>EP: Dispatch perintah via kanal TLS 1514/TCP
    EP->>EP: Jalankan command di CWD target
    EP-->>API: POST /rastro-api/rtr/callback (X-Rastro-RTR-Token)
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
  RBAC -->|"Lolos"| GUARD{"Cek Pola Destruktif<br/>(rm -rf /, mkfs, shutdown, format)"}
  GUARD -->|"Cocok"| B3["BLOCKED_BY_SAFETY_GUARD (rc 126)"]
  GUARD -->|"Aman"| ALLOW["Strict Allowlist & Arg Sanitization<br/>(Anti Shell / PowerShell Injection)"]
  ALLOW -->|"Ditolak"| B3_ALW["BLOCKED_BY_ALLOWLIST (rc 126)"]
  ALLOW -->|"Lolos"| POL{"Aset Terproteksi?<br/>(blockip / isolate)"}
  POL -->|"Protected CIDR/IP"| B4["BLOCKED_BY_POLICY (rc 126)"]
  POL -->|"Izinkan"| FOUR{"Aksi Destruktif +<br/>Four-Eyes Aktif?"}
  FOUR -->|"Ya"| PENDING["PENDING_SECOND_APPROVAL<br/>(/rastro-api/rtr/approvals · Peer Approve != Requester)"]
  FOUR -->|"Tidak / Disetujui Peer"| EXEC["Eksekusi Perintah + Catat Audit Ledger"]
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

Rastro RTR v2.0 menggunakan arsitektur **Thin Launcher + Auto-Synced Core**:
1. **Sensor Baru:** 1-Click Installer otomatis memasang *thin launcher*, **RTR Core v2.0**, dan tugas terjadwal **Self-Updater per jam** (`RastroEdrAutoUpdate` di Windows / `cron.hourly` di Linux).
2. **Pembaruan Otomatis via `1514/TCP`:** Klik **Push Core Sync (1514/TCP)** di header RTR Console atau jalankan `self-update` pada sensor core `#000` untuk mendorong `rastro-rtr-core.ps1`/`.py` langsung lewat kanal terenkripsi `1514/TCP` (`shared/default/merged.mg`).
3. **Four-Eyes Principle (Persetujuan Dua Orang):** Saat `require_two_person_rtr` aktif, perintah destruktif/aktif (`TIER1_ACTIVE` / `TIER2_ADMIN`) otomatis menahan eksekusi dengan status `PENDING_SECOND_APPROVAL`. Rekan operator lain harus menyetujui via **HITL / RTR Approvals** (`POST /rastro-api/rtr/approvals/<id>/decide`) — self-approval oleh pemohon otomatis ditolak dengan HTTP `403`.
4. **Pembaruan Terverifikasi Ed25519 + SHA-256 (`assets/rastro-self-update.*` & `rastro-agent/src/updater/`):** Sebelum skrip self-update atau biner `rastro-agent` dijalankan, agen memverifikasi **signature Ed25519** manifest terhadap public key terpasang (`/etc/rastrosoc/update_signing.pub` / embedded key) dan mencocokkan digest **SHA-256** biner; biner yang dimodifikasi atau tidak bertanda tangan otomatis ditolak.
5. **Sensor Lama (*Legacy Bootstrap 1 Kali*):** Untuk sensor lama yang ter-enroll sebelum RTR ada, jalankan 1 baris skrip **Legacy 1-Time Bootstrap** di bawah satu kali saja; setelah itu sensor otomatis memantau `/rastro-assets/rastro-rtr-manifest.json` setiap jam selama server utama dapat dijangkau.

```mermaid
flowchart LR
  SRV["Rastro Core (shared/default)"] -->|"Push Core v2.0 (1514/TCP)"| SH["Endpoint shared/rastro-rtr-core"]
  MAN["Signed Manifest + Ed25519<br/>rastro-rtr-manifest.json"] -->|"Hourly Check / self-update"| UPD["Endpoint Self-Updater<br/>Verify Ed25519 + SHA-256"]
  UPD -->|"Signature Valid"| BIN["active-response/bin/rastro-rtr"]
  BIN -->|"Auto-Prefer Shared Core"| SH
```

=== "Windows Legacy 1-Time Bootstrap + Auto-Updater (Admin PowerShell)"
    ```powershell
    [Net.ServicePointManager]::ServerCertificateValidationCallback={$true}
    $u="$env:TEMP\rastro-self-update.ps1"
    Invoke-WebRequest -Uri "https://10.100.31.111/rastro-assets/rastro-self-update.ps1" -OutFile $u -UseBasicParsing
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $u -ServerIP "10.100.31.111"
    ```

=== "Linux / macOS Legacy 1-Time Bootstrap + Auto-Updater (sudo)"
    ```bash
    curl -skL 'https://10.100.31.111/rastro-assets/rastro-self-update.sh' | sudo bash -s -- --server 10.100.31.111
    ```

### Shortcut Keyboard Terminal RTR
- `Enter`: Jalankan perintah
- `ArrowUp` / `ArrowDown`: Telusuri histori perintah lokal sesi
- `Tab`: Autocomplete nama perintah RTR
- `Ctrl+L`: Bersihkan layar terminal
