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
| **Active Response** | `TIER1_ACTIVE` | `kill <pid>`, `blockip <ip>`, `unblockip <ip>`, `route-null <ip>`, `isolate`, `restart-sensor` | Terminasi proses, blokir IP endpoint, antre isolasi HITL, restart agen |
| **Admin Shell & Scripts** | `TIER2_ADMIN` | `run <cmd>`, `shell <cmd>`, `runscript <nama>` | Eksekusi arbitrer atau skrip cloud tersimpan (*Audit Logged*) |

### Mengaktifkan Live Shell pada Sensor Lama yang Sudah Terdaftar

Sensor baru yang dipasang via 1-Click Installer otomatis membawa responder `virtus-rtr`. Untuk sensor eksisting (mis. `#001`), klik tombol **Enable Live Shell (Remote)** di header RTR Console lalu jalankan 1 baris perintah sesuai OS:

=== "Windows Endpoint (Admin PowerShell)"
    ```powershell
    [Net.ServicePointManager]::ServerCertificateValidationCallback={$true}
    $d="C:\Program Files (x86)\ossec-agent\active-response\bin"
    Invoke-WebRequest -Uri "https://10.100.31.111/virtus-assets/virtus-rtr.ps1" -OutFile "$d\virtus-rtr.ps1" -UseBasicParsing
    Invoke-WebRequest -Uri "https://10.100.31.111/virtus-assets/virtus-rtr.cmd" -OutFile "$d\virtus-rtr.cmd" -UseBasicParsing
    ```

=== "Linux / macOS Endpoint (sudo)"
    ```bash
    curl -skL 'https://10.100.31.111/virtus-assets/virtus-rtr.sh' -o /var/ossec/active-response/bin/virtus-rtr && chmod 750 /var/ossec/active-response/bin/virtus-rtr
    ```

### Shortcut Keyboard Terminal RTR
- `Enter`: Jalankan perintah
- `ArrowUp` / `ArrowDown`: Telusuri histori perintah lokal sesi
- `Tab`: Autocomplete nama perintah RTR
- `Ctrl+L`: Bersihkan layar terminal
