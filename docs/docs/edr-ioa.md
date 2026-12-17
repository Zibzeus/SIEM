# EDR Fleet, Telemetri Kernel & Behavioral IOA

Modul **EDR Fleet & Kernel** menangkap perintah eksekusi sistem hingga level **syscall kernel** di Linux & Windows, menyajikannya dalam **Per-Sensor Kernel Deep-Dive**, **Process & Kernel Mindmap**, serta mesin **Behavioral IOA (`IOA-001` – `IOA-013`)**.

---

## Alur Telemetri Kernel ke Forensic Process Drawer

```mermaid
flowchart LR
  subgraph EP["Endpoint Host (Windows / Linux)"]
    WLOG["Windows Telemetry<br/>Sysmon EID 1/3/10/11/13/22<br/>Security 4688 · PS 4104"]
    LLOG["Linux Kernel Auditd<br/>execve · ptrace · setuid · setgid<br/>init_module · /etc/shadow"]
  end

  subgraph STREAM["Encrypted Stream & Promotion"]
    TLS["Sensor Telemetry TLS :1514"]
    IOAR["IOA & Kernel Rules<br/>102000-102015"]
  end

  subgraph CH["ClickHouse Kernel Columns"]
    KCOLS[("proc_cmd · proc_pid<br/>kernel_syscall · kernel_ppid<br/>kernel_uid · kernel_cwd · kernel_exe")]
  end

  subgraph VIEW["Console Inspection"]
    DEEP["Per-Sensor Inspector<br/>Klik Sensor -> Log & Process Tree"]
    DRAWER["Slide-Over Forensic Drawer<br/>PID/PPID · UID · CWD · Full Cmd"]
  end

  WLOG --> TLS
  LLOG --> TLS
  TLS --> IOAR --> KCOLS
  KCOLS --> DEEP --> DRAWER
```

---

## Deploy Sensor Baru (One-Click Installer + Kernel Capture)

Buka **EDR Fleet & Kernel → Deploy Sensor (1-Click)** untuk menghasilkan perintah instalasi siap pakai yang secara otomatis memasang agen, konfigurasi kernel `auditd` / `Sysmon64`, serta responder **Rastro RTR**.

=== "Windows (PowerShell Admin)"
    ```powershell
    [Net.ServicePointManager]::ServerCertificateValidationCallback={$true}
    Invoke-WebRequest -Uri "https://10.100.31.111/rastro-assets/install-rastro-edr.ps1" -OutFile "$env:TEMP\install-rastro-edr.ps1"
    & "$env:TEMP\install-rastro-edr.ps1" -ServerIP "10.100.31.111" -Group "default"
    ```

=== "Linux Ubuntu/RHEL (sudo)"
    ```bash
    curl -skL "https://10.100.31.111/rastro-assets/install-rastro-edr.sh" | sudo bash -s -- --server 10.100.31.111 --group default
    ```

=== "macOS Apple Silicon / Intel"
    ```bash
    curl -skL "https://10.100.31.111/rastro-assets/install-rastro-edr-macos.sh" | sudo bash -s -- --server 10.100.31.111 --group default
    ```

### Port Firewall Wajib Terbuka
- `1515/TCP`: Pendaftaran sensor otomatis (*Zero-Touch Enrollment*).
- `1514/TCP`: Pengiriman telemetri proses, kernel syscall & log terenkripsi.
- `443/TCP`: Pengunduhan skrip installer, konfigurasi `rastro-sysmon.xml`, & callback RTR.

---

## Katalog Behavioral IOA Bawaan (`IOA-001` – `IOA-013`)

Berbeda dari IOC berbasis hash statis, **Behavioral IOA** mendeteksi perilaku taktik serangan langsung dari command-line dan syscall kernel:

| ID | Nama Behavioral IOA | MITRE | Level |
| :--- | :--- | :--- | :---: |
| **IOA-001** | Encoded / Hidden / In-Memory PowerShell (`-enc`, `IEX`, `FromBase64String`) | `T1059.001` | <span class="v-pill crit">CRITICAL</span> |
| **IOA-002** | Credential Dumping / LSASS / `/etc/shadow` Access | `T1003.001` | <span class="v-pill crit">CRITICAL</span> |
| **IOA-003** | Ransomware Recovery / Shadow Copy Inhibit (`vssadmin`, `bcdedit`) | `T1490` | <span class="v-pill crit">CRITICAL</span> |
| **IOA-004** | LOLBin Proxy Execution (`certutil`, `mshta`, `rundll32`, `regsvr32`) | `T1218` | <span class="v-pill">HIGH</span> |
| **IOA-005** | Linux Reverse Shell / Pipe-to-Shell (`bash -i`, `curl \| sh`, `nc -e`) | `T1059.004` | <span class="v-pill crit">CRITICAL</span> |
| **IOA-006** | Web Server / Office Process Spawning Shell (`nginx`/`winword` -> shell) | `T1059` | <span class="v-pill crit">CRITICAL</span> |
| **IOA-007** | Active Directory / Privilege Discovery (`whoami /priv`, `bloodhound`, `linpeas`) | `T1087` | <span class="v-pill">HIGH</span> |
| **IOA-008** | Persistence Creation (`schtasks`, `sc create`, Run key, `crontab`) | `T1053` | <span class="v-pill">HIGH</span> |
| **IOA-009** | Defense Evasion / Defender Disable / Audit Log Clearing | `T1562.001` | <span class="v-pill crit">CRITICAL</span> |
| **IOA-010** | Lateral Movement / Tunneling (`psexec`, `evil-winrm`, `chisel`, `ligolo`) | `T1021` | <span class="v-pill">HIGH</span> |
| **IOA-011** | Covert App / C2 Channel (`Telegram`, `ngrok`, DNS tunnel) | `T1071` | <span class="v-pill">HIGH</span> |
| **IOA-012** | Privileged Sudo / Escalation Command Chain | `T1548.003` | <span class="v-pill">MEDIUM</span> |
| **IOA-013** | Kernel Syscall Injection / Module Load / Priv Syscall (`ptrace`, `init_module`, `setuid`) | `T1055` | <span class="v-pill crit">CRITICAL</span> |

!!! tip "Inspeksi Per-Sensor & Custom IOA"
    Klik baris sensor di **Sensor Fleet** untuk menampilkan **Process & Kernel Mindmap** khusus host tersebut (dapat diekspansi per cabang, di-zoom, dan di-pan) beserta filter command/syscall. Analis juga dapat menambahkan signature regex IOA baru dari tab **Behavioral IOAs**.
