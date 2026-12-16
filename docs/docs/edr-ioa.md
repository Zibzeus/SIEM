# EDR Fleet, One-Click Installer, Command Capture & IOA

Menu **4. EDR Fleet & IOA** menggabungkan manajemen armada endpoint, generator installer 1-klik, pencarian eksekusi command-line (*ala* CrowdStrike), serta mesin **Behavioral IOA (Indicators of Attack)**.

---

## 1. Deploy Sensor EDR Baru (One-Click Installer)

Buka panel **+ Deploy New EDR Sensor**:

=== "Windows (PowerShell)"
    Jalankan sebagai **Administrator**. Script `install-virtus-edr.ps1` akan otomatis:

    1. Menginstal paket sensor endpoint & melakukan pendaftaran otomatis ke server SIEM port `1515/TCP`.
    2. Mengaktifkan **Event ID 4688 (`ProcessCreationIncludeCmdLine_Enabled`)** serta **PowerShell ScriptBlock Logging (Event ID 4104)**.
    3. Mengunduh & memasang **Sysmon64** beserta konfigurasi low-noise `/virtus-assets/virtus-sysmon.xml` (merekam EventID `1` ProcessCreate + CommandLine, `3` NetworkConnect, `10` LSASS Access, `11` FileCreate, `13` Registry Run Key, `22` DNSQuery).

    ```powershell
    [Net.ServicePointManager]::ServerCertificateValidationCallback={$true}; Invoke-WebRequest -Uri 'https://10.100.31.111/virtus-assets/install-virtus-edr.ps1' -OutFile "$env:TEMP\install-virtus-edr.ps1"; & "$env:TEMP\install-virtus-edr.ps1" -ServerIP '10.100.31.111' -Group 'default'
    ```

=== "Linux (Ubuntu / Debian / RHEL / Rocky)"
    Jalankan dengan `sudo`. Script `install-virtus-edr.sh` otomatis mendeteksi `apt` maupun `dnf/yum`, mendaftarkan sensor, serta memasang **`auditd`** dengan aturan `/etc/audit/rules.d/99-virtus-edr.rules` untuk merekam setiap eksekusi syscall `execve` (argumen penuh perintah Linux).

    ```bash
    curl -skL 'https://10.100.31.111/virtus-assets/install-virtus-edr.sh' | sudo bash -s -- --server 10.100.31.111 --group default
    ```

=== "macOS (Apple Silicon & Intel)"
    Jalankan dengan `sudo`:

    ```bash
    curl -skL 'https://10.100.31.111/virtus-assets/install-virtus-edr-macos.sh' | sudo bash -s -- --server 10.100.31.111 --group default
    ```

!!! tip "Persyaratan Jaringan Endpoint"
    Pastikan endpoint dapat menghubungi server SIEM melalui port `1515/TCP` (enrollment), `1514/TCP` (stream telemetri terenkripsi), dan `443/TCP` (unduh installer & XML).

---

## 2. Process & Command-Line Explorer

Di bagian **Process & Command-Line Telemetry Explorer**, analyst dapat memfilter histori eksekusi program menurut kata kunci (`powershell`, `sudo`, `curl`, `whoami`, `vssadmin`), nama host/IP, dan rentang waktu (`24h`/`7d`/`30d`), lengkap dengan **Time (WIB)**, **User**, **Parent Process**, dan **Executed Command Line**.

---

## 3. Behavioral IOA vs IOC

- **IOC (Indicators of Compromise)** memeriksa artefak statis (*IP, domain, hash MD5/SHA256*).
- **IOA (Indicators of Attack)** mendeteksi **niat dan rantai perilaku** pada saat serangan berlangsung, meskipun penyerang memakai IP atau file baru.

Virtus SIEM menyertakan **12 Behavioral IOA bawaan (`IOA-001`–`IOA-012`)** beserta rule real-time (`102000–102013`):

| IOA ID | Nama Deteksi Perilaku | Tactic & MITRE |
| :--- | :--- | :--- |
| `IOA-001` | Encoded / Hidden / In-Memory PowerShell | Execution (`T1059.001`) |
| `IOA-002` | OS Credential Dumping / LSASS / `/etc/shadow` | Credential Access (`T1003.001`) |
| `IOA-003` | Ransomware Volume Shadow Copy Delete | Impact (`T1490`) |
| `IOA-004` | LOLBin Proxy Execution (`certutil`, `mshta`, `rundll32`) | Defense Evasion (`T1218`) |
| `IOA-005` | Linux Reverse Shell / `curl \| bash` Pipe | Execution (`T1059.004`) |
| `IOA-006` | Web Server / Office Spawning OS Shell | Execution (`T1059`) |
| `IOA-007` | Active Directory / Privilege Enumeration | Discovery (`T1087`) |
| `IOA-008` | Scheduled Task / Service / Run Key / Cron Persistence | Persistence (`T1053`) |
| `IOA-009` | Defense Evasion / Defender Disable / Log Clear | Defense Evasion (`T1562.001`) |
| `IOA-010` | Lateral Movement / Tunneling (`psexec`, `chisel`, `ligolo`) | Lateral Movement (`T1021`) |
| `IOA-011` | Covert App / C2 Protocol Channel (Telegram / Ngrok) | Command & Control (`T1071`) |
| `IOA-012` | Privileged Root Sudo / Escalation Chain | Privilege Escalation (`T1548.003`) |

Anda juga dapat membuat **Custom Behavioral IOA Regex Rule** langsung dari form di sebelah kanan tabel IOA dan menjalankan **Scan Behavioral IOAs** kapan saja.
