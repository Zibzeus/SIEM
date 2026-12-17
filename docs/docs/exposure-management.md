# Exposure & Vulnerability Management (Unified Sensor + Defensive Probe)

RastroSOC menggabungkan **Unified Rust Sensor (`rastro-agent` v1.4.0)** dan **Defensive Agentless Network/TLS/HTTP/PQC Probe** untuk memberikan visibilitas *Exposure Management, PQC/CBOM, & CWPP* tanpa scanner eksternal yang berat.

---

## Alur Penilaian Risiko & Prioritisasi

```mermaid
flowchart TB
  subgraph COLLECT["[1] Telemetry & Asset Inventory"]
    AG["rastro-agent v1.4.0 (Linux & Windows)<br/>OS/App SBOM · CIS · Ports · PQC CBOM · Containers"]
    NP["Defensive Network & PQC Probe (RFC1918)<br/>TCP Connect · X.509/TLS ML-KEM · SSH KEXINIT"]
    IMP["External Scanner Importer<br/>Nuclei JSONL · Trivy JSON · SARIF 2.1.0"]
  end

  subgraph INTEL["[2] Threat Intelligence & Watchlist"]
    OSV["OSV.dev Querybatch<br/>Ubuntu · Debian · npm · PyPI · Packagist · Go"]
    WL["High-Profile CVE Watchlist<br/>React2Shell · Next.js · PHP2Shell · Log4Shell · regreSSHion"]
    KEV["CISA KEV Catalog + FIRST EPSS API"]
  end

  subgraph SCORE["[3] Composite Priority (0-100) & Drift"]
    CH[("ClickHouse ZSTD<br/>exposure_assets · exposure_findings<br/>exposure_scans · exposure_drifts")]
    HITL["Closed-Loop HITL RTR Fix<br/>Package Upgrade / CIS Hardening"]
  end

  AG --> OSV
  AG --> WL
  NP --> WL
  IMP --> KEV
  OSV --> KEV
  WL --> KEV
  KEV --> CH
  CH -->|"New Port / KEV / CIS Fail"| HITL
```

---

## Kemampuan Deteksi per Lapisan

| Lapisan | Mekanisme Pengumpulan | Contoh Temuan |
| :--- | :--- | :--- |
| **OS Packages & Hotfix** | Linux `dpkg-query`/`rpm` + Windows Uninstall Registry & `Get-HotFix` KB | CVE paket OS (`openssl`, `bind9-libs`, `sudo`), missing Windows KB (`CVE-2024-38063`) |
| **App SBOM-Lite** | Walk direktori app (maks depth 3) membaca `package-lock.json`, `composer.lock`, `requirements.txt`, `go.mod` & versi runtime | **React2Shell** (`CVE-2025-55182`), **Next.js** (`CVE-2025-29927`), **PHP2Shell** (`CVE-2024-4577`), **Log4Shell** |
| **CIS Hardening Posture** | 8 check Linux (`PermitRootLogin`, `PasswordAuthentication`, Firewall, `auditd`, `NOPASSWD`, `/etc/shadow`, ASLR, SUID dump) & 6 check Windows (Firewall, SMBv1, Defender, RDP NLA, UAC, Guest) | Skor Hardening `0–100%` + tombol **Queue HITL Fix** |
| **Open Ports & Banner Probe** | `ss -tulnpH` / `Get-NetTCPConnection` + TCP connect probe pasif (port 21–9200), X.509/TLS check, HTTP Security Headers | Port berisiko (`445`, `3389`, `6379`, `8123`), sertifikat expired, OpenSSH/Nginx banner CVE |
| **Quantum / PQC & CBOM** | Probe TLS 1.3 `X25519MLKEM768` & `SSH_MSG_KEXINIT` + inventori OpenSSL/OpenSSH/Go & sertifikat publik host | Identifikasi risiko HNDL, `Deprecated / Critical` crypto, serta ekspor **CycloneDX 1.6 CBOM** |
| **Container CWPP** | `crictl` / `docker` / cgroup runtime workload discovery di `rastro-agent` | Container `privileged`, `runAsRoot`, `hostPID`, `hostNetwork`, socket ter-mount |

!!! warning "Guardrail Keamanan Defensive Probe & Eksekusi Async (`?async=1`)"
    Probe jaringan bersifat **murni defensif** (tanpa payload eksploitasi). Target otomatis dibatasi hanya ke alamat privat **RFC1918 / loopback** (maksimal `/24` dan `64` host per scan) kecuali masuk *allowlist* `exposure.allowed_targets`.
    Untuk target subnet/armada besar, tambahkan `?async=1` atau `"async": true` pada `POST /rastro-api/exposure/scan/network` maupun `/scan/agent` guna memproses scan secara asinkron di **`rastro-worker`** (`HTTP 202`) lalu pantau status via `GET /rastro-api/jobs/<job_id>`.

---

## Formula Skor Prioritas (`0–100`)

$$\text{Priority} = \min\Big(100,\; \text{CVSS} \times 5.5 + \text{round}(\text{EPSS} \times 20) + \mathbb{I}_{\text{KEV}}\cdot 20 + \mathbb{I}_{\text{RuntimeExposed}}\cdot 10\Big)$$

Setiap perubahan baru antar-scan seperti port baru ke `0.0.0.0`, CVE baru yang masuk CISA KEV, regresi CIS (`PASS → FAIL`), atau sertifikat TLS yang mendekati kedaluwarsa otomatis memicu alert **`EXP-DRIFT`** di tabel `rastrosoc.exposure_drifts`.
