# Post-Quantum Cryptography (PQC) Readiness & CBOM Audit

Menghadapi ancaman **HNDL (*Harvest Now, Decrypt Later*)** di mana penyerang merekam lalu lintas terenkripsi hari ini untuk didekripsi dengan komputer kuantum di masa depan, RastroSOC menyediakan **PQC Readiness Auditor & CycloneDX 1.6 CBOM Generator** terpadu yang mengacu pada standar **NIST FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, **FIPS 205 (SLH-DSA)**, **NIST IR 8547**, dan **NSA CNSA 2.0**.

---

## Arsitektur Audit Kriptografi (Network Probe + Host CBOM)

```mermaid
flowchart TB
  subgraph NET["[1] Defensive Network PQC Probe (RFC1918)"]
    TLS["TLS 1.3 ClientHello Probe<br/>X25519MLKEM768 (0x11ec)<br/>SecP256r1MLKEM768 · Kyber768Draft00"]
    X509["X.509 & Grover Cipher Check<br/>RSA / ECDSA / Ed25519 · AES-256 vs AES-128"]
    SSH["SSH_MSG_KEXINIT Probe (Port 22)<br/>mlkem768x25519 · sntrup761 · SHA-1 Check"]
  end

  subgraph HOST["[2] rastro-agent v1.4.0 Host CBOM (Tanpa Private Key)"]
    LIBS["Crypto Libraries<br/>OpenSSL (>=3.5/oqsprovider) · OpenSSH · Go 1.24+"]
    PUB["Public Key & Cert Metadata<br/>/etc/ssh/ssh_host_*.pub · Nginx Certs · Win Store"]
    CFG["Service Config Posture<br/>sshd_config KexAlgorithms · nginx ssl_ecdh_curve"]
  end

  subgraph ENGINE["[3] Scoring, Findings & CycloneDX 1.6"]
    SCORE["Quantum Grade Engine<br/>Hybrid-PQC Ready · Crypto-Agile · HNDL High Risk · Deprecated"]
    CH[("ClickHouse ZSTD<br/>exposure_pqc_audit · exposure_findings")]
    CBOM["Export CycloneDX 1.6 CBOM JSON<br/>& MCP Tool: get_pqc_audit_summary"]
  end

  TLS & X509 & SSH --> SCORE
  LIBS & PUB & CFG --> SCORE
  SCORE --> CH --> CBOM
```

!!! info "Keamanan Nol-Kebocoran Kunci Privat"
    Baik Network Probe maupun `rastro-agent` v1.4.0 **tidak pernah membaca file private key** (`*.key`, `privkey.pem`, `ssh_host_*_key`). Auditor hanya membaca parameter handshake jaringan, file kunci publik `.pub`, metadata sertifikat X.509 publik, versi library, dan baris konfigurasi cipher/KEX.

---

## Matriks Penilaian Kesiapan Kuantum (*Quantum Grades*)

| Quantum Grade | Skor | Risiko HNDL | Kriteria Teknis (TLS / SSH / Host) |
| :--- | :---: | :---: | :--- |
| **Hybrid-PQC Ready** | `85–100` | `low` | TLS 1.3 dengan group **`X25519MLKEM768`** / **`SecP256r1MLKEM768`**, SSH **`mlkem768x25519-sha256`** / **`sntrup761x25519-sha512@openssh.com`**, OpenSSL `>= 3.5` / `oqsprovider`, atau Go `>= 1.24` |
| **Crypto-Agile** | `55–75` | `medium` | TLS 1.3 + AES-256-GCM/ChaCha20 + sertifikat klasik modern (RSA ≥ 2048 / ECDSA / Ed25519), OpenSSL `3.0–3.4` siap provider namun PQC hybrid KEX belum aktif |
| **HNDL High Risk** | `35–54` | `high` | Masih menggunakan TLS 1.2 / ECDHE klasik tanpa ML-KEM hybrid, OpenSSH `< 9.0`, atau konfigurasi Nginx/SSHD tanpa PQC KEX |
| **Deprecated / Critical** | `10–30` | `critical` | TLS 1.0/1.1, cipher < 128-bit, sertifikat SHA-1, RSA < 2048-bit, atau SSH `diffie-hellman-group*-sha1` / `ssh-dss` (otomatis memicu `EXP-DRIFT`) |

---

## Cara Menggunakan & Panduan Migrasi Cepat

1. Buka menu **Posture & PQC (CBOM)** (atau `⌘K` → *Posture & PQC Readiness (CBOM)*).
2. Masukkan target IP/CIDR RFC1918 (mis. `10.100.31.111`), klik **Run PQC Audit (TLS & SSH)**, atau jalankan **Trigger Rust Agent Scan** untuk Host CBOM. Pemanggil API juga dapat menambahkan `?async=1` atau `{"async": true}` pada `POST /rastro-api/pqc/scan` (`HTTP 202`) agar probe berjalan non-blocking di **`rastro-worker`** lalu di-poll lewat `/rastro-api/jobs/<job_id>`.
3. Klik **Export CycloneDX 1.6 CBOM** untuk mengunduh dokumen kepatuhan berstandar industri (`rastrosoc-cbom-cyclonedx-1.6.json`).

=== "OpenSSH >= 9.9 / 9.0 PQC Hybrid"
    Tambahkan ke `/etc/ssh/sshd_config`:
    ```text
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
    ```

=== "Nginx + OpenSSL 3.5+ PQC Hybrid"
    Aktifkan kurva hybrid pada blok `server` / `http`:
    ```nginx
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:X25519;
    ssl_prefer_server_ciphers off;
    ```
