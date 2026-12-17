# Attack Mindmap, Correlations & Sigma Engine

Halaman **Tuning & Rules** memvisualisasikan rantai serangan lintas-sumber dalam kanvas interaktif **Collapsible Attack Mindmap** (mulai ringkas dari *root node* dengan tombol `+N` ekspansi per cabang, drag-pan, serta scroll-zoom seperti mindmap NotebookLM), disertai **Incident Stories (WIB)**, **Entity RBA Leaderboard**, dan **Sigma Detection-as-Code**.

---

## Arsitektur 5-Tahap Attack Mindmap Interaktif

```mermaid
flowchart LR
  C0["Col 0: Sensor Host<br/>rastrosoc-core · 10.100.31.101"] -->|"spawns / observed"| C1["Col 1: Parent / Source<br/>sshd · sudo · Src IP"]
  C1 -->|"execve / ptrace / triggered"| C2["Col 2: Process / Kernel / NDR<br/>Binary · Syscall · Deteksi L10+"]
  C2 -->|"matches IOA / connects"| C3["Col 3: Behavioral IOA / Target<br/>IOA-002 · IOA-013 · Dst IP"]
  C3 -->|"technique"| C4["Col 4: MITRE ATT&CK<br/>T1059 · T1003.001 · T1071"]
  C2 -.->|"Klik Node"| DR["Slide-Over Forensic Drawer<br/>PID · PPID · UID · CWD · Full Cmd"]
```

---

## Alur Detection-as-Code: Sigma YAML Backtest

Sebelum mengaktifkan rule korelasi baru, uji rule Sigma YAML terhadap histori ClickHouse 30 hari terakhir agar tim Detection Engineering dapat menilai potensi *false positive* (*Noise Rating*).

```mermaid
flowchart LR
  YML["Paste / Sample Sigma YAML"] --> PARSE["POST /sigma/parse<br/>Konversi Logsource & Tags"]
  PARSE --> DRY["POST /correlations/backtest<br/>Uji ke ClickHouse 30 Hari"]
  DRY --> SCORE{"Noise Rating"}
  SCORE -->|"LOW / MEDIUM"| ACT["POST /correlations/rules<br/>Aktifkan ke Engine"]
  SCORE -->|"HIGH"| TUNE["Perketat Filter Keywords"] --> YML
```

---

## Rule Korelasi Real-Time (Rules `101060`–`101068`)

| Rule ID | Nama Korelasi | Deskripsi |
| :--- | :--- | :--- |
| `101060`–`101064` | Core ExtraHop Escalation | Kenaikan level otomatis & tagging MITRE untuk pola C2/Recon/Exfil |
| `101065` | Multi-Vector NDR Burst | ≥3 deteksi ExtraHop beruntun dalam rentang 120 detik |
| `101066` | Bruteforce Followed by NDR Alert | Aktivitas autentikasi gagal diikuti deteksi NDR pada target terkait |
| `101067` | Privilege Escalation + NDR Signal | Eksekusi `sudo`/root bersamaan dengan anomali jaringan |
| `101068` | High-Risk Lateral + Discovery Chain | Kombinasi taktik Discovery (`TA0007`) & Lateral Movement (`TA0008`) |

=== "Contoh Sigma YAML Siap Uji"
    ```yaml
    title: Telegram or Suspicious Network C2 Tunnel
    id: sigma-rastro-sample-001
    level: high
    description: Detects NDR detections mentioning Telegram or anomalous C2 activity
    logsource:
      category: network
      product: extrahop
    detection:
      keywords:
        - Telegram
    tags:
      - attack.command_and_control
      - attack.t1071
    ```

!!! tip "Navigasi Cepat dari Mindmap, RBA & Timeline"
    Di kanvas **Attack Mindmap**, klik pill `+N ›` pada node manapun untuk membuka cabangnya secara bertahap (atau klik **Expand All** / **Collapse** di toolbar), scroll mouse untuk zoom, drag kanvas untuk menggeser, atau klik badan node untuk membuka **Slide-Over Forensic Drawer**. Di panel kiri, klik IP pada **RBA Entity Leaderboard** untuk memfilter mindmap ke entitas tersebut.
