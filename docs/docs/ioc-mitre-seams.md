# IOC Sweep, MITRE ATT&CK Matrix & Pull-Based Seams

Rastro mengadopsi arsitektur **Agentic SOC (Pull Model)** untuk melengkapi SIEM tradisional: data kontekstual tetap berada di masing-masing sistem sumber (*NDR, EDR, Identity, CDR, Threat Intel*) dan hanya ditarik (*pulled*) secara on-demand ketika investigasi membutuhkan bukti.

---

## Perbandingan Push Tradisional vs Pull Agentic SOC

```mermaid
flowchart TB
  subgraph PUSH["SIEM Tradisional (Push All)"]
    P1["NGFW · EDR · NDR · Identity · CDR"] -->|"Forward terus-menerus"| P2["Central Indexer<br/>Biaya ingest & duplikasi tinggi"]
    P2 --> P3["Analis query manual"]
  end

  subgraph PULL["Rastro Agentic SOC (Pull Seam Registry)"]
    A1["Deteksi Kritis / Alert Trigger"] --> AG["Rastro Triage & Hunt Agent"]
    AG <-->|"On-Demand Pull"| S1["NDR Seam (ExtraHop API)"]
    AG <-->|"On-Demand Pull"| S2["EDR Seam (Sensor Fleet)"]
    AG <-->|"On-Demand Pull"| S3["Identity Seam (AD / Okta)"]
    AG <-->|"On-Demand Pull"| S4["CDR Seam (Cloud Findings)"]
    AG <-->|"24h Cached TI"| S5["Multi-Feed TI (VT / AbuseIPDB / OTX)"]
  end
```

---

## Alur Retroactive IOC Watchlist Sweep (STIX 2.1 / MISP / CSV)

```mermaid
flowchart LR
  IMP["Import IOC Payload<br/>IP · Domain · SHA-256 · URL"] --> PARSE["Parser Multi-Format<br/>Plain · CSV · STIX 2.1 · MISP JSON"]
  PARSE --> WL[("ClickHouse<br/>ioc_watchlist")]
  WL --> SWEEP["Sweep Historis 24h / 7d / 30d / 90d<br/>Scan src_ip · dst_ip · proc_cmd · full_log"]
  SWEEP --> RES["Hasil Match & Timeline WIB<br/>rastrosoc.ioc_sweeps"]
```

---

## Matriks MITRE ATT&CK Enterprise (14 Taktik Penuh)

Halaman **MITRE ATT&CK** memetakan seluruh aktivitas historis ke **14 taktik resmi Enterprise** (`TA0043` Reconnaissance hingga `TA0040` Impact):
- **Warna Merah (Critical):** Teknik terdeteksi oleh rule level ≥12 atau Behavioral IOA kritis.
- **Warna Kuning (High):** Teknik terdeteksi oleh rule level ≥8.
- **Warna Biru (Active):** Teknik aktif teramati pada telemetri.
- Klik teknik mana pun di matriks untuk **pivot langsung ke Fast Search** dengan filter `mitre:<ID>`.

=== "Format STIX 2.1 yang Didukung"
    ```json
    {
      "type": "bundle",
      "objects": [
        {
          "type": "indicator",
          "pattern": "[ipv4-addr:value = '185.220.101.4']",
          "name": "Suspected C2 Exit Node"
        }
      ]
    }
    ```

=== "Format CSV / Plain Line"
    ```text
    185.220.101.4
    evil-c2.example.com
    44d88612fea8a8f36de82e1278abb02f
    ```
