# IOC Sweep, 14-Tactic MITRE Matrix & Pull Seam Registry

## 1. Retroactive IOC Sweep & Watchlist

Menu **IOC Sweep & TI** memungkinkan tim memburu indikator berbahaya di seluruh data historis (`24h`/`7d`/`30d`/`90d`):

- **Format Input yang Didukung:**
  - Daftar baris biasa (*IPv4/IPv6, domain, MD5/SHA1/SHA256 hash*)
  - **CSV** (`value,type,severity,notes`)
  - **STIX 2.1 Bundle JSON** (`objects` bertipe `indicator`)
  - **MISP JSON** (`Attribute` array)
- Klik **Import to Watchlist**, pilih rentang waktu (`Last 30d` / `Last 90d`), lalu klik **Run Retroactive Sweep** untuk melihat seluruh kecocokan historis beserta timestamp WIB.

## 2. MITRE ATT&CK Enterprise Matrix (All 14 Tactics)

Menu **MITRE ATT&CK** menampilkan cakupan lengkap **14 Tactic** (*Reconnaissance* hingga *Impact*):

- Teknik yang terpicu disorot dengan warna keparahan (Biru = Medium, Kuning = High, Merah = Critical).
- Klik kotak teknik mana pun untuk melompat langsung ke **Fast Search** terfilter (`mitre:Txxxx`).

## 3. Agentic SOC Pull-Based Seam Registry

Berbeda dengan SIEM tradisional yang memaksa seluruh log disalin berulang kali, **Seam Registry** menerapkan model *pull on-demand*: data mentah tetap tinggal di **NDR (ExtraHop Reveal(x))**, **EDR**, **Identity Provider**, **Cloud CDR**, **NGFW**, atau **Threat Intel**, dan Virtus Agent hanya menarik konteks saat deteksi membutuhkannya.

1. Buka menu **Seam Registry (Pull)**.
2. Masukkan IP, hostname, atau user (mis. `10.100.31.110`) -> klik **Pull Context Across All Enabled Seams**.
3. Tambah konektor baru menggunakan protokol `REST API`, `MCP Server (HTTP JSON-RPC)`, `ExtraHop NDR API`, `Virtus Endpoint API`, atau `Builtin Threat Intel`.
