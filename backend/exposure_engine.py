#!/usr/bin/env python3
"""RastroSOC Unified Exposure Management Engine:
- CISA KEV + FIRST EPSS + OSV.dev CVE matching
- Rust Agent Inventory, Open-Port Exposure & CIS Posture Ingestion
- Defensive Agentless Network / TLS / HTTP Header Probe (RFC1918 scoped)
- Nuclei JSONL / Trivy JSON / SARIF Importer
"""
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import requests

from correlation_engine import utc_str_to_wib

FEEDS_DIR = "/var/lib/rastrosoc/exposure_feeds"
KEV_CACHE_PATH = os.path.join(FEEDS_DIR, "kev_cache.json")
EPSS_CACHE_PATH = os.path.join(FEEDS_DIR, "epss_cache.json")
OSV_CACHE_PATH = os.path.join(FEEDS_DIR, "osv_vuln_cache.json")
DRIFT_BASELINE_PATH = os.path.join(FEEDS_DIR, "drift_baseline.json")

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
EPSS_API_URL = "https://api.first.org/data/v1/epss"

DEFAULT_PROBE_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 636,
    1433, 1514, 3306, 3389, 5432, 5900, 6379, 8080, 8090, 8123, 8443, 9000, 9200,
]

RISKY_EXPOSED_PORTS = {
    21: ("FTP Cleartext Service Exposed", "high", "Disable vsftpd/FTP or enforce SFTP"),
    23: ("Telnet Cleartext Service Exposed", "critical", "Disable telnetd and migrate to SSH"),
    445: ("SMB File Sharing Exposed on All Interfaces", "high", "Restrict port 445 to internal management/LAN subnet via firewall"),
    3389: ("RDP Remote Desktop Exposed", "high", "Enforce NLA and restrict RDP access via VPN/firewall"),
    5900: ("VNC Remote Display Exposed", "high", "Tunnel VNC over SSH or bind 5900 to 127.0.0.1"),
    6379: ("Redis Service Exposed Without Tunnel", "critical", "Bind Redis to 127.0.0.1 and set requirepass"),
    8123: ("ClickHouse HTTP Interface Exposed", "medium", "Bind ClickHouse http_port to 127.0.0.1"),
    9200: ("Search/Indexer HTTP API Exposed", "high", "Bind port 9200 to localhost and restrict access"),
}

TLS_PROBE_PORTS = {443, 636, 993, 995, 8443}
HTTP_PROBE_PORTS = {80, 443, 8080, 8090, 8443}

# High-value packages prioritized when batching against OSV.dev
SECURITY_PKG_HINTS = (
    "openssl", "libssl", "openssh", "sudo", "systemd", "glibc", "libc6", "zlib",
    "curl", "libcurl", "wget", "nginx", "apache2", "httpd", "python", "python3",
    "perl", "bash", "dbus", "polkit", "grub", "linux-image", "kernel", "qemu",
    "docker", "containerd", "runc", "sqlite", "postgres", "mysql", "mariadb",
    "redis", "clickhouse", "xz-utils", "liblzma", "gnutls", "nss", "krb5",
    "samba", "bind9", "dnsmasq", "postfix", "exim", "rsyslog", "auditd",
    "git", "tar", "unzip", "gzip", "zstd", "expat", "libxml2", "libpng",
    "ffmpeg", "php", "ruby", "nodejs", "openjdk", "golang", "ca-certificates",
)


def _utc_ms_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _wib_now():
    wib = timezone(timedelta(hours=7))
    return datetime.now(wib).strftime("%Y-%m-%d %H:%M:%S WIB")


def _sql_str(val):
    s = str(val if val is not None else "")
    s = s.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{s}'"


def _read_json_file(path, default=None):
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return default if default is not None else {}


def _write_json_file(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)


# ------------------------------------------------------------------ Feeds: KEV, EPSS, OSV
def sync_cisa_kev(timeout=15):
    resp = requests.get(CISA_KEV_URL, timeout=timeout)
    resp.raise_for_status()
    raw = resp.json()
    vulns = raw.get("vulnerabilities") or []
    by_cve = {}
    for v in vulns:
        cid = str(v.get("cveID") or "").strip().upper()
        if not cid:
            continue
        by_cve[cid] = {
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "name": v.get("vulnerabilityName", ""),
            "date_added": v.get("dateAdded", ""),
            "due_date": v.get("dueDate", ""),
            "required_action": v.get("requiredAction", ""),
            "ransomware": v.get("knownRansomwareCampaignUse", ""),
        }
    out = {
        "synced_at_utc": _utc_ms_now(),
        "synced_at_wib": _wib_now(),
        "catalog_version": raw.get("catalogVersion", ""),
        "count": len(by_cve),
        "by_cve": by_cve,
    }
    _write_json_file(KEV_CACHE_PATH, out)
    return {"ok": True, "count": len(by_cve), "synced_at_wib": out["synced_at_wib"], "catalog_version": out["catalog_version"]}


def load_kev_cache(auto_sync_if_missing=True):
    data = _read_json_file(KEV_CACHE_PATH, None)
    if data and isinstance(data.get("by_cve"), dict):
        return data
    if auto_sync_if_missing:
        try:
            sync_cisa_kev(timeout=10)
            data = _read_json_file(KEV_CACHE_PATH, None)
            if data and isinstance(data.get("by_cve"), dict):
                return data
        except Exception:
            pass
    return {"count": 0, "synced_at_wib": "", "by_cve": {}}


def lookup_epss_batch(cve_ids):
    cves = sorted({str(c).strip().upper() for c in (cve_ids or []) if str(c).strip().upper().startswith("CVE-")})
    if not cves:
        return {}
    cache = _read_json_file(EPSS_CACHE_PATH, {})
    now = time.time()
    out = {}
    missing = []
    for c in cves:
        entry = cache.get(c)
        if isinstance(entry, dict) and now - float(entry.get("ts", 0)) < 86400:
            out[c] = float(entry.get("epss", 0.0))
        else:
            missing.append(c)

    for idx in range(0, len(missing), 50):
        chunk = missing[idx:idx + 50]
        try:
            r = requests.get(EPSS_API_URL, params={"cve": ",".join(chunk)}, timeout=8)
            if r.status_code == 200:
                rows = (r.json() or {}).get("data") or []
                for row in rows:
                    cid = str(row.get("cve") or "").upper()
                    score = float(row.get("epss") or 0.0)
                    if cid:
                        out[cid] = score
                        cache[cid] = {"epss": score, "ts": now}
        except Exception:
            pass
    for c in missing:
        out.setdefault(c, 0.0)
    try:
        _write_json_file(EPSS_CACHE_PATH, cache)
    except Exception:
        pass
    return out


def _map_osv_ecosystem(os_id, os_version):
    oid = str(os_id or "").lower().strip()
    ver = str(os_version or "").strip()
    if oid == "ubuntu":
        return f"Ubuntu:{ver}" if ver else "Ubuntu"
    if oid == "debian":
        return f"Debian:{ver}" if ver else "Debian"
    if oid == "rocky":
        return "Rocky Linux"
    if oid in ("almalinux", "alma"):
        return "AlmaLinux"
    return ""


def _clean_pkg_version(ver, os_id):
    v = str(ver or "").strip()
    if not v:
        return ""
    # Strip epoch prefix like 1:1.2.3-1ubuntu1 only if needed; keep original for Ubuntu/Debian first
    return v


def _extract_canonical_cve(vobj, osv_id):
    for seq_key in ("aliases", "upstream", "related"):
        for item in (vobj.get(seq_key) or []):
            m = re.search(r"CVE-\d{4}-\d{4,7}", str(item).upper())
            if m:
                return m.group(0)
    m_id = re.search(r"CVE-\d{4}-\d{4,7}", str(osv_id).upper())
    if m_id:
        return m_id.group(0)
    return str(osv_id)


def _parse_osv_vuln_detail(vobj, osv_id, kev_by_cve):
    cve_id = _extract_canonical_cve(vobj, osv_id)

    sev_label = "medium"
    cvss = 5.5
    db_spec = vobj.get("database_specific") or {}
    urg = str(db_spec.get("severity") or "").lower()
    if urg in ("critical", "high", "medium", "low"):
        sev_label = urg
    elif "critical" in urg:
        sev_label = "critical"
    elif "high" in urg:
        sev_label = "high"

    for s in (vobj.get("severity") or []):
        sc = str(s.get("score") or "")
        # Try explicit float or extract base priority from CVSS vector if numeric
        try:
            num = float(sc)
            if 0.0 < num <= 10.0:
                cvss = num
                break
        except Exception:
            pass
        if sc.startswith("CVSS:"):
            # Coarse estimate from vector impact/complexity if numeric isn't embedded
            if "/C:H/I:H/A:H" in sc and "/AV:N/AC:L" in sc:
                cvss = max(cvss, 9.8 if "/PR:N" in sc else 8.8)
            elif "/C:H" in sc or "/I:H" in sc or "/A:H" in sc:
                cvss = max(cvss, 7.5 if "/AV:N" in sc else 6.5)

    if sev_label == "critical":
        cvss = max(cvss, 9.0)
    elif sev_label == "high":
        cvss = max(cvss, 7.5)
    elif sev_label == "medium":
        cvss = min(max(cvss, 4.0), 6.9) if cvss <= 6.9 else cvss
    elif sev_label == "low":
        cvss = min(cvss, 3.9)

    fixed_ver = ""
    for aff in (vobj.get("affected") or []):
        for rng in (aff.get("ranges") or []):
            for ev in (rng.get("events") or []):
                if ev.get("fixed"):
                    fixed_ver = str(ev["fixed"])
                    break
            if fixed_ver:
                break
        if fixed_ver:
            break

    summary = str(vobj.get("summary") or vobj.get("details") or "").strip()
    if len(summary) > 280:
        summary = summary[:277] + "..."
    if cve_id in kev_by_cve and cvss < 7.5:
        cvss = 8.2
        sev_label = "high"

    return {
        "osv_id": osv_id,
        "cve_id": cve_id,
        "severity": sev_label,
        "cvss_score": round(float(cvss), 1),
        "fixed_version": fixed_ver,
        "summary": summary or f"Vulnerability {cve_id}",
    }


def _prioritize_packages(packages, listening_procs):
    proc_tokens = {str(p).lower().split(":")[0] for p in (listening_procs or []) if p}
    hi = []
    lo = []
    seen = set()
    for p in (packages or []):
        name = str(p.get("name") or "").strip()
        ver = str(p.get("version") or "").strip()
        if not name or not ver or ver == "unknown" or name.lower() in seen:
            continue
        seen.add(name.lower())
        nl = name.lower()
        is_proc = any(tok and len(tok) >= 3 and tok in nl for tok in proc_tokens)
        is_hint = any(h in nl for h in SECURITY_PKG_HINTS)
        item = {"name": name, "version": ver, "proc_match": is_proc}
        if is_proc or is_hint:
            hi.append(item)
        else:
            lo.append(item)
    return (hi + lo)[:240]


def query_osv_for_packages(packages, os_id, os_version, listening_procs=None, kev_by_cve=None):
    kev_by_cve = kev_by_cve or {}
    eco = _map_osv_ecosystem(os_id, os_version)
    if not eco or not packages:
        return []

    selected = _prioritize_packages(packages, listening_procs)
    if not selected:
        return []

    pkg_vuln_pairs = []
    for idx in range(0, len(selected), 80):
        chunk = selected[idx:idx + 80]
        queries = [
            {
                "version": _clean_pkg_version(p["version"], os_id),
                "package": {"name": p["name"], "ecosystem": eco},
            }
            for p in chunk
        ]
        try:
            r = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=12)
            if r.status_code != 200:
                continue
            results = (r.json() or {}).get("results") or []
            for p, res in zip(chunk, results, strict=False):
                vulns = res.get("vulns") or []
                for v in vulns[:5]:
                    vid = str(v.get("id") or "").strip()
                    if vid:
                        pkg_vuln_pairs.append((p, vid))
        except Exception:
            continue

    if not pkg_vuln_pairs:
        return []

    osv_cache = _read_json_file(OSV_CACHE_PATH, {})
    details_map = {}
    uncached_ids = []
    for _, vid in pkg_vuln_pairs:
        if vid in details_map:
            continue
        cached = osv_cache.get(vid)
        if isinstance(cached, dict) and cached.get("cve_id"):
            details_map[vid] = cached
        else:
            if vid not in uncached_ids:
                uncached_ids.append(vid)

    # Fetch up to 35 uncached vulnerability records quickly
    if uncached_ids:
        def _fetch_one(vid):
            try:
                resp = requests.get(OSV_VULN_URL + urllib.parse.quote(vid, safe=""), timeout=6)
                if resp.status_code == 200:
                    return vid, _parse_osv_vuln_detail(resp.json() or {}, vid, kev_by_cve)
            except Exception:
                pass
            return vid, None

        with ThreadPoolExecutor(max_workers=8) as pool:
            for vid, parsed in pool.map(_fetch_one, uncached_ids[:35]):
                if parsed:
                    details_map[vid] = parsed
                    osv_cache[vid] = parsed
        try:
            _write_json_file(OSV_CACHE_PATH, osv_cache)
        except Exception:
            pass

    out = []
    seen_key = set()
    for p, vid in pkg_vuln_pairs:
        det = details_map.get(vid)
        if not det:
            m_cve = re.search(r"CVE-\d{4}-\d{4,7}", str(vid).upper())
            det_cve = m_cve.group(0) if m_cve else vid
            det = {
                "osv_id": vid,
                "cve_id": det_cve,
                "severity": "medium",
                "cvss_score": 5.5,
                "fixed_version": "",
                "summary": f"Security advisory {vid} for {p['name']}",
            }
        cve_id = det["cve_id"]
        dkey = (p["name"], cve_id)
        if dkey in seen_key:
            continue
        seen_key.add(dkey)
        out.append({
            "package_name": p["name"],
            "installed_version": p["version"],
            "proc_match": bool(p.get("proc_match")),
            "cve_id": cve_id,
            "osv_id": vid,
            "severity": det["severity"],
            "cvss_score": float(det["cvss_score"]),
            "fixed_version": det["fixed_version"],
            "summary": det["summary"],
        })
    return out


# ------------------------------------------------------------------ High-Profile CVE Watchlist, App SBOM-Lite & Windows Matching
def _parse_ver_tuple(ver_str):
    raw = str(ver_str or "").strip()
    if not raw:
        return None
    if ":" in raw and raw.split(":", 1)[0].isdigit():
        raw = raw.split(":", 1)[1]
    raw = re.sub(r"(\d+)p(\d+)", r"\1.\2", raw, flags=re.IGNORECASE)
    core = re.split(r"[-+~]", raw, maxsplit=1)[0]
    nums = [int(x) for x in re.findall(r"\d+", core)[:5]]
    if not nums:
        return None
    while len(nums) < 4:
        nums.append(0)
    return tuple(nums[:4])


def _ver_matches_range(ver_str, ranges=None, exact=None):
    if exact:
        clean_v = str(ver_str or "").strip().lower().lstrip("v")
        for ex in exact:
            ex_l = str(ex).lower().lstrip("v")
            if clean_v == ex_l or clean_v.startswith(ex_l + "-") or clean_v.startswith(ex_l + "+"):
                return True
    vt = _parse_ver_tuple(ver_str)
    if vt is None or not ranges:
        return False
    for min_inc, max_exc in ranges:
        lo_ok = True if not min_inc else (vt >= _parse_ver_tuple(min_inc))
        hi_ok = True if not max_exc else (vt < _parse_ver_tuple(max_exc))
        if lo_ok and hi_ok:
            return True
    return False


HIGH_PROFILE_CVE_WATCHLIST = [
    {
        "cve_id": "CVE-2025-55182",
        "title": "React2Shell — React Server Components Flight Protocol Unauthenticated RCE",
        "packages": ["react-server-dom-webpack", "react-server-dom-turbopack", "react-server-dom-parcel", "react"],
        "exact": ["19.0.0", "19.1.0", "19.1.1", "19.2.0"],
        "ranges": [],
        "fixed": "19.0.1 / 19.1.2 / 19.2.1",
        "cvss": 10.0,
        "severity": "critical",
    },
    {
        "cve_id": "CVE-2025-29927",
        "title": "Next.js Middleware Authorization Bypass via x-middleware-subrequest",
        "packages": ["next"],
        "ranges": [("11.1.4", "12.3.5"), ("13.0.0", "13.5.9"), ("14.0.0", "14.2.25"), ("15.0.0", "15.2.3")],
        "fixed": "12.3.5 / 13.5.9 / 14.2.25 / 15.2.3",
        "cvss": 9.1,
        "severity": "critical",
    },
    {
        "cve_id": "CVE-2024-4577",
        "title": "PHP-CGI Argument Injection (PHP2Shell — especially critical on Windows/CGI deployments)",
        "packages": ["php", "php-cgi", "xampp"],
        "ranges": [("5.0.0", "8.1.29"), ("8.2.0", "8.2.20"), ("8.3.0", "8.3.8")],
        "fixed": "8.1.29 / 8.2.20 / 8.3.8",
        "cvss": 9.8,
        "severity": "critical",
    },
    {
        "cve_id": "CVE-2024-6387",
        "title": "OpenSSH regreSSHion — Unauthenticated Signal Handler Race Condition RCE",
        "packages": ["openssh", "openssh-server"],
        "ranges": [("8.5.0", "9.8.0")],
        "fixed": "9.8p1",
        "cvss": 8.1,
        "severity": "high",
    },
    {
        "cve_id": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI Lookup Remote Code Execution (Log4Shell)",
        "packages": ["log4j-core", "log4j"],
        "ranges": [("2.0.0", "2.15.0")],
        "fixed": "2.17.1",
        "cvss": 10.0,
        "severity": "critical",
    },
    {
        "cve_id": "CVE-2021-41773",
        "title": "Apache HTTP Server Path Traversal & Remote Code Execution",
        "packages": ["apache", "httpd", "apache2"],
        "ranges": [("2.4.49", "2.4.51")],
        "fixed": "2.4.51",
        "cvss": 7.5,
        "severity": "high",
    },
    {
        "cve_id": "CVE-2023-44487",
        "title": "Nginx HTTP/2 Rapid Reset Stream Cancellation DoS",
        "packages": ["nginx"],
        "ranges": [("1.0.0", "1.25.3")],
        "fixed": "1.25.3",
        "cvss": 7.5,
        "severity": "high",
    },
    {
        "cve_id": "CVE-2024-3094",
        "title": "XZ Utils Compromised Tarball Supply-Chain SSHD Backdoor",
        "packages": ["xz", "xz-utils", "liblzma"],
        "ranges": [("5.6.0", "5.6.2")],
        "fixed": "5.6.2 / 5.4.x",
        "cvss": 10.0,
        "severity": "critical",
    },
    {
        "cve_id": "CVE-2024-21626",
        "title": "runc Working Directory File Descriptor Container Escape",
        "packages": ["runc"],
        "ranges": [("0.1.0", "1.1.12")],
        "fixed": "1.1.12",
        "cvss": 8.6,
        "severity": "high",
    },
    {
        "cve_id": "CVE-2023-38545",
        "title": "curl / libcurl SOCKS5 Proxy Heap Buffer Overflow",
        "packages": ["curl", "libcurl"],
        "ranges": [("7.69.0", "8.4.0")],
        "fixed": "8.4.0",
        "cvss": 9.8,
        "severity": "critical",
    },
    {
        "cve_id": "CVE-2024-11477",
        "title": "7-Zip Zstandard Decompression Integer Underflow RCE",
        "packages": ["7-zip", "7zip", "p7zip"],
        "ranges": [("1.0.0", "24.9.0")],
        "fixed": "24.09",
        "cvss": 7.8,
        "severity": "high",
    },
    {
        "cve_id": "CVE-2024-32002",
        "title": "Git Recursive Clone Symlink Case-Insensitive Submodule RCE",
        "packages": ["git"],
        "ranges": [("2.0.0", "2.45.1")],
        "fixed": "2.45.1",
        "cvss": 9.0,
        "severity": "critical",
    },
    {
        "cve_id": "CVE-2024-31497",
        "title": "PuTTY ECDSA NIST P-521 Private Key Recovery Vulnerability",
        "packages": ["putty"],
        "ranges": [("0.68.0", "0.81.0")],
        "fixed": "0.81",
        "cvss": 7.5,
        "severity": "high",
    },
    {
        "cve_id": "CVE-2023-38831",
        "title": "WinRAR Crafted ZIP Archive Code Execution",
        "packages": ["winrar"],
        "ranges": [("1.0.0", "6.23.0")],
        "fixed": "6.23",
        "cvss": 7.8,
        "severity": "high",
    },
    {
        "cve_id": "CVE-2024-0727",
        "title": "OpenSSL Malicious PKCS12 Parsing NULL Pointer Dereference DoS",
        "packages": ["openssl"],
        "ranges": [("3.0.0", "3.0.13"), ("3.1.0", "3.1.5"), ("3.2.0", "3.2.1")],
        "fixed": "3.0.13 / 3.1.5 / 3.2.1",
        "cvss": 5.5,
        "severity": "medium",
    },
]


def _pkg_matches_watchlist_token(raw_name, rule_pkgs):
    nl = str(raw_name or "").lower().strip()
    if not nl:
        return False
    leaf = nl.rsplit(":", 1)[-1].rsplit("/", 1)[-1]
    for rp in rule_pkgs:
        rpl = rp.lower()
        if nl == rpl or leaf == rpl:
            return True
        if nl.startswith(rpl + " ") or nl.startswith(rpl + "-") or nl.startswith(rpl + "_"):
            return True
    return False


def match_watchlist_entries(items, platform="linux", kev_by_cve=None):
    kev_by_cve = kev_by_cve or {}
    out = []
    seen = set()
    for it in (items or []):
        name = str(it.get("name") or "").strip()
        ver = str(it.get("version") or "").strip()
        eco = str(it.get("ecosystem") or platform or "app")
        src_path = str(it.get("source_path") or "")
        if not name or not ver:
            continue
        for rule in HIGH_PROFILE_CVE_WATCHLIST:
            if not _pkg_matches_watchlist_token(name, rule["packages"]):
                continue
            if not _ver_matches_range(ver, ranges=rule.get("ranges"), exact=rule.get("exact")):
                continue
            cid = rule["cve_id"]
            dkey = (name, cid)
            if dkey in seen:
                continue
            seen.add(dkey)
            extra = " [Windows/CGI exposed risk]" if (cid == "CVE-2024-4577" and platform == "windows") else ""
            src_note = f" from {src_path}" if src_path else ""
            out.append({
                "package_name": name,
                "installed_version": ver,
                "proc_match": bool(it.get("proc_match")) or eco in ("runtime", "banner"),
                "cve_id": cid,
                "osv_id": f"WATCHLIST-{eco}{src_note}",
                "severity": rule["severity"],
                "cvss_score": float(rule["cvss"]),
                "fixed_version": rule["fixed"],
                "summary": rule["title"] + extra,
            })
    return out


def query_osv_app_dependencies(app_deps, kev_by_cve=None):
    kev_by_cve = kev_by_cve or {}
    osv_ecosystems = {"npm", "PyPI", "Packagist", "Maven", "Go"}
    osv_items = [d for d in (app_deps or []) if str(d.get("ecosystem") or "") in osv_ecosystems]
    pkg_vuln_pairs = []

    for idx in range(0, len(osv_items), 80):
        chunk = osv_items[idx:idx + 80]
        queries = [
            {"version": str(d.get("version") or ""), "package": {"name": str(d.get("name") or ""), "ecosystem": str(d.get("ecosystem"))}}
            for d in chunk
        ]
        try:
            r = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=12)
            if r.status_code != 200:
                continue
            results = (r.json() or {}).get("results") or []
            for d, res in zip(chunk, results, strict=False):
                for v in (res.get("vulns") or [])[:5]:
                    vid = str(v.get("id") or "").strip()
                    if vid:
                        pkg_vuln_pairs.append((d, vid))
        except Exception:
            continue

    osv_cache = _read_json_file(OSV_CACHE_PATH, {})
    details_map = {}
    uncached = []
    for _, vid in pkg_vuln_pairs:
        if vid in details_map:
            continue
        cached = osv_cache.get(vid)
        if isinstance(cached, dict) and cached.get("cve_id"):
            details_map[vid] = cached
        elif vid not in uncached:
            uncached.append(vid)

    if uncached:
        def _fetch_one(vid):
            try:
                resp = requests.get(OSV_VULN_URL + urllib.parse.quote(vid, safe=""), timeout=6)
                if resp.status_code == 200:
                    return vid, _parse_osv_vuln_detail(resp.json() or {}, vid, kev_by_cve)
            except Exception:
                pass
            return vid, None

        with ThreadPoolExecutor(max_workers=8) as pool:
            for vid, parsed in pool.map(_fetch_one, uncached[:30]):
                if parsed:
                    details_map[vid] = parsed
                    osv_cache[vid] = parsed
        try:
            _write_json_file(OSV_CACHE_PATH, osv_cache)
        except Exception:
            pass

    out = []
    seen = set()
    for d, vid in pkg_vuln_pairs:
        det = details_map.get(vid)
        if not det:
            det_cve = _extract_canonical_cve({}, vid)
            det = {"osv_id": vid, "cve_id": det_cve, "severity": "medium", "cvss_score": 5.5, "fixed_version": "", "summary": f"Security advisory {vid} for {d['name']}"}
        dkey = (d["name"], det["cve_id"])
        if dkey in seen:
            continue
        seen.add(dkey)
        out.append({
            "package_name": d["name"],
            "installed_version": d["version"],
            "proc_match": False,
            "cve_id": det["cve_id"],
            "osv_id": f"{vid} ({d.get('ecosystem')}:{d.get('source_path', 'manifest')})",
            "severity": det["severity"],
            "cvss_score": float(det["cvss_score"]),
            "fixed_version": det["fixed_version"],
            "summary": det["summary"],
        })

    for wm in match_watchlist_entries(app_deps, platform="app", kev_by_cve=kev_by_cve):
        dkey = (wm["package_name"], wm["cve_id"])
        if dkey not in seen:
            seen.add(dkey)
            out.append(wm)
    return out


WINDOWS_TCP_AUG2024_KBS = {
    "KB5041585", "KB5041580", "KB5041578", "KB5041773",
    "KB5043064", "KB5044284", "KB5046617", "KB5048685",
    "KB5050009", "KB5051974", "KB5053598", "KB5055518",
}


def match_windows_packages(packages, os_name, kev_by_cve=None):
    kev_by_cve = kev_by_cve or {}
    sw_items = []
    kb_ids = set()
    for p in (packages or []):
        name = str(p.get("name") or "").strip()
        ver = str(p.get("version") or "").strip()
        if not name:
            continue
        if re.match(r"^KB\d{6,8}$", name.upper()) and ver.lower() == "installed":
            kb_ids.add(name.upper())
        else:
            sw_items.append({"ecosystem": "windows-uninstall", "name": name, "version": ver, "source_path": "HKLM-Uninstall"})

    out = match_watchlist_entries(sw_items, platform="windows", kev_by_cve=kev_by_cve)
    if kb_ids and not (kb_ids & WINDOWS_TCP_AUG2024_KBS):
        max_kb = max((int(k[2:]) for k in kb_ids if k[2:].isdigit()), default=0)
        if 0 < max_kb < 5041578:
            out.append({
                "package_name": os_name or "Microsoft Windows",
                "installed_version": f"MaxKB={max(kb_ids)}",
                "proc_match": True,
                "cve_id": "CVE-2024-38063",
                "osv_id": "WIN-HOTFIX-CHECK",
                "severity": "critical",
                "cvss_score": 9.8,
                "fixed_version": "Aug 2024+ Cumulative Update",
                "summary": "Windows TCP/IP IPv6 Zero-Click Remote Code Execution (missing Aug 2024+ Cumulative Update KB)",
            })
    return out


# ------------------------------------------------------------------ Scoring
def compute_priority(cvss=0.0, epss=0.0, is_kev=False, runtime_exposed=False, severity="medium"):
    sev = str(severity or "medium").lower()
    if float(cvss or 0.0) > 0.0:
        base = float(cvss) * 5.5
    else:
        fallback_map = {"critical": 50.0, "high": 38.0, "medium": 24.0, "low": 12.0, "info": 4.0}
        base = fallback_map.get(sev, 20.0)
    score = base + round(float(epss or 0.0) * 20.0) + (20.0 if is_kev else 0.0) + (10.0 if runtime_exposed else 0.0)
    return max(1, min(100, int(round(score))))


def compute_asset_scores(findings, posture_checks):
    open_f = [f for f in (findings or []) if f.get("status", "open") == "open"]
    crit = sum(1 for f in open_f if f.get("severity") == "critical")
    high = sum(1 for f in open_f if f.get("severity") == "high")
    med = sum(1 for f in open_f if f.get("severity") == "medium")
    low = sum(1 for f in open_f if f.get("severity") in ("low", "info"))
    kevs = sum(1 for f in open_f if int(f.get("is_kev") or 0) == 1)

    total_p = len(posture_checks or [])
    if total_p > 0:
        p_pass = sum(1 for c in posture_checks if c.get("passed"))
        p_fail = total_p - p_pass
        posture_score = int(round((p_pass / total_p) * 100))
    else:
        p_pass = 0
        p_fail = 0
        posture_score = 100

    top_prio = max([int(f.get("priority_score") or 0) for f in open_f], default=0)
    risk = min(100, int(round(top_prio * 0.5 + crit * 12 + high * 5 + kevs * 15 + p_fail * 4)))
    return {
        "cve_critical": crit,
        "cve_high": high,
        "cve_medium": med,
        "cve_low": low,
        "kev_count": kevs,
        "posture_pass": p_pass,
        "posture_fail": p_fail,
        "posture_score": posture_score,
        "exposure_score": risk,
    }


def _existing_finding_meta(ch_query, asset_id):
    res = ch_query(
        f"SELECT finding_id, status, first_seen FROM rastrosoc.exposure_findings FINAL "
        f"WHERE asset_id = {_sql_str(asset_id)}"
    )
    out = {}
    for r in (res.get("data") or []):
        out[r["finding_id"]] = {"status": r.get("status", "open"), "first_seen": r.get("first_seen") or _utc_ms_now()}
    return out


# ------------------------------------------------------------------ 1. Agent Ingestion
def ingest_agent_exposure(payload, ch_query, ch_insert, cfg=None, notify_fn=None):
    t0 = time.time()
    sensor_id = str(payload.get("sensor_id") or payload.get("agent_id") or "unknown").strip()
    asset_id = f"sensor:{sensor_id}"
    hostname = str(payload.get("hostname") or sensor_id)
    ip = str(payload.get("ip") or "-")
    os_name = str(payload.get("os") or payload.get("platform") or "unknown")
    os_id = str(payload.get("os_id") or "").lower()
    os_version = str(payload.get("os_version") or "")
    platform = str(payload.get("platform") or "linux")
    arch = str(payload.get("arch") or "x86_64")
    inv_hash = str(payload.get("inventory_hash") or "")
    packages = payload.get("packages") or []
    app_deps = payload.get("app_dependencies") or []
    open_ports = payload.get("open_ports") or []
    posture_checks = payload.get("posture_checks") or []
    crypto_inventory = payload.get("crypto_inventory") or None
    containers = payload.get("containers") or []
    now_utc = _utc_ms_now()

    kev_cache = load_kev_cache(auto_sync_if_missing=True)
    kev_by_cve = kev_cache.get("by_cve") or {}
    existing_meta = _existing_finding_meta(ch_query, asset_id)

    # Runtime context: open externally-bound ports & recent SIEM alerts on IP
    exposed_procs = [str(p.get("process") or "") for p in open_ports if p.get("exposed_all")]
    recent_alerts = 0
    if ip and ip not in ("-", "127.0.0.1"):
        try:
            ar = ch_query(
                f"SELECT count() AS c FROM rastrosoc.alerts "
                f"WHERE ts >= now() - INTERVAL 24 HOUR AND (src_ip = {_sql_str(ip)} OR dst_ip = {_sql_str(ip)} OR source_ip = {_sql_str(ip)})"
            )
            recent_alerts = int(((ar.get("data") or [{}])[0]).get("c") or 0)
        except Exception:
            recent_alerts = 0

    # Match OS packages, App SBOM-lite dependencies, and Windows Uninstall/KB entries via OSV + High-Profile Watchlist
    cve_matches = query_osv_for_packages(packages, os_id, os_version, exposed_procs, kev_by_cve)
    app_matches = query_osv_app_dependencies(app_deps, kev_by_cve=kev_by_cve)
    win_matches = match_windows_packages(packages, os_name, kev_by_cve=kev_by_cve) if platform == "windows" else []

    merged_matches = []
    seen_pairs = set()
    for m in (cve_matches + app_matches + win_matches):
        pk = (m.get("package_name"), m.get("cve_id"))
        if pk not in seen_pairs:
            seen_pairs.add(pk)
            merged_matches.append(m)
    cve_matches = merged_matches
    epss_map = lookup_epss_batch([m["cve_id"] for m in cve_matches])

    findings = []

    for m in cve_matches:
        cid = m["cve_id"]
        fid = f"cve:{m['package_name']}:{cid}"
        is_kev = 1 if cid in kev_by_cve else 0
        epss = float(epss_map.get(cid, 0.0))
        rt_exp = 1 if (m.get("proc_match") or recent_alerts > 0) else 0
        prio = compute_priority(m["cvss_score"], epss, bool(is_kev), bool(rt_exp), m["severity"])
        prev = existing_meta.get(fid, {})
        st = prev.get("status") if prev.get("status") == "accepted_risk" else "open"
        rem_cmd = f"apt-get update && apt-get install -y --only-upgrade {m['package_name']}" if platform == "linux" else f"Update {m['package_name']}"
        findings.append({
            "finding_id": fid,
            "asset_id": asset_id,
            "sensor_id": sensor_id,
            "hostname": hostname,
            "ip": ip,
            "category": "cve",
            "cve_id": cid,
            "title": m["summary"],
            "package_name": m["package_name"],
            "installed_version": m["installed_version"],
            "fixed_version": m["fixed_version"],
            "severity": m["severity"],
            "cvss_score": float(m["cvss_score"]),
            "epss_score": round(epss, 4),
            "is_kev": is_kev,
            "runtime_exposed": rt_exp,
            "priority_score": prio,
            "port": 0,
            "protocol": "",
            "evidence": f"Package {m['package_name']} {m['installed_version']} matched {m['osv_id']}" + (" [CISA KEV]" if is_kev else ""),
            "remediation_cmd": rem_cmd,
            "status": st,
            "first_seen": prev.get("first_seen") or now_utc,
            "last_seen": now_utc,
        })

    # CIS / Posture findings
    for chk in posture_checks:
        chk_id = str(chk.get("check_id") or "")
        if not chk_id:
            continue
        fid = f"posture:{chk_id}"
        passed = bool(chk.get("passed"))
        prev = existing_meta.get(fid)
        if not passed:
            sev = str(chk.get("severity") or "medium").lower()
            st = prev["status"] if (prev and prev.get("status") == "accepted_risk") else "open"
            prio = compute_priority(0.0, 0.0, False, False, sev)
            findings.append({
                "finding_id": fid,
                "asset_id": asset_id,
                "sensor_id": sensor_id,
                "hostname": hostname,
                "ip": ip,
                "category": "posture",
                "cve_id": chk_id,
                "title": str(chk.get("title") or chk_id),
                "package_name": "cis-benchmark",
                "installed_version": "non-compliant",
                "fixed_version": "compliant",
                "severity": sev,
                "cvss_score": 0.0,
                "epss_score": 0.0,
                "is_kev": 0,
                "runtime_exposed": 0,
                "priority_score": prio,
                "port": 0,
                "protocol": "",
                "evidence": str(chk.get("evidence") or ""),
                "remediation_cmd": str(chk.get("remediation") or ""),
                "status": st,
                "first_seen": (prev.get("first_seen") if prev else None) or now_utc,
                "last_seen": now_utc,
            })
        elif prev and prev.get("status") == "open":
            # Previously failing check now passes -> remediated
            findings.append({
                "finding_id": fid,
                "asset_id": asset_id,
                "sensor_id": sensor_id,
                "hostname": hostname,
                "ip": ip,
                "category": "posture",
                "cve_id": chk_id,
                "title": str(chk.get("title") or chk_id),
                "package_name": "cis-benchmark",
                "installed_version": "compliant",
                "fixed_version": "compliant",
                "severity": str(chk.get("severity") or "low").lower(),
                "cvss_score": 0.0,
                "epss_score": 0.0,
                "is_kev": 0,
                "runtime_exposed": 0,
                "priority_score": 1,
                "port": 0,
                "protocol": "",
                "evidence": f"PASSED: {chk.get('evidence', '')}",
                "remediation_cmd": str(chk.get("remediation") or ""),
                "status": "remediated",
                "first_seen": prev.get("first_seen") or now_utc,
                "last_seen": now_utc,
            })

    # Risky externally-bound ports
    for p in open_ports:
        port_num = int(p.get("port") or 0)
        if port_num in RISKY_EXPOSED_PORTS and p.get("exposed_all"):
            title, sev, rem = RISKY_EXPOSED_PORTS[port_num]
            fid = f"port:{port_num}"
            prev = existing_meta.get(fid, {})
            st = prev.get("status") if prev.get("status") == "accepted_risk" else "open"
            findings.append({
                "finding_id": fid,
                "asset_id": asset_id,
                "sensor_id": sensor_id,
                "hostname": hostname,
                "ip": ip,
                "category": "open_port",
                "cve_id": f"PORT-{port_num}",
                "title": f"{title} ({p.get('bind_addr', '*')}:{port_num})",
                "package_name": str(p.get("process") or "network-daemon"),
                "installed_version": str(p.get("proto") or "tcp"),
                "fixed_version": "localhost-only / firewall",
                "severity": sev,
                "cvss_score": 0.0,
                "epss_score": 0.0,
                "is_kev": 0,
                "runtime_exposed": 1,
                "priority_score": compute_priority(0.0, 0.0, False, True, sev),
                "port": port_num,
                "protocol": str(p.get("proto") or "tcp"),
                "evidence": f"Listening on {p.get('bind_addr')}:{port_num} (process={p.get('process', '-')}, pid={p.get('pid', 0)})",
                "remediation_cmd": rem,
                "status": st,
                "first_seen": prev.get("first_seen") or now_utc,
                "last_seen": now_utc,
            })

    pqc_eval = {"rows": 0, "findings": []}
    if isinstance(crypto_inventory, dict):
        try:
            import pqc_engine
            pqc_eval = pqc_engine.evaluate_host_cbom(asset_id, sensor_id, hostname, ip, crypto_inventory, ch_insert)
            for pf in (pqc_eval.get("findings") or []):
                prev = existing_meta.get(pf["finding_id"], {})
                if prev.get("status") == "accepted_risk":
                    pf["status"] = "accepted_risk"
                pf["first_seen"] = prev.get("first_seen") or now_utc
                findings.append(pf)
        except Exception:
            pass

    cwpp_eval = {"workloads": 0, "findings": []}
    if isinstance(containers, list) and containers:
        cwpp_eval = ingest_cwpp_workloads(asset_id, sensor_id, hostname, ip, containers, ch_insert, existing_meta=existing_meta)
        findings.extend(cwpp_eval.get("findings") or [])

    if findings:
        ch_insert("rastrosoc.exposure_findings", findings)

    scores = compute_asset_scores(findings, posture_checks)
    pkg_sample = [{"name": p.get("name"), "version": p.get("version")} for p in packages[:60]]
    asset_row = {
        "asset_id": asset_id,
        "sensor_id": sensor_id,
        "hostname": hostname,
        "ip": ip,
        "os_name": os_name,
        "platform": platform,
        "arch": arch,
        "source": "rust_agent",
        "packages_count": len(packages),
        "open_ports_count": len(open_ports),
        "cve_critical": scores["cve_critical"],
        "cve_high": scores["cve_high"],
        "cve_medium": scores["cve_medium"],
        "cve_low": scores["cve_low"],
        "kev_count": scores["kev_count"],
        "posture_pass": scores["posture_pass"],
        "posture_fail": scores["posture_fail"],
        "posture_score": scores["posture_score"],
        "exposure_score": scores["exposure_score"],
        "inventory_hash": inv_hash,
        "open_ports_json": json.dumps(open_ports[:80]),
        "packages_sample_json": json.dumps(pkg_sample),
        "scanned_at": now_utc,
    }
    ch_insert("rastrosoc.exposure_assets", [asset_row])

    dur_ms = int((time.time() - t0) * 1000)
    open_cnt = sum(1 for f in findings if f.get("status") == "open")
    ch_insert("rastrosoc.exposure_scans", [{
        "scan_id": "exp_" + uuid.uuid4().hex[:12],
        "scan_type": "agent_inventory",
        "target": f"{hostname} ({ip})",
        "triggered_by": f"agent:{sensor_id}",
        "status": "completed",
        "assets_scanned": 1,
        "findings_total": open_cnt,
        "critical_high": scores["cve_critical"] + scores["cve_high"],
        "duration_ms": dur_ms,
        "summary_json": json.dumps({
            "packages": len(packages),
            "open_ports": len(open_ports),
            "cve_matches": len(cve_matches),
            "posture_score": scores["posture_score"],
            "exposure_score": scores["exposure_score"],
        }),
        "started_at": now_utc,
    }])

    drifts = detect_exposure_drifts(
        asset_id, hostname, ip, open_ports, findings, posture_checks,
        ch_insert, cfg=cfg, notify_fn=notify_fn,
    )

    return {
        "ok": True,
        "asset_id": asset_id,
        "packages_count": len(packages),
        "app_deps_count": len(app_deps),
        "open_ports_count": len(open_ports),
        "cve_matches": len(cve_matches),
        "open_findings": open_cnt,
        "posture_score": scores["posture_score"],
        "exposure_score": scores["exposure_score"],
        "kev_count": scores["kev_count"],
        "drifts_detected": len(drifts),
        "pqc_items": pqc_eval.get("rows", 0),
        "cwpp_workloads": cwpp_eval.get("workloads", 0),
        "duration_ms": dur_ms,
    }


def ingest_cwpp_workloads(asset_id, sensor_id, hostname, ip, containers, ch_insert, existing_meta=None):
    now_utc = _utc_ms_now()
    rows = []
    findings = []
    existing_meta = existing_meta or {}
    for c in (containers or [])[:150]:
        if not isinstance(c, dict):
            continue
        cid = str(c.get("container_id") or c.get("id") or "")
        cname = str(c.get("container_name") or c.get("name") or cid[:12] or "container")
        if not cid:
            cid = hashlib.sha256(f"{asset_id}:{cname}".encode()).hexdigest()[:16]
        priv = 1 if c.get("privileged") else 0
        hnet = 1 if c.get("host_network") else 0
        hpid = 1 if c.get("host_pid") else 0
        root = 1 if c.get("run_as_root") else 0
        sock = 1 if c.get("sock_mounted") else 0
        flags = list(c.get("risk_flags") or [])
        if priv and "privileged" not in flags:
            flags.append("privileged")
        if sock and "runtime_socket_mounted" not in flags:
            flags.append("runtime_socket_mounted")
        if hpid and "hostPID" not in flags:
            flags.append("hostPID")
        if hnet and "hostNetwork" not in flags:
            flags.append("hostNetwork")
        if root and "runAsRoot" not in flags:
            flags.append("runAsRoot")

        rscore = min(100, priv * 45 + sock * 40 + hpid * 25 + hnet * 20 + root * 15)
        rows.append({
            "asset_id": asset_id,
            "container_id": cid,
            "sensor_id": sensor_id,
            "hostname": hostname,
            "ip": ip,
            "runtime": str(c.get("runtime") or "containerd"),
            "pod_name": str(c.get("pod_name") or cname),
            "namespace": str(c.get("namespace") or "default"),
            "container_name": cname,
            "image": str(c.get("image") or "unknown"),
            "state": str(c.get("state") or "running").lower(),
            "privileged": priv,
            "host_network": hnet,
            "host_pid": hpid,
            "run_as_root": root,
            "sock_mounted": sock,
            "risk_score": rscore,
            "risk_flags_json": json.dumps(flags),
            "scanned_at": now_utc,
        })
        if priv or sock or hpid or hnet or root:
            sev = "critical" if (priv or sock) else ("high" if (hpid or hnet) else "medium")
            fid = f"cwpp:{cid[:24]}"
            prev = existing_meta.get(fid, {})
            st = prev.get("status") if prev.get("status") == "accepted_risk" else "open"
            findings.append({
                "finding_id": fid,
                "asset_id": asset_id,
                "sensor_id": sensor_id,
                "hostname": hostname,
                "ip": ip,
                "category": "cwpp",
                "cve_id": f"CWPP-{cname.upper()[:20]}",
                "title": f"Container Risk ({', '.join(flags[:3])}): {cname} on {hostname}",
                "package_name": str(c.get("image") or cname),
                "installed_version": str(c.get("runtime") or "container"),
                "fixed_version": "non-root / drop CAP_SYS_ADMIN",
                "severity": sev,
                "cvss_score": 9.0 if sev == "critical" else (7.5 if sev == "high" else 5.0),
                "epss_score": 0.0,
                "is_kev": 0,
                "runtime_exposed": 1,
                "priority_score": max(rscore, 55),
                "port": 0,
                "protocol": str(c.get("runtime") or "container"),
                "evidence": f"pod={c.get('namespace', 'default')}/{c.get('pod_name', cname)} image={c.get('image', '')} flags={','.join(flags)}",
                "remediation_cmd": "Set securityContext.privileged=false, runAsNonRoot=true, and remove hostPath socket mounts",
                "status": st,
                "first_seen": prev.get("first_seen") or now_utc,
                "last_seen": now_utc,
            })
    if rows and ch_insert:
        ch_insert("rastrosoc.cwpp_workloads", rows)
    return {"workloads": len(rows), "findings": findings}


def list_cwpp_workloads(ch_query, limit=120):
    lim = max(1, min(400, int(limit or 120)))
    rows = ch_query(
        f"SELECT asset_id, container_id, sensor_id, hostname, ip, runtime, pod_name, namespace, "
        f"container_name, image, state, privileged, host_network, host_pid, run_as_root, sock_mounted, "
        f"risk_score, risk_flags_json, scanned_at "
        f"FROM rastrosoc.cwpp_workloads FINAL ORDER BY risk_score DESC, scanned_at DESC LIMIT {lim}"
    ).get("data") or []
    for r in rows:
        r["scanned_wib"] = utc_str_to_wib(r.get("scanned_at"))
        try:
            r["risk_flags"] = json.loads(r.get("risk_flags_json") or "[]")
        except Exception:
            r["risk_flags"] = []
    summary = {
        "total": len(rows),
        "privileged": sum(1 for r in rows if int(r.get("privileged") or 0) == 1),
        "host_escape": sum(1 for r in rows if int(r.get("host_pid") or 0) == 1 or int(r.get("host_network") or 0) == 1 or int(r.get("sock_mounted") or 0) == 1),
        "run_as_root": sum(1 for r in rows if int(r.get("run_as_root") or 0) == 1),
        "hosts": len({r.get("hostname") for r in rows if r.get("hostname")}),
    }
    return {"summary": summary, "workloads": rows}


# ------------------------------------------------------------------ 2. Defensive Network/TLS/HTTP Probe
def _expand_probe_targets(target_spec, cfg):
    raw = str(target_spec or "").strip()
    if not raw:
        raise ValueError("Target IP or CIDR is required")
    allowed_extra = set((cfg or {}).get("exposure", {}).get("allowed_targets") or [])
    hosts = []
    for part in [x.strip() for x in raw.split(",") if x.strip()]:
        if "/" in part:
            net = ipaddress.ip_network(part, strict=False)
            if net.num_addresses > 256:
                raise ValueError(f"CIDR prefix too broad ({part}); max /24 allowed")
            cand = [str(ip) for ip in net.hosts()] or [str(net.network_address)]
        else:
            ip_obj = ipaddress.ip_address(part)
            cand = [str(ip_obj)]
        for ip_s in cand:
            ip_o = ipaddress.ip_address(ip_s)
            if not (ip_o.is_private or ip_o.is_loopback or ip_s in allowed_extra):
                raise ValueError(f"Blocked out-of-scope public IP {ip_s}: only RFC1918/loopback targets permitted without explicit config allowlist")
            if ip_s not in hosts:
                hosts.append(ip_s)
        if len(hosts) > 64:
            raise ValueError("Max 64 hosts per defensive probe scan")
    return hosts


def _probe_tcp_port(ip, port, timeout=0.75):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            banner = ""
            if port in (21, 22, 25, 110, 143):
                sock.settimeout(0.6)
                try:
                    banner = sock.recv(256).decode("utf-8", errors="replace").strip().splitlines()[0]
                except Exception:
                    banner = ""
            return True, banner[:160]
    except Exception:
        return False, ""


def _inspect_tls(ip, port, hostname):
    issues = []
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=1.5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname or ip) as ssock:
                ver = ssock.version() or ""
                if ver in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    issues.append({
                        "finding_id": f"tls:weak_proto:{port}",
                        "category": "tls",
                        "cve_id": f"TLS-WEAK-{port}",
                        "title": f"Deprecated TLS Protocol Enabled ({ver}) on port {port}",
                        "severity": "high",
                        "port": port,
                        "evidence": f"Negotiated {ver} on {ip}:{port}",
                        "remediation": "Restrict Nginx/TLS service to TLSv1.2 and TLSv1.3 only",
                    })
                # Read leaf certificate info
                ctx_v = ssl.create_default_context()
                try:
                    with socket.create_connection((ip, port), timeout=1.5) as s2:
                        with ctx_v.wrap_socket(s2, server_hostname=hostname or ip) as ss2:
                            cert = ss2.getpeercert()
                            if cert and cert.get("notAfter"):
                                exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                                days_left = (exp - datetime.now(timezone.utc)).days
                                if days_left < 0:
                                    issues.append({
                                        "finding_id": f"tls:expired:{port}",
                                        "category": "tls",
                                        "cve_id": f"TLS-EXPIRED-{port}",
                                        "title": f"Expired X.509 Certificate on port {port}",
                                        "severity": "high",
                                        "port": port,
                                        "evidence": f"Certificate expired {-days_left} days ago ({cert['notAfter']})",
                                        "remediation": "Renew and reload TLS certificate",
                                    })
                                elif days_left < 30:
                                    issues.append({
                                        "finding_id": f"tls:expiring:{port}",
                                        "category": "tls",
                                        "cve_id": f"TLS-EXPIRING-{port}",
                                        "title": f"X.509 Certificate Expiring in {days_left} Days (port {port})",
                                        "severity": "medium",
                                        "port": port,
                                        "evidence": f"notAfter={cert['notAfter']}",
                                        "remediation": "Schedule certificate renewal before expiration",
                                    })
                except ssl.SSLCertVerificationError as ve:
                    issues.append({
                        "finding_id": f"tls:untrusted:{port}",
                        "category": "tls",
                        "cve_id": f"TLS-SELF-SIGNED-{port}",
                        "title": f"Self-Signed or Untrusted TLS Certificate on port {port}",
                        "severity": "low",
                        "port": port,
                        "evidence": f"Verification note: {str(ve)[:160]} ({ver})",
                        "remediation": "Replace self-signed certificate with internal CA or ACME certificate for production",
                    })
                except Exception:
                    pass
    except Exception:
        pass
    return issues


def _extract_banners_from_text(text, src_tag, port):
    found = []
    s = str(text or "")
    patterns = [
        (r"OpenSSH[_\s/](\d+\.\d+(?:p\d+)?)", "openssh"),
        (r"nginx/(\d+\.\d+(?:\.\d+)?)", "nginx"),
        (r"Apache/(\d+\.\d+(?:\.\d+)?)", "apache"),
        (r"PHP/(\d+\.\d+(?:\.\d+)?)", "php"),
        (r"Next\.js\s+v?(\d+\.\d+\.\d+)", "next"),
        (r"Microsoft-IIS/(\d+\.\d+)", "iis"),
    ]
    for pat, prod in patterns:
        m = re.search(pat, s, re.IGNORECASE)
        if m:
            found.append({
                "ecosystem": "banner",
                "name": prod,
                "version": m.group(1),
                "source_path": f"{src_tag}:{port}",
                "port": port,
            })
    return found


def _inspect_http_headers(ip, port):
    issues = []
    banners = []
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{ip}:{port}/"
    try:
        # Active probe inspects TLS/HTTP targets that may carry self-signed certs
        r = requests.get(url, timeout=2.0, verify=False, allow_redirects=False)  # nosec B501
        hdrs = {k.lower(): v for k, v in r.headers.items()}
        missing = []
        if scheme == "https" and "strict-transport-security" not in hdrs:
            missing.append("Strict-Transport-Security")
        if "x-frame-options" not in hdrs and "frame-ancestors" not in hdrs.get("content-security-policy", "").lower():
            missing.append("X-Frame-Options")
        if "x-content-type-options" not in hdrs:
            missing.append("X-Content-Type-Options")
        if "content-security-policy" not in hdrs:
            missing.append("Content-Security-Policy")
        if missing:
            issues.append({
                "finding_id": f"http:headers:{port}",
                "category": "http_header",
                "cve_id": f"HTTP-HDR-{port}",
                "title": f"Missing HTTP Security Headers on port {port} ({', '.join(missing[:2])})",
                "severity": "low",
                "port": port,
                "evidence": f"GET {url} HTTP {r.status_code}; missing: {', '.join(missing)}",
                "remediation": "Add add_header directives (X-Content-Type-Options, X-Frame-Options, CSP, HSTS) in Nginx/web server",
            })
        srv_hdr = hdrs.get("server", "")
        xpb_hdr = hdrs.get("x-powered-by", "")
        if srv_hdr and any(ch.isdigit() for ch in srv_hdr):
            issues.append({
                "finding_id": f"http:banner:{port}",
                "category": "http_header",
                "cve_id": f"HTTP-BANNER-{port}",
                "title": f"Web Server Version Banner Exposed on port {port} ({srv_hdr})",
                "severity": "low",
                "port": port,
                "evidence": f"Server: {srv_hdr}",
                "remediation": "Set server_tokens off; in Nginx or hide Server version header",
            })
        banners.extend(_extract_banners_from_text(srv_hdr, "http-server", port))
        banners.extend(_extract_banners_from_text(xpb_hdr, "http-x-powered-by", port))
        meta_gen = re.findall(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', r.text[:4096], re.IGNORECASE)
        for mg in meta_gen:
            banners.extend(_extract_banners_from_text(mg, "html-meta-generator", port))
    except Exception:
        pass
    return issues, banners


def run_network_exposure_probe(target_spec, ports=None, actor="admin", cfg=None, ch_query=None, ch_insert=None, notify_fn=None):
    t0 = time.time()
    hosts = _expand_probe_targets(target_spec, cfg)
    scan_ports = sorted({int(p) for p in (ports or DEFAULT_PROBE_PORTS) if 1 <= int(p) <= 65535})[:128]
    now_utc = _utc_ms_now()
    kev_by_cve = (load_kev_cache(auto_sync_if_missing=True).get("by_cve") or {})

    all_assets = []
    all_findings = []
    total_open_ports = 0

    for ip in hosts:
        asset_id = f"net:{ip}"
        existing_meta = _existing_finding_meta(ch_query, asset_id) if ch_query else {}
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            hostname = ip

        open_ports = []
        with ThreadPoolExecutor(max_workers=24) as pool:
            futs = [(p, pool.submit(_probe_tcp_port, ip, p)) for p in scan_ports]
            for p, fut in futs:
                is_open, banner = fut.result()
                if is_open:
                    open_ports.append({"proto": "tcp", "bind_addr": ip, "port": p, "process": banner or "tcp-service", "exposed_all": True})

        if not open_ports:
            continue
        total_open_ports += len(open_ports)

        raw_issues = []
        passive_banners = []
        for op in open_ports:
            pnum = op["port"]
            if op.get("process"):
                passive_banners.extend(_extract_banners_from_text(op["process"], "tcp-banner", pnum))
            if pnum in RISKY_EXPOSED_PORTS:
                title, sev, rem = RISKY_EXPOSED_PORTS[pnum]
                raw_issues.append({
                    "finding_id": f"port:{pnum}",
                    "category": "open_port",
                    "cve_id": f"PORT-{pnum}",
                    "title": f"{title} on {ip}:{pnum}",
                    "severity": sev,
                    "port": pnum,
                    "evidence": f"TCP {ip}:{pnum} reachable via network probe ({op['process']})",
                    "remediation": rem,
                })
            if pnum in TLS_PROBE_PORTS:
                raw_issues.extend(_inspect_tls(ip, pnum, hostname))
            if pnum in HTTP_PROBE_PORTS:
                h_iss, h_ban = _inspect_http_headers(ip, pnum)
                raw_issues.extend(h_iss)
                passive_banners.extend(h_ban)

        banner_cves = match_watchlist_entries(passive_banners, platform="network", kev_by_cve=kev_by_cve)
        banner_epss = lookup_epss_batch([m["cve_id"] for m in banner_cves])

        host_findings = []
        for bm in banner_cves:
            cid = bm["cve_id"]
            fid = f"cve:{bm['package_name']}:{cid}"
            prev = existing_meta.get(fid, {})
            st = prev.get("status") if prev.get("status") == "accepted_risk" else "open"
            is_kev = 1 if cid in kev_by_cve else 0
            epss = float(banner_epss.get(cid, 0.0))
            prio = compute_priority(bm["cvss_score"], epss, bool(is_kev), True, bm["severity"])
            host_findings.append({
                "finding_id": fid,
                "asset_id": asset_id,
                "sensor_id": "",
                "hostname": hostname,
                "ip": ip,
                "category": "cve",
                "cve_id": cid,
                "title": bm["summary"],
                "package_name": bm["package_name"],
                "installed_version": bm["installed_version"],
                "fixed_version": bm["fixed_version"],
                "severity": bm["severity"],
                "cvss_score": float(bm["cvss_score"]),
                "epss_score": round(epss, 4),
                "is_kev": is_kev,
                "runtime_exposed": 1,
                "priority_score": prio,
                "port": 0,
                "protocol": "tcp",
                "evidence": f"Passive service banner matched {bm['package_name']} {bm['installed_version']} ({bm['osv_id']})",
                "remediation_cmd": f"Upgrade {bm['package_name']} to {bm['fixed_version']} and suppress version banners",
                "status": st,
                "first_seen": prev.get("first_seen") or now_utc,
                "last_seen": now_utc,
            })

        for iss in raw_issues:
            fid = iss["finding_id"]
            prev = existing_meta.get(fid, {})
            st = prev.get("status") if prev.get("status") == "accepted_risk" else "open"
            sev = iss["severity"]
            prio = compute_priority(0.0, 0.0, False, True, sev)
            host_findings.append({
                "finding_id": fid,
                "asset_id": asset_id,
                "sensor_id": "",
                "hostname": hostname,
                "ip": ip,
                "category": iss["category"],
                "cve_id": iss["cve_id"],
                "title": iss["title"],
                "package_name": "network-service",
                "installed_version": str(iss.get("port") or ""),
                "fixed_version": "hardened",
                "severity": sev,
                "cvss_score": 0.0,
                "epss_score": 0.0,
                "is_kev": 0,
                "runtime_exposed": 1,
                "priority_score": prio,
                "port": int(iss.get("port") or 0),
                "protocol": "tcp",
                "evidence": iss["evidence"],
                "remediation_cmd": iss["remediation"],
                "status": st,
                "first_seen": prev.get("first_seen") or now_utc,
                "last_seen": now_utc,
            })

        all_findings.extend(host_findings)
        scores = compute_asset_scores(host_findings, [])
        all_assets.append({
            "asset_id": asset_id,
            "sensor_id": "",
            "hostname": hostname,
            "ip": ip,
            "os_name": "Agentless Network Host (Defensive Probe)",
            "platform": "network",
            "arch": "-",
            "source": "network_probe",
            "packages_count": 0,
            "open_ports_count": len(open_ports),
            "cve_critical": scores["cve_critical"],
            "cve_high": scores["cve_high"],
            "cve_medium": scores["cve_medium"],
            "cve_low": scores["cve_low"],
            "kev_count": scores["kev_count"],
            "posture_pass": 0,
            "posture_fail": 0,
            "posture_score": 100,
            "exposure_score": scores["exposure_score"],
            "inventory_hash": hashlib.sha256(json.dumps(open_ports).encode()).hexdigest()[:16],
            "open_ports_json": json.dumps(open_ports),
            "packages_sample_json": "[]",
            "scanned_at": now_utc,
        })
        if ch_insert:
            detect_exposure_drifts(
                asset_id, hostname, ip, open_ports, host_findings, [],
                ch_insert, cfg=cfg, notify_fn=notify_fn,
            )

    if ch_insert:
        if all_findings:
            ch_insert("rastrosoc.exposure_findings", all_findings)
        if all_assets:
            ch_insert("rastrosoc.exposure_assets", all_assets)

    dur_ms = int((time.time() - t0) * 1000)
    crit_high = sum(1 for f in all_findings if f.get("severity") in ("critical", "high"))
    if ch_insert:
        ch_insert("rastrosoc.exposure_scans", [{
            "scan_id": "probe_" + uuid.uuid4().hex[:12],
            "scan_type": "network_probe",
            "target": str(target_spec),
            "triggered_by": str(actor),
            "status": "completed",
            "assets_scanned": len(all_assets),
            "findings_total": len(all_findings),
            "critical_high": crit_high,
            "duration_ms": dur_ms,
            "summary_json": json.dumps({"hosts_checked": len(hosts), "alive_assets": len(all_assets), "open_ports_total": total_open_ports}),
            "started_at": now_utc,
        }])

    return {
        "ok": True,
        "target": target_spec,
        "hosts_checked": len(hosts),
        "assets_discovered": len(all_assets),
        "open_ports_total": total_open_ports,
        "findings_total": len(all_findings),
        "critical_high": crit_high,
        "duration_ms": dur_ms,
        "assets": all_assets,
        "findings": all_findings[:40],
    }


# ------------------------------------------------------------------ 3. Scanner Importer (Nuclei / Trivy / SARIF)
def import_scanner_report(raw_text, fmt="auto", actor="admin", ch_query=None, ch_insert=None):
    t0 = time.time()
    txt = str(raw_text or "").strip()
    if not txt:
        raise ValueError("Report payload is empty")

    records = []
    detected_fmt = fmt

    # Try JSON first (Trivy JSON or SARIF or Nuclei JSON array)
    parsed_json = None
    try:
        parsed_json = json.loads(txt)
    except Exception:
        parsed_json = None

    if isinstance(parsed_json, dict) and ("runs" in parsed_json or parsed_json.get("version") == "2.1.0"):
        detected_fmt = "sarif"
        for run in (parsed_json.get("runs") or []):
            rules_meta = {r.get("id"): r for r in ((run.get("tool") or {}).get("driver") or {}).get("rules", []) if r.get("id")}
            for res in (run.get("results") or []):
                rid = str(res.get("ruleId") or "SARIF-FINDING")
                rm = rules_meta.get(rid, {})
                msg = str((res.get("message") or {}).get("text") or rm.get("shortDescription", {}).get("text") or rid)
                lvl = str(res.get("level") or "warning").lower()
                sev = "high" if lvl == "error" else ("medium" if lvl == "warning" else "low")
                locs = res.get("locations") or []
                uri = str((((locs[0].get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri") if locs else "sarif-target") or "sarif-target")
                records.append({"host": uri.split("/")[0], "id": rid, "title": msg[:240], "severity": sev, "pkg": uri, "ver": "", "fixed": "", "ev": msg[:240]})
    elif isinstance(parsed_json, dict) and "Results" in parsed_json:
        detected_fmt = "trivy_json"
        art = str(parsed_json.get("ArtifactName") or "trivy-target")
        for res in (parsed_json.get("Results") or []):
            tgt = str(res.get("Target") or art)
            for v in (res.get("Vulnerabilities") or []):
                vid = str(v.get("VulnerabilityID") or "")
                records.append({
                    "host": tgt,
                    "id": vid,
                    "title": str(v.get("Title") or v.get("Description") or vid)[:240],
                    "severity": str(v.get("Severity") or "medium").lower(),
                    "pkg": str(v.get("PkgName") or ""),
                    "ver": str(v.get("InstalledVersion") or ""),
                    "fixed": str(v.get("FixedVersion") or ""),
                    "cvss": float(((list((v.get("CVSS") or {}).values())[0] or {}).get("V3Score") or 0.0)) if isinstance(v.get("CVSS"), dict) and v.get("CVSS") else 0.0,
                    "ev": f"Trivy match on {tgt}",
                })
    else:
        # Nuclei JSONL (one JSON object per line) or JSON array
        lines_objs = parsed_json if isinstance(parsed_json, list) else []
        if not lines_objs:
            for line in txt.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    lines_objs.append(json.loads(line))
                except Exception:
                    continue
        if lines_objs:
            detected_fmt = "nuclei_jsonl"
            for obj in lines_objs:
                info = obj.get("info") or {}
                tid = str(obj.get("template-id") or info.get("name") or "nuclei-check")
                cves = ((info.get("classification") or {}).get("cve-id") or [])
                cid = str(cves[0]).upper() if isinstance(cves, list) and cves else tid.upper()
                host = str(obj.get("host") or obj.get("matched-at") or obj.get("ip") or "imported-host")
                records.append({
                    "host": host,
                    "id": cid,
                    "title": str(info.get("name") or tid)[:240],
                    "severity": str(info.get("severity") or "medium").lower(),
                    "pkg": tid,
                    "ver": str(obj.get("matched-at") or ""),
                    "fixed": "",
                    "ev": f"Nuclei template {tid} matched {obj.get('matched-at') or host}",
                })

    if not records:
        raise ValueError("Could not parse findings from input (supported: Nuclei JSONL, Trivy JSON, SARIF)")

    kev_by_cve = (load_kev_cache(auto_sync_if_missing=True).get("by_cve") or {})
    cve_candidates = []
    for r in records:
        m = re.search(r"CVE-\d{4}-\d{4,7}", str(r.get("id", "")).upper() + " " + str(r.get("title", "")).upper())
        if m:
            r["cve_id"] = m.group(0)
            cve_candidates.append(r["cve_id"])
        else:
            r["cve_id"] = str(r.get("id") or "IMPORT")
    epss_map = lookup_epss_batch(cve_candidates)
    now_utc = _utc_ms_now()

    by_host = {}
    all_findings = []
    for rec in records:
        host = str(rec["host"] or "imported-asset").strip()
        host_clean = re.sub(r"^https?://", "", host).split("/")[0].split(":")[0] or host
        asset_id = f"import:{host_clean}"
        cid = rec["cve_id"]
        is_kev = 1 if cid in kev_by_cve else 0
        epss = float(epss_map.get(cid, 0.0))
        sev = rec.get("severity", "medium")
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "medium"
        cvss = float(rec.get("cvss") or 0.0)
        prio = compute_priority(cvss, epss, bool(is_kev), True, sev)
        fid = "imp:" + hashlib.sha256(f"{asset_id}:{rec['id']}:{rec['pkg']}".encode()).hexdigest()[:14]
        f_row = {
            "finding_id": fid,
            "asset_id": asset_id,
            "sensor_id": "",
            "hostname": host_clean,
            "ip": host_clean if re.match(r"^\d+\.\d+\.\d+\.\d+$", host_clean) else "-",
            "category": "imported",
            "cve_id": cid,
            "title": rec["title"],
            "package_name": str(rec.get("pkg") or detected_fmt),
            "installed_version": str(rec.get("ver") or ""),
            "fixed_version": str(rec.get("fixed") or ""),
            "severity": sev,
            "cvss_score": cvss,
            "epss_score": round(epss, 4),
            "is_kev": is_kev,
            "runtime_exposed": 1,
            "priority_score": prio,
            "port": 0,
            "protocol": "",
            "evidence": str(rec.get("ev") or ""),
            "remediation_cmd": "",
            "status": "open",
            "first_seen": now_utc,
            "last_seen": now_utc,
        }
        all_findings.append(f_row)
        by_host.setdefault(asset_id, {"hostname": host_clean, "ip": f_row["ip"], "findings": []})["findings"].append(f_row)

    asset_rows = []
    for aid, grp in by_host.items():
        scores = compute_asset_scores(grp["findings"], [])
        asset_rows.append({
            "asset_id": aid,
            "sensor_id": "",
            "hostname": grp["hostname"],
            "ip": grp["ip"],
            "os_name": f"Imported ({detected_fmt})",
            "platform": "import",
            "arch": "-",
            "source": "import",
            "packages_count": 0,
            "open_ports_count": 0,
            "cve_critical": scores["cve_critical"],
            "cve_high": scores["cve_high"],
            "cve_medium": scores["cve_medium"],
            "cve_low": scores["cve_low"],
            "kev_count": scores["kev_count"],
            "posture_pass": 0,
            "posture_fail": 0,
            "posture_score": 100,
            "exposure_score": scores["exposure_score"],
            "inventory_hash": hashlib.sha256(txt.encode()).hexdigest()[:16],
            "open_ports_json": "[]",
            "packages_sample_json": "[]",
            "scanned_at": now_utc,
        })

    if ch_insert:
        ch_insert("rastrosoc.exposure_findings", all_findings)
        ch_insert("rastrosoc.exposure_assets", asset_rows)
        dur_ms = int((time.time() - t0) * 1000)
        ch_insert("rastrosoc.exposure_scans", [{
            "scan_id": "imp_" + uuid.uuid4().hex[:12],
            "scan_type": f"import_{detected_fmt}",
            "target": ", ".join(list(by_host.keys())[:4]),
            "triggered_by": str(actor),
            "status": "completed",
            "assets_scanned": len(asset_rows),
            "findings_total": len(all_findings),
            "critical_high": sum(1 for f in all_findings if f["severity"] in ("critical", "high")),
            "duration_ms": dur_ms,
            "summary_json": json.dumps({"format": detected_fmt, "imported_records": len(all_findings)}),
            "started_at": now_utc,
        }])

    return {
        "ok": True,
        "format": detected_fmt,
        "assets_imported": len(asset_rows),
        "findings_imported": len(all_findings),
        "kev_matched": sum(1 for f in all_findings if f["is_kev"] == 1),
    }


# ------------------------------------------------------------------ 4. Queries & Mutations
def get_exposure_summary(ch_query):
    kev = load_kev_cache(auto_sync_if_missing=False)
    ar = (ch_query(
        "SELECT count() AS assets_total, "
        "round(avg(exposure_score), 1) AS avg_exposure_score, "
        "round(avg(posture_score), 1) AS avg_posture_score, "
        "sum(open_ports_count) AS total_open_ports "
        "FROM rastrosoc.exposure_assets FINAL"
    ).get("data") or [{}])[0]
    fr = (ch_query(
        "SELECT count() AS findings_open, "
        "countIf(is_kev = 1) AS kev_open, "
        "countIf(severity = 'critical') AS critical_open, "
        "countIf(severity = 'high') AS high_open, "
        "countIf(category = 'posture') AS posture_open "
        "FROM rastrosoc.exposure_findings FINAL WHERE status = 'open'"
    ).get("data") or [{}])[0]
    return {
        "assets_total": int(ar.get("assets_total") or 0),
        "avg_exposure_score": float(ar.get("avg_exposure_score") or 0.0),
        "avg_posture_score": float(ar.get("avg_posture_score") or 100.0),
        "total_open_ports": int(ar.get("total_open_ports") or 0),
        "findings_open": int(fr.get("findings_open") or 0),
        "kev_open": int(fr.get("kev_open") or 0),
        "critical_open": int(fr.get("critical_open") or 0),
        "high_open": int(fr.get("high_open") or 0),
        "posture_open": int(fr.get("posture_open") or 0),
        "kev_feed_count": int(kev.get("count") or 0),
        "kev_synced_wib": kev.get("synced_at_wib") or "never",
    }


def list_exposure_assets(ch_query, limit=100):
    lim = max(1, min(500, int(limit or 100)))
    rows = ch_query(
        f"SELECT asset_id, sensor_id, hostname, ip, os_name, platform, arch, source, "
        f"packages_count, open_ports_count, cve_critical, cve_high, cve_medium, cve_low, kev_count, "
        f"posture_pass, posture_fail, posture_score, exposure_score, open_ports_json, scanned_at "
        f"FROM rastrosoc.exposure_assets FINAL ORDER BY exposure_score DESC, scanned_at DESC LIMIT {lim}"
    ).get("data") or []
    out = []
    for r in rows:
        item = dict(r)
        try:
            ports = json.loads(item.pop("open_ports_json", "[]") or "[]")
            for p in ports:
                if isinstance(p, dict) and p.get("process"):
                    p["process"] = re.sub(r"\bwazuh\b", "rastro", str(p["process"]), flags=re.IGNORECASE)
            item["open_ports"] = ports
        except Exception:
            item["open_ports"] = []
        item["scanned_at_wib"] = utc_str_to_wib(item.get("scanned_at"))
        out.append(item)
    return out


def list_exposure_findings(ch_query, asset_id="", category="", severity="", kev_only=False, status="open", q="", limit=200):
    lim = max(1, min(500, int(limit or 200)))
    where = ["1=1"]
    if asset_id:
        where.append(f"asset_id = {_sql_str(asset_id)}")
    if category:
        where.append(f"category = {_sql_str(category)}")
    if severity:
        where.append(f"severity = {_sql_str(severity)}")
    if kev_only:
        where.append("is_kev = 1")
    if status and status != "all":
        where.append(f"status = {_sql_str(status)}")
    if q:
        qs = _sql_str(f"%{q}%")
        where.append(f"(positionCaseInsensitive(title, {_sql_str(q)}) > 0 OR cve_id ILIKE {qs} OR package_name ILIKE {qs} OR hostname ILIKE {qs})")
    rows = ch_query(
        f"SELECT finding_id, asset_id, sensor_id, hostname, ip, category, cve_id, title, "
        f"package_name, installed_version, fixed_version, severity, cvss_score, epss_score, "
        f"is_kev, runtime_exposed, priority_score, port, protocol, evidence, remediation_cmd, status, first_seen, last_seen "
        f"FROM rastrosoc.exposure_findings FINAL WHERE {' AND '.join(where)} "
        f"ORDER BY priority_score DESC, is_kev DESC, last_seen DESC LIMIT {lim}"
    ).get("data") or []
    for r in rows:
        r["last_seen_wib"] = utc_str_to_wib(r.get("last_seen"))
        r["first_seen_wib"] = utc_str_to_wib(r.get("first_seen"))
    return rows


def list_exposure_scans(ch_query, limit=50):
    lim = max(1, min(200, int(limit or 50)))
    rows = ch_query(
        f"SELECT scan_id, scan_type, target, triggered_by, status, assets_scanned, findings_total, "
        f"critical_high, duration_ms, summary_json, started_at "
        f"FROM rastrosoc.exposure_scans ORDER BY started_at DESC LIMIT {lim}"
    ).get("data") or []
    for r in rows:
        r["started_at_wib"] = utc_str_to_wib(r.get("started_at"))
        try:
            r["summary"] = json.loads(r.get("summary_json") or "{}")
        except Exception:
            r["summary"] = {}
    return rows


def update_finding_status(ch_query, ch_insert, asset_id, finding_id, new_status):
    if new_status not in ("open", "remediated", "accepted_risk"):
        raise ValueError("Invalid finding status")
    rows = ch_query(
        f"SELECT * FROM rastrosoc.exposure_findings FINAL "
        f"WHERE asset_id = {_sql_str(asset_id)} AND finding_id = {_sql_str(finding_id)} LIMIT 1"
    ).get("data") or []
    if not rows:
        raise ValueError("Finding not found")
    row = dict(rows[0])
    row["status"] = new_status
    row["last_seen"] = _utc_ms_now()
    ch_insert("rastrosoc.exposure_findings", [row])
    return {"ok": True, "asset_id": asset_id, "finding_id": finding_id, "status": new_status}


# ------------------------------------------------------------------ 5. Exposure Drift Alerting
def detect_exposure_drifts(asset_id, hostname, ip, open_ports, findings, posture_checks, ch_insert, cfg=None, notify_fn=None):
    all_base = _read_json_file(DRIFT_BASELINE_PATH, {})
    cur_exposed_ports = sorted({int(p.get("port") or 0) for p in (open_ports or []) if p.get("exposed_all") and int(p.get("port") or 0) > 0})
    cur_kevs = sorted({str(f.get("cve_id") or "") for f in (findings or []) if int(f.get("is_kev") or 0) == 1 and f.get("status", "open") == "open"})
    cur_post_pass = sorted({str(c.get("check_id") or "") for c in (posture_checks or []) if c.get("passed")})
    cur_post_fail = {str(c.get("check_id") or ""): c for c in (posture_checks or []) if not c.get("passed")}
    if not posture_checks:
        for f in (findings or []):
            if f.get("category") == "posture":
                cid = str(f.get("cve_id") or "")
                if f.get("status") == "remediated":
                    cur_post_pass.append(cid)
                elif f.get("status") == "open":
                    cur_post_fail[cid] = {"check_id": cid, "title": f.get("title", cid)}
        cur_post_pass = sorted(set(cur_post_pass))
    cur_tls = sorted({str(f.get("finding_id") or "") for f in (findings or []) if str(f.get("finding_id") or "").startswith(("tls:expired:", "tls:expiring:")) and f.get("status", "open") == "open"})

    prev = all_base.get(asset_id)
    now_utc = _utc_ms_now()
    drifts = []

    if isinstance(prev, dict):
        prev_ports = set(prev.get("exposed_ports") or [])
        prev_kevs = set(prev.get("kevs") or [])
        prev_pass = set(prev.get("posture_pass") or [])
        prev_tls = set(prev.get("tls_alerts") or [])

        for p in cur_exposed_ports:
            if p not in prev_ports:
                drifts.append({
                    "drift_type": "new_exposed_port",
                    "severity": "high",
                    "title": f"Exposure Drift: New port {p}/tcp exposed on {hostname} ({ip})",
                    "details": {"port": p, "asset_id": asset_id},
                })
        for kc in cur_kevs:
            if kc and kc not in prev_kevs:
                drifts.append({
                    "drift_type": "new_kev_cve",
                    "severity": "critical",
                    "title": f"Exposure Drift: New CISA KEV {kc} detected on {hostname} ({ip})",
                    "details": {"cve_id": kc, "asset_id": asset_id},
                })
        for cid, chk in cur_post_fail.items():
            if cid in prev_pass:
                drifts.append({
                    "drift_type": "cis_regression",
                    "severity": "high",
                    "title": f"CIS Regression: {cid} flipped PASS -> FAIL on {hostname} ({ip})",
                    "details": {"check_id": cid, "title": chk.get("title", cid)},
                })
        for tfid in cur_tls:
            if tfid not in prev_tls:
                drifts.append({
                    "drift_type": "tls_expiring",
                    "severity": "high",
                    "title": f"TLS Drift: Certificate expiry/weakness detected ({tfid}) on {hostname} ({ip})",
                    "details": {"finding_id": tfid},
                })

    all_base[asset_id] = {
        "hostname": hostname,
        "ip": ip,
        "exposed_ports": cur_exposed_ports,
        "kevs": cur_kevs,
        "posture_pass": cur_post_pass,
        "tls_alerts": cur_tls,
        "updated_at": now_utc,
    }
    try:
        _write_json_file(DRIFT_BASELINE_PATH, all_base)
    except Exception:
        pass

    if not drifts or not ch_insert:
        return []

    notif_enabled = bool((cfg or {}).get("notifications", {}).get("enabled") and notify_fn)
    drift_rows = []
    alert_rows = []
    for d in drifts:
        did = "drift_" + uuid.uuid4().hex[:12]
        sev = d["severity"]
        lvl = 12 if sev == "critical" else 10
        drift_rows.append({
            "drift_id": did,
            "ts": now_utc,
            "asset_id": asset_id,
            "hostname": hostname,
            "ip": ip,
            "drift_type": d["drift_type"],
            "severity": sev,
            "title": d["title"],
            "details_json": json.dumps(d["details"]),
            "notified": 1 if notif_enabled else 0,
        })
        alert_rows.append({
            "ts": now_utc,
            "alert_id": did,
            "rule_id": "EXP-DRIFT",
            "rule_level": lvl,
            "rule_description": d["title"],
            "rule_groups": ["exposure_drift", d["drift_type"]],
            "mitre_ids": ["T1190"],
            "agent_id": asset_id,
            "agent_name": hostname,
            "decoder_name": "exposure_drift",
            "location": asset_id,
            "source": "exposure_drift",
            "src_ip": ip,
            "dst_ip": "10.100.31.111",
            "src_mac": "",
            "dst_mac": "",
            "det_id": did,
            "det_title": d["title"],
            "det_category": d["drift_type"],
            "det_risk_score": 90 if sev == "critical" else 75,
            "det_cef_severity": 9 if sev == "critical" else 7,
            "det_url": "https://10.100.31.111/rastro/#exposure",
            "det_description": json.dumps(d["details"]),
            "full_log": d["title"],
            "raw_json": json.dumps(d),
            "source_ip": ip,
            "proc_name": "",
            "proc_cmd": "",
            "proc_parent": "",
            "proc_user": "",
            "proc_pid": "",
            "ioa_id": "",
            "ioa_name": "",
            "kernel_syscall": "",
            "kernel_ppid": "",
            "kernel_uid": "",
            "kernel_cwd": "",
            "kernel_exe": "",
        })
        if notif_enabled:
            try:
                notify_fn(
                    {"rule_id": "EXP-DRIFT", "rule_level": lvl, "det_title": d["title"], "src_ip": ip, "dst_ip": hostname},
                    {"verdict": "Exposure Drift", "confidence": 100, "summary": f"{d['title']} ({_wib_now()})"},
                    cfg,
                )
            except Exception:
                pass

    ch_insert("rastrosoc.exposure_drifts", drift_rows)
    ch_insert("rastrosoc.alerts", alert_rows)
    return drift_rows


def list_exposure_drifts(ch_query, limit=60):
    lim = max(1, min(300, int(limit or 60)))
    rows = ch_query(
        f"SELECT drift_id, ts, asset_id, hostname, ip, drift_type, severity, title, details_json, notified "
        f"FROM rastrosoc.exposure_drifts ORDER BY ts DESC LIMIT {lim}"
    ).get("data") or []
    for r in rows:
        r["ts_wib"] = utc_str_to_wib(r.get("ts"))
        try:
            r["details"] = json.loads(r.get("details_json") or "{}")
        except Exception:
            r["details"] = {}
    return rows


def run_scheduled_drift_check(ch_query, ch_insert, cfg=None, notify_fn=None):
    assets = list_exposure_assets(ch_query, limit=200)
    all_drifts = []
    for a in assets:
        aid = a["asset_id"]
        f_rows = list_exposure_findings(ch_query, asset_id=aid, status="all", limit=300)
        dr = detect_exposure_drifts(
            aid, a.get("hostname", aid), a.get("ip", "-"),
            a.get("open_ports") or [], f_rows, [],
            ch_insert, cfg=cfg, notify_fn=notify_fn,
        )
        all_drifts.extend(dr)
    return {"ok": True, "assets_checked": len(assets), "drifts_detected": len(all_drifts), "checked_at_wib": _wib_now(), "drifts": all_drifts}
