#!/usr/bin/env python3
"""RastroSOC Post-Quantum Cryptography (PQC) Readiness & CycloneDX 1.6 CBOM Engine.

Capabilities (100% defensive & non-intrusive, never touches private keys):
- Active TLS 1.3 Hybrid PQC KEX Probe (X25519MLKEM768 / SecP256r1MLKEM768 / X25519Kyber768Draft00)
- X.509 Certificate & Symmetric Strength (Grover/Shor) Inspector
- Read-Only SSH_MSG_KEXINIT Probe (mlkem768x25519-sha256 / sntrup761x25519-sha512 / weak SHA-1 detection)
- Host Crypto BOM Evaluator (OpenSSL 3.5 / oqsprovider, OpenSSH 9.x+, Go 1.24+, public cert/key metadata, Nginx/SSHD config)
- CycloneDX 1.6 CBOM Exporter
"""
import json
import os
import re
import socket
import ssl
import struct
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519, ed448
    except Exception:
        ed25519 = ed448 = None
    _HAS_CRYPTO = True
except Exception:
    _HAS_CRYPTO = False

from correlation_engine import utc_str_to_wib

PQC_TLS_PORTS = (443, 8443, 636, 993, 995)
PQC_SSH_PORTS = (22, 2222)

# RFC 8446 / IANA TLS NamedGroup IDs for PQC Hybrid KEX
TLS_PQC_GROUPS = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x639A: "SecP256r1Kyber768Draft00",
}
HRR_MAGIC_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)


def _utc_ms_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _sql_str(val):
    s = str(val if val is not None else "")
    s = s.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{s}'"


def _ver_tuple(ver_str):
    nums = [int(x) for x in re.findall(r"\d+", str(ver_str or ""))[:4]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


# ------------------------------------------------------------------ 1. Pure-Python TLS 1.3 PQC KEX Probe
def _tls_ext(ext_type, payload):
    return struct.pack("!HH", ext_type, len(payload)) + payload


def _build_pqc_client_hello(sni_host):
    rnd = os.urandom(32)
    sess_id = os.urandom(32)
    # TLS_AES_256_GCM_SHA384 (0x1302), TLS_CHACHA20_POLY1305_SHA256 (0x1303), TLS_AES_128_GCM_SHA256 (0x1301)
    cipher_suites = struct.pack("!HHH", 0x1302, 0x1303, 0x1301)
    ciphers_blk = struct.pack("!H", len(cipher_suites)) + cipher_suites

    exts = bytearray()
    if sni_host and not re.match(r"^\d+\.\d+\.\d+\.\d+$", str(sni_host)):
        hb = str(sni_host).encode("ascii", errors="ignore")[:250]
        if hb:
            sni_entry = struct.pack("!BH", 0, len(hb)) + hb
            exts += _tls_ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)

    # supported_versions (0x002b): TLS 1.3 (0x0304) only so server checks TLS 1.3 groups directly
    exts += _tls_ext(0x002B, struct.pack("!BH", 2, 0x0304))

    # supported_groups (0x000a): PQC hybrid groups first
    groups_raw = struct.pack("!HHHHH", 0x11EC, 0x11EB, 0x11ED, 0x6399, 0x639A)
    exts += _tls_ext(0x000A, struct.pack("!H", len(groups_raw)) + groups_raw)

    # signature_algorithms (0x000d): ML-DSA + modern classic
    sigs_raw = struct.pack(
        "!HHHHHHHHHHH",
        0x0904, 0x0905, 0x0906,  # ML-DSA-44 / 65 / 87 (FIPS 204 drafts)
        0x0807,                  # ed25519
        0x0403, 0x0503,          # ecdsa_secp256r1_sha256 / p384
        0x0804, 0x0805, 0x0806,  # rsa_pss_rsae_sha256/384/512
        0x0401, 0x0501,          # rsa_pkcs1_sha256/384
    )
    exts += _tls_ext(0x000D, struct.pack("!H", len(sigs_raw)) + sigs_raw)

    # Empty key_share (0x0033) to elicit HelloRetryRequest with server's preferred PQC named_group
    exts += _tls_ext(0x0033, struct.pack("!H", 0))

    body = bytearray()
    body += struct.pack("!H", 0x0303)  # legacy_version TLS 1.2
    body += rnd
    body += struct.pack("!B", len(sess_id)) + sess_id
    body += ciphers_blk
    body += b"\x01\x00"  # compression_methods: null
    body += struct.pack("!H", len(exts)) + bytes(exts)

    handshake = struct.pack("!B", 1) + struct.pack("!I", len(body))[1:] + bytes(body)
    return struct.pack("!BHH", 22, 0x0301, len(handshake)) + handshake


def _probe_tls_pqc_kex(ip, port, hostname, timeout=1.6):
    """Test whether TLS 1.3 endpoint accepts Hybrid PQC key exchange groups."""
    pkt = _build_pqc_client_hello(hostname)
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(pkt)
            data = b""
            for _ in range(4):
                try:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if len(data) >= 5:
                        rec_len = struct.unpack("!H", data[3:5])[0]
                        if len(data) >= 5 + rec_len:
                            break
                except socket.timeout:
                    break

        if len(data) < 6:
            return False, "", "No TLS response to PQC-only ClientHello"
        rec_type = data[0]
        rec_len = struct.unpack("!H", data[3:5])[0]
        payload = data[5:5 + rec_len]
        if rec_type == 21 and len(payload) >= 2:
            # TLS Alert (typically handshake_failure 40 when server supports only classic curves)
            return False, "", f"Server rejected PQC-only groups (TLS alert code {payload[1]})"
        if rec_type != 22 or len(payload) < 42 or payload[0] != 2:
            return False, "", f"Unexpected TLS handshake record type={rec_type}"

        srv_rnd = payload[6:38]
        is_hrr = (srv_rnd == HRR_MAGIC_RANDOM)
        sid_len = payload[38]
        idx = 39 + sid_len + 2 + 1  # skip cipher_suite (2) + compression (1)
        if idx + 2 > len(payload):
            return False, "", "ServerHello without extensions"
        exts_len = struct.unpack("!H", payload[idx:idx + 2])[0]
        idx += 2
        end = min(len(payload), idx + exts_len)
        while idx + 4 <= end:
            etype, elen = struct.unpack("!HH", payload[idx:idx + 4])
            idx += 4
            ebody = payload[idx:idx + elen]
            idx += elen
            if etype == 0x0033 and len(ebody) >= 2:
                grp = struct.unpack("!H", ebody[:2])[0]
                if grp in TLS_PQC_GROUPS:
                    gname = TLS_PQC_GROUPS[grp]
                    mode = "HelloRetryRequest" if is_hrr else "ServerHello"
                    return True, gname, f"{mode} selected PQC hybrid group {gname} (0x{grp:04x})"
        return False, "", "ServerHello did not select any PQC hybrid group"
    except Exception as e:
        return False, "", f"PQC KEX probe note: {str(e)[:120]}"


def _extract_x509_meta(der_bytes):
    meta = {
        "public_key_algo": "unknown",
        "public_key_bits": 0,
        "signature_algo": "unknown",
        "subject": "",
        "days_left": None,
        "weak_sig": False,
    }
    if not der_bytes or not _HAS_CRYPTO:
        return meta
    try:
        cert = x509.load_der_x509_certificate(der_bytes)
        pub = cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            meta["public_key_algo"] = f"RSA-{pub.key_size}"
            meta["public_key_bits"] = int(pub.key_size)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            cname = getattr(pub.curve, "name", "EC")
            meta["public_key_algo"] = f"ECDSA-{cname}"
            meta["public_key_bits"] = int(getattr(pub.curve, "key_size", 256) or 256)
        elif ed25519 and isinstance(pub, ed25519.Ed25519PublicKey):
            meta["public_key_algo"] = "Ed25519"
            meta["public_key_bits"] = 255
        elif ed448 and isinstance(pub, ed448.Ed448PublicKey):
            meta["public_key_algo"] = "Ed448"
            meta["public_key_bits"] = 448
        elif isinstance(pub, dsa.DSAPublicKey):
            meta["public_key_algo"] = f"DSA-{pub.key_size}"
            meta["public_key_bits"] = int(pub.key_size)
        else:
            meta["public_key_algo"] = type(pub).__name__

        sig_hash = getattr(getattr(cert, "signature_hash_algorithm", None), "name", None)
        sig_oid = getattr(getattr(cert, "signature_algorithm_oid", None), "_name", None)
        sig_str = sig_hash or sig_oid or "unknown"
        meta["signature_algo"] = str(sig_str)
        if any(w in str(sig_str).lower() for w in ("sha1", "md5")):
            meta["weak_sig"] = True

        # Safe for cryptography >=3.4 and >=42 (avoid deprecated property failure)
        nva = getattr(cert, "not_valid_after", None)
        if nva is not None:
            if nva.tzinfo is None:
                nva = nva.replace(tzinfo=timezone.utc)
            meta["days_left"] = (nva - datetime.now(timezone.utc)).days

        try:
            attrs = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
            meta["subject"] = attrs[0].value if attrs else cert.subject.rfc4514_string()[:80]
        except Exception:
            meta["subject"] = ""
    except Exception:
        pass
    return meta


def probe_tls_pqc(ip, port, hostname=""):
    """Inspect TLS version, cipher, symmetric strength, X.509 cert & Hybrid PQC KEX readiness."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=2.0) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname or ip) as ssock:
                tls_ver = ssock.version() or "TLS-unknown"
                c_info = ssock.cipher() or ("unknown", tls_ver, 0)
                cipher_name = str(c_info[0] or "unknown")
                sym_bits = int(c_info[2] or 0)
                der = ssock.getpeercert(binary_form=True)
    except Exception:
        return None

    cert_meta = _extract_x509_meta(der)
    pqc_ok, pqc_group, pqc_note = _probe_tls_pqc_kex(ip, port, hostname or ip)

    pub_algo = cert_meta["public_key_algo"]
    pub_bits = cert_meta["public_key_bits"]
    sig_algo = cert_meta["signature_algo"]
    is_legacy_proto = tls_ver in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2")
    is_weak_rsa = pub_algo.startswith("RSA-") and 0 < pub_bits < 2048
    is_weak_sym = 0 < sym_bits < 128

    if is_legacy_proto or cert_meta["weak_sig"] or is_weak_rsa or is_weak_sym:
        grade = "Deprecated / Critical"
        hndl = "critical"
        score = 22
        nist = "NIST IR 8547 (Disallow Legacy Crypto)"
        rem = f"Upgrade TLS from {tls_ver} to TLS 1.3 + AES-256-GCM + X25519MLKEM768; replace weak cert/RSA<2048."
    elif pqc_ok and tls_ver == "TLSv1.3":
        grade = "Hybrid-PQC Ready"
        hndl = "low"
        score = 96 if sym_bits >= 256 else 88
        nist = "NIST FIPS 203 (ML-KEM Hybrid) + CNSA 2.0"
        rem = "Already negotiates hybrid PQC key exchange; monitor X.509 ML-DSA CA availability."
    elif tls_ver == "TLSv1.3" and sym_bits >= 256:
        grade = "Crypto-Agile"
        hndl = "medium"
        score = 68
        nist = "NIST FIPS 203 Migration Target"
        rem = "Enable OpenSSL 3.5+ / ssl_ecdh_curve X25519MLKEM768:X25519 on Nginx/TLS terminator to mitigate HNDL."
    else:
        grade = "HNDL High Risk"
        hndl = "high"
        score = 44 if tls_ver in ("TLSv1.2", "TLSv1.3") else 32
        nist = "NIST IR 8547 (HNDL Urgent)"
        rem = f"Enforce TLS 1.3, 256-bit AEAD (Grover safety), and Hybrid ML-KEM KEX on port {port}."

    kex_alg = pqc_group if pqc_ok else ("ECDHE (Classic)" if tls_ver == "TLSv1.3" or "ECDHE" in cipher_name else "Classic KEX")
    ev = f"{tls_ver} cipher={cipher_name} ({sym_bits}-bit), cert={pub_algo} sig={sig_algo}; {pqc_note}"
    if cert_meta.get("subject"):
        ev += f" [CN={cert_meta['subject']}]"

    return {
        "target_key": f"tls:{port}",
        "audit_kind": "tls_network",
        "port": int(port),
        "protocol": tls_ver,
        "pqc_kex_supported": 1 if pqc_ok else 0,
        "kex_algorithm": kex_alg,
        "cipher_suite": cipher_name,
        "symmetric_bits": sym_bits,
        "public_key_algo": pub_algo,
        "public_key_bits": pub_bits,
        "signature_algo": sig_algo,
        "quantum_grade": grade,
        "hndl_risk": hndl,
        "readiness_score": score,
        "nist_reference": nist,
        "evidence": ev,
        "remediation": rem,
    }


# ------------------------------------------------------------------ 2. Read-Only SSH_MSG_KEXINIT Probe
def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _read_ssh_namelist(buf, offset):
    if offset + 4 > len(buf):
        return [], offset
    length = struct.unpack("!I", buf[offset:offset + 4])[0]
    offset += 4
    raw = buf[offset:offset + length].decode("ascii", errors="replace")
    return [x for x in raw.split(",") if x], offset + length


def probe_ssh_pqc(ip, port):
    """Read SSH_MSG_KEXINIT algorithms without authenticating."""
    try:
        with socket.create_connection((ip, port), timeout=2.0) as sock:
            sock.settimeout(2.0)
            banner = b""
            while not banner.endswith(b"\n") and len(banner) < 512:
                ch = sock.recv(1)
                if not ch:
                    break
                banner += ch
            banner_s = banner.decode("utf-8", errors="replace").strip()
            if not banner_s.startswith("SSH-"):
                return None

            sock.sendall(b"SSH-2.0-RastroSOC_PQC_Audit\r\n")
            hdr = _recv_exact(sock, 4)
            if len(hdr) < 4:
                return None
            pkt_len = struct.unpack("!I", hdr)[0]
            if pkt_len < 2 or pkt_len > 65536:
                return None
            pkt = _recv_exact(sock, pkt_len)
            if len(pkt) < pkt_len:
                return None
            pad_len = pkt[0]
            payload = pkt[1:pkt_len - pad_len]
            if not payload or payload[0] != 20:  # SSH_MSG_KEXINIT
                return None

            off = 17  # msg_type (1) + cookie (16)
            kex_algs, off = _read_ssh_namelist(payload, off)
            hostkey_algs, off = _read_ssh_namelist(payload, off)
            enc_algs, off = _read_ssh_namelist(payload, off)
    except Exception:
        return None

    has_mlkem = any("mlkem768" in a.lower() for a in kex_algs)
    has_sntrup = any("sntrup761" in a.lower() for a in kex_algs)
    has_sha1_kex = any("sha1" in a.lower() or "group1-" in a.lower() for a in kex_algs)
    has_weak_hk = any(a in ("ssh-dss", "ssh-rsa") for a in hostkey_algs)
    has_256_cipher = any(c in ("aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes256-ctr") for c in enc_algs)

    pqc_ok = has_mlkem or has_sntrup
    pqc_kex = next((a for a in kex_algs if "mlkem768" in a.lower()), "") or next((a for a in kex_algs if "sntrup761" in a.lower()), "")
    top_hk = hostkey_algs[0] if hostkey_algs else "unknown"
    top_enc = enc_algs[0] if enc_algs else "unknown"

    if has_sha1_kex:
        grade = "Deprecated / Critical"
        hndl = "critical"
        score = 25
        nist = "NIST IR 8547 / CNSA 2.0 (SHA-1 Forbidden)"
        rem = "Remove SHA-1 / group1 KEX and ssh-dss/ssh-rsa from /etc/ssh/sshd_config; enable mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com."
    elif has_mlkem:
        grade = "Hybrid-PQC Ready"
        hndl = "low"
        score = 96
        nist = "NIST FIPS 203 (SSH mlkem768x25519-sha256)"
        rem = "SSH KEX is ML-KEM hybrid compliant."
    elif has_sntrup:
        grade = "Hybrid-PQC Ready"
        hndl = "low"
        score = 88
        nist = "Hybrid PQC (NTRU Prime sntrup761 + X25519)"
        rem = "Optional: upgrade OpenSSH >= 9.9 to also negotiate standardized FIPS 203 mlkem768x25519-sha256."
    else:
        grade = "HNDL High Risk"
        hndl = "high"
        score = 42 if has_256_cipher else 35
        nist = "NIST FIPS 203 Migration Required"
        rem = "Upgrade to OpenSSH >= 9.0/9.9 and set `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256`."

    if has_weak_hk and score > 60:
        score -= 8

    return {
        "target_key": f"ssh:{port}",
        "audit_kind": "ssh_network",
        "port": int(port),
        "protocol": banner_s[:64],
        "pqc_kex_supported": 1 if pqc_ok else 0,
        "kex_algorithm": pqc_kex or (kex_algs[0] if kex_algs else "classic"),
        "cipher_suite": top_enc,
        "symmetric_bits": 256 if "256" in top_enc or "chacha20" in top_enc else 128,
        "public_key_algo": top_hk,
        "public_key_bits": 255 if "ed25519" in top_hk else (2048 if "rsa" in top_hk else 256),
        "signature_algo": ",".join(hostkey_algs[:3]),
        "quantum_grade": grade,
        "hndl_risk": hndl,
        "readiness_score": score,
        "nist_reference": nist,
        "evidence": f"{banner_s} | kex={','.join(kex_algs[:4])} | hostkey={','.join(hostkey_algs[:3])}",
        "remediation": rem,
    }


# ------------------------------------------------------------------ 3. Host CBOM Inventory Evaluator (from rastro-agent)
def evaluate_host_cbom(asset_id, sensor_id, hostname, ip, cbom_data, ch_insert):
    if not isinstance(cbom_data, dict):
        return {"rows": 0, "findings": []}

    now_utc = _utc_ms_now()
    rows = []
    findings = []

    def add_finding(fkey, title, sev, ev, rem):
        prio = 88 if sev == "critical" else (74 if sev == "high" else 52)
        findings.append({
            "finding_id": f"pqc:{fkey}",
            "asset_id": asset_id,
            "sensor_id": sensor_id,
            "hostname": hostname,
            "ip": ip,
            "category": "pqc",
            "cve_id": f"PQC-{re.sub(r'[^A-Z0-9_-]', '', fkey.upper())[:24]}",
            "title": title,
            "package_name": "pqc-cbom",
            "installed_version": fkey,
            "fixed_version": "FIPS-203/204-Hybrid",
            "severity": sev,
            "cvss_score": 7.5 if sev == "high" else (9.0 if sev == "critical" else 5.3),
            "epss_score": 0.0,
            "is_kev": 0,
            "runtime_exposed": 1,
            "priority_score": prio,
            "port": 0,
            "protocol": "crypto",
            "evidence": ev,
            "remediation_cmd": rem,
            "status": "open",
            "first_seen": now_utc,
            "last_seen": now_utc,
        })

    # 3a. Crypto Libraries
    for lib in (cbom_data.get("libraries") or []):
        name = str(lib.get("name") or "").lower()
        ver = str(lib.get("version") or "")
        detail = str(lib.get("detail") or ver)
        providers = str(lib.get("providers") or "").lower()
        vt = _ver_tuple(ver)

        grade, hndl, score, pqc_sup, kex, nist, rem = (
            "Crypto-Agile", "medium", 65, 0, "Classical", "NIST FIPS 203 Target",
            f"Verify PQC provider availability for {name} ({ver})."
        )
        if name == "openssl":
            if vt >= (3, 5, 0) or "oqsprovider" in providers:
                grade, hndl, score, pqc_sup = "Hybrid-PQC Ready", "low", 92, 1
                kex = "ML-KEM768 / ML-DSA (Native/OQS)"
                nist = "NIST FIPS 203 / 204 / 205"
                rem = "OpenSSL supports PQC; ensure TLS/service configs explicitly include X25519MLKEM768."
            elif vt >= (3, 0, 0):
                grade, hndl, score, pqc_sup = "Crypto-Agile", "medium", 62, 0
                kex = "Provider-ready (X25519/ECDHE only)"
                nist = "NIST FIPS 203 Upgrade Path"
                rem = "Upgrade to OpenSSL >= 3.5 or load oqsprovider to enable native ML-KEM / ML-DSA."
            else:
                grade, hndl, score, pqc_sup = "Deprecated / Critical", "critical", 25, 0
                kex = "Legacy OpenSSL (<3.0)"
                nist = "NIST IR 8547 (End-of-Life Crypto)"
                rem = "Upgrade OpenSSL to 3.5+ immediately."
                add_finding(f"openssl-{ver}", f"Legacy OpenSSL {ver} Lacks Provider & PQC Support on {hostname}", "high", detail, rem)
        elif name == "openssh":
            if vt >= (9, 9, 0):
                grade, hndl, score, pqc_sup = "Hybrid-PQC Ready", "low", 95, 1
                kex = "mlkem768x25519-sha256"
                nist = "NIST FIPS 203"
                rem = "Confirm KexAlgorithms keeps mlkem768x25519-sha256 first."
            elif vt >= (9, 0, 0):
                grade, hndl, score, pqc_sup = "Hybrid-PQC Ready", "low", 88, 1
                kex = "sntrup761x25519-sha512@openssh.com"
                nist = "Hybrid PQC (NTRU Prime)"
                rem = "OpenSSH 9.0+ supports sntrup761 hybrid; upgrade to 9.9+ for standardized ML-KEM."
            else:
                grade, hndl, score, pqc_sup = "HNDL High Risk", "high", 40, 0
                kex = "Classic ECDH/DH only"
                nist = "NIST IR 8547 (SSH HNDL)"
                rem = f"Upgrade OpenSSH ({ver}) to >= 9.9 for FIPS 203 mlkem768x25519-sha256."
                add_finding(f"openssh-{ver}", f"OpenSSH {ver} Lacks Post-Quantum Hybrid KEX on {hostname}", "high", detail, rem)
        elif name in ("go", "golang"):
            if vt >= (1, 24, 0):
                grade, hndl, score, pqc_sup = "Hybrid-PQC Ready", "low", 92, 1
                kex = "crypto/mlkem + X25519MLKEM768"
                nist = "NIST FIPS 203 (Go stdlib)"
                rem = "Go 1.24+ TLS client/server enables X25519MLKEM768 by default."
            else:
                grade, hndl, score, pqc_sup = "HNDL High Risk", "high", 45, 0
                kex = "Classic crypto/tls"
                rem = f"Upgrade Go runtime ({ver}) to >= 1.24 for native crypto/mlkem."
        elif name == "python-cryptography":
            if vt >= (42, 0, 0):
                grade, hndl, score = "Crypto-Agile", "medium", 68
                rem = "Modern cryptography; pair with OpenSSL 3.5+ for ML-KEM/ML-DSA."
            else:
                grade, hndl, score = "HNDL High Risk", "high", 42
                rem = f"Upgrade python3-cryptography ({ver}) >= 43.0 alongside OpenSSL 3.5."

        rows.append({
            "asset_id": asset_id,
            "target_key": f"lib:{name}",
            "sensor_id": sensor_id,
            "hostname": hostname,
            "ip": ip,
            "audit_kind": "host_library",
            "port": 0,
            "protocol": f"{name} {ver}".strip(),
            "pqc_kex_supported": pqc_sup,
            "kex_algorithm": kex,
            "cipher_suite": providers[:80] or "default",
            "symmetric_bits": 256 if score >= 60 else 128,
            "public_key_algo": name.upper(),
            "public_key_bits": 0,
            "signature_algo": "-",
            "quantum_grade": grade,
            "hndl_risk": hndl,
            "readiness_score": score,
            "nist_reference": nist,
            "evidence": detail[:500],
            "remediation": rem,
            "scanned_at": now_utc,
        })

    # 3b. Public Certs & SSH Host Keys (metadata only)
    for idx, c in enumerate((cbom_data.get("certs_and_keys") or [])[:30]):
        path = str(c.get("path") or f"cert-{idx}")
        alg = str(c.get("algorithm") or "unknown")
        bits = int(c.get("bits") or 0)
        sig = str(c.get("signature_algo") or "-")
        al = alg.lower()
        is_pqc = any(k in al for k in ("ml-dsa", "mldsa", "slh-dsa", "dilithium", "falcon"))
        is_weak = ("rsa" in al and 0 < bits < 2048) or "dsa" == al.split("-")[0] or "sha1" in sig.lower()
        if is_pqc:
            grade, hndl, score, pqc_sup = "Hybrid-PQC Ready", "low", 96, 1
            nist = "NIST FIPS 204/205"
            rem = "Quantum-resistant signature algorithm."
        elif is_weak:
            grade, hndl, score, pqc_sup = "Deprecated / Critical", "critical", 20, 0
            nist = "NIST IR 8547 (Disallow RSA<2048/DSA/SHA1)"
            rem = f"Rotate {path} ({alg} {bits}-bit) to Ed25519 / ECDSA-P384 now and prepare ML-DSA migration."
            add_finding(f"cert-{idx}", f"Weak Key/Signature {alg} ({sig}) at {path}", "high", f"{path}: {alg} {bits}-bit sig={sig}", rem)
        else:
            grade, hndl, score, pqc_sup = "Crypto-Agile", "medium", 60, 0
            nist = "Shor-Vulnerable Key (Plan FIPS 204)"
            rem = f"Classical asymmetric public key ({alg}); track CA/SSH support for FIPS 204 ML-DSA certificates."

        rows.append({
            "asset_id": asset_id,
            "target_key": f"cert:{os.path.basename(path)[:48]}:{idx}",
            "sensor_id": sensor_id,
            "hostname": hostname,
            "ip": ip,
            "audit_kind": "host_cert",
            "port": 0,
            "protocol": str(c.get("kind") or "x509"),
            "pqc_kex_supported": pqc_sup,
            "kex_algorithm": "Authentication / Signing",
            "cipher_suite": "-",
            "symmetric_bits": 256,
            "public_key_algo": alg,
            "public_key_bits": bits,
            "signature_algo": sig,
            "quantum_grade": grade,
            "hndl_risk": hndl,
            "readiness_score": score,
            "nist_reference": nist,
            "evidence": f"{path} | {c.get('subject', '')} | notAfter={c.get('not_after', '-')}"[:500],
            "remediation": rem,
            "scanned_at": now_utc,
        })

    # 3c. Service Crypto Configs (Nginx / SSHD)
    for idx, cfg_item in enumerate((cbom_data.get("configs") or [])[:15]):
        svc = str(cfg_item.get("service") or "service")
        summary = str(cfg_item.get("summary") or "")
        sl = summary.lower()
        has_pqc = any(k in sl for k in ("mlkem", "sntrup", "kyber"))
        has_weak = any(k in sl for k in ("tlsv1 ", "tlsv1.0", "tlsv1.1", "sslv3", "sha1", "3des", "rc4"))
        if has_weak:
            grade, hndl, score, pqc_sup = "Deprecated / Critical", "critical", 25, 0
            rem = f"Remove deprecated protocols/ciphers from {svc} config and enable TLS 1.3 + ML-KEM hybrid."
            add_finding(f"cfg-{svc}", f"Deprecated Crypto Config Detected in {svc} on {hostname}", "high", summary, rem)
        elif has_pqc:
            grade, hndl, score, pqc_sup = "Hybrid-PQC Ready", "low", 94, 1
            rem = f"{svc} configuration explicitly enables Post-Quantum Hybrid KEX."
        else:
            grade, hndl, score, pqc_sup = "HNDL High Risk", "high", 48, 0
            rem = f"Configure PQC hybrid KEX in {svc} (e.g., X25519MLKEM768 for Nginx / mlkem768x25519-sha256 for SSHD)."

        rows.append({
            "asset_id": asset_id,
            "target_key": f"cfg:{svc}:{idx}",
            "sensor_id": sensor_id,
            "hostname": hostname,
            "ip": ip,
            "audit_kind": "host_config",
            "port": 0,
            "protocol": svc,
            "pqc_kex_supported": pqc_sup,
            "kex_algorithm": "Configured PQC Hybrid" if has_pqc else "Classic Default",
            "cipher_suite": "-",
            "symmetric_bits": 256 if not has_weak else 112,
            "public_key_algo": svc.upper(),
            "public_key_bits": 0,
            "signature_algo": "-",
            "quantum_grade": grade,
            "hndl_risk": hndl,
            "readiness_score": score,
            "nist_reference": "NIST FIPS 203 / IR 8547",
            "evidence": summary[:500],
            "remediation": rem,
            "scanned_at": now_utc,
        })

    if rows and ch_insert:
        ch_insert("rastrosoc.exposure_pqc_audit", rows)
    return {"rows": len(rows), "findings": findings}


# ------------------------------------------------------------------ 4. Network PQC Audit Runner
def run_network_pqc_audit(target_spec, ports=None, actor="admin", ch_query=None, ch_insert=None, cfg=None, notify_fn=None):
    import exposure_engine

    t0 = time.time()
    hosts = exposure_engine._expand_probe_targets(target_spec, cfg or {})
    if ports:
        scan_ports = [int(p) for p in ports if 1 <= int(p) <= 65535][:30]
    else:
        scan_ports = list(PQC_TLS_PORTS) + list(PQC_SSH_PORTS)

    tls_set = {p for p in scan_ports if p in PQC_TLS_PORTS or p in (8000, 8443, 9443, 443)}
    ssh_set = {p for p in scan_ports if p in PQC_SSH_PORTS}
    if ports:
        for p in scan_ports:
            if p not in tls_set and p not in ssh_set:
                tls_set.add(p)

    now_utc = _utc_ms_now()
    pqc_rows = []
    findings = []
    drifts = []

    for ip in hosts:
        asset_id = f"net:{ip}"
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            hostname = ip

        def _scan_one(p, _ip=ip, _host=hostname):
            if p in ssh_set:
                return probe_ssh_pqc(_ip, p)
            return probe_tls_pqc(_ip, p, _host)

        with ThreadPoolExecutor(max_workers=8) as pool:
            for res in pool.map(_scan_one, scan_ports):
                if not res:
                    continue
                row = {
                    "asset_id": asset_id,
                    "target_key": res["target_key"],
                    "sensor_id": "",
                    "hostname": hostname,
                    "ip": ip,
                    **res,
                    "scanned_at": now_utc,
                }
                pqc_rows.append(row)
                if res["hndl_risk"] in ("high", "critical"):
                    sev = "critical" if res["hndl_risk"] == "critical" else "high"
                    findings.append({
                        "finding_id": f"pqc:{res['target_key']}",
                        "asset_id": asset_id,
                        "sensor_id": "",
                        "hostname": hostname,
                        "ip": ip,
                        "category": "pqc",
                        "cve_id": f"PQC-{res['audit_kind'].split('_')[0].upper()}-{res['port']}",
                        "title": f"{res['quantum_grade']}: {res['protocol']} on {ip}:{res['port']} ({res['kex_algorithm']})",
                        "package_name": res["protocol"],
                        "installed_version": res["kex_algorithm"],
                        "fixed_version": "X25519MLKEM768 / mlkem768x25519",
                        "severity": sev,
                        "cvss_score": 8.6 if sev == "critical" else 6.8,
                        "epss_score": 0.0,
                        "is_kev": 0,
                        "runtime_exposed": 1,
                        "priority_score": 86 if sev == "critical" else 68,
                        "port": int(res["port"]),
                        "protocol": "tcp",
                        "evidence": res["evidence"][:500],
                        "remediation_cmd": res["remediation"],
                        "status": "open",
                        "first_seen": now_utc,
                        "last_seen": now_utc,
                    })
                if res["hndl_risk"] == "critical":
                    did = "drift_" + uuid.uuid4().hex[:12]
                    drifts.append({
                        "drift_id": did,
                        "ts": now_utc,
                        "asset_id": asset_id,
                        "hostname": hostname,
                        "ip": ip,
                        "drift_type": "pqc_hndl_risk",
                        "severity": "critical",
                        "title": f"PQC Audit Critical: Deprecated crypto on {hostname} ({ip}:{res['port']})",
                        "details_json": json.dumps(res),
                        "notified": 0,
                    })

    if ch_insert:
        if pqc_rows:
            ch_insert("rastrosoc.exposure_pqc_audit", pqc_rows)
        if findings:
            ch_insert("rastrosoc.exposure_findings", findings)
        if drifts:
            ch_insert("rastrosoc.exposure_drifts", drifts)
        dur_ms = int((time.time() - t0) * 1000)
        ch_insert("rastrosoc.exposure_scans", [{
            "scan_id": "pqc_" + uuid.uuid4().hex[:12],
            "scan_type": "pqc_audit",
            "target": str(target_spec),
            "triggered_by": str(actor),
            "status": "completed",
            "assets_scanned": len({r["asset_id"] for r in pqc_rows}),
            "findings_total": len(pqc_rows),
            "critical_high": sum(1 for r in pqc_rows if r["hndl_risk"] in ("high", "critical")),
            "duration_ms": dur_ms,
            "summary_json": json.dumps({"pqc_items": len(pqc_rows), "pqc_ready": sum(1 for r in pqc_rows if r["pqc_kex_supported"] == 1)}),
            "started_at": now_utc,
        }])
    else:
        dur_ms = int((time.time() - t0) * 1000)

    return {
        "ok": True,
        "target": target_spec,
        "hosts_checked": len(hosts),
        "pqc_items_audited": len(pqc_rows),
        "hybrid_pqc_ready": sum(1 for r in pqc_rows if r["pqc_kex_supported"] == 1),
        "hndl_high_critical": sum(1 for r in pqc_rows if r["hndl_risk"] in ("high", "critical")),
        "duration_ms": dur_ms,
        "items": pqc_rows,
    }


# ------------------------------------------------------------------ 5. Queries & CycloneDX 1.6 CBOM Export
def list_pqc_audits(ch_query, grade="", audit_kind="", limit=150):
    conds = ["1=1"]
    if grade:
        conds.append(f"quantum_grade = {_sql_str(grade)}")
    if audit_kind:
        conds.append(f"audit_kind = {_sql_str(audit_kind)}")
    lim = max(1, min(500, int(limit or 150)))
    rows = ch_query(
        f"SELECT asset_id, target_key, sensor_id, hostname, ip, audit_kind, port, protocol, "
        f"pqc_kex_supported, kex_algorithm, cipher_suite, symmetric_bits, public_key_algo, "
        f"public_key_bits, signature_algo, quantum_grade, hndl_risk, readiness_score, "
        f"nist_reference, evidence, remediation, scanned_at "
        f"FROM rastrosoc.exposure_pqc_audit FINAL "
        f"WHERE {' AND '.join(conds)} "
        f"ORDER BY readiness_score ASC, scanned_at DESC LIMIT {lim}"
    ).get("data") or []
    for r in rows:
        r["scanned_wib"] = utc_str_to_wib(r.get("scanned_at"))
    return rows


def get_pqc_summary(ch_query):
    agg = (ch_query(
        "SELECT "
        "count() AS total, "
        "countIf(quantum_grade = 'Hybrid-PQC Ready') AS ready_cnt, "
        "countIf(quantum_grade = 'Crypto-Agile') AS agile_cnt, "
        "countIf(quantum_grade = 'HNDL High Risk') AS hndl_cnt, "
        "countIf(quantum_grade = 'Deprecated / Critical') AS deprecated_cnt, "
        "countIf(pqc_kex_supported = 1) AS kex_ready_cnt, "
        "round(avg(readiness_score), 1) AS avg_score "
        "FROM rastrosoc.exposure_pqc_audit FINAL"
    ).get("data") or [{}])[0]
    return {
        "total_items": int(agg.get("total") or 0),
        "hybrid_pqc_ready": int(agg.get("ready_cnt") or 0),
        "crypto_agile": int(agg.get("agile_cnt") or 0),
        "hndl_high_risk": int(agg.get("hndl_cnt") or 0),
        "deprecated_critical": int(agg.get("deprecated_cnt") or 0),
        "pqc_kex_enabled": int(agg.get("kex_ready_cnt") or 0),
        "avg_readiness_score": float(agg.get("avg_score") or 0.0),
    }


def export_cyclonedx_cbom(ch_query):
    """Build CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON."""
    items = list_pqc_audits(ch_query, limit=500)
    components = []
    for it in items:
        comp = {
            "bom-ref": f"{it['asset_id']}::{it['target_key']}",
            "type": "cryptographic-asset",
            "name": f"{it['hostname']} ({it['ip']}) — {it['protocol']} ({it['target_key']})",
            "version": str(it.get("protocol") or ""),
            "cryptoProperties": {
                "assetType": "protocol" if "network" in str(it.get("audit_kind")) else ("certificate" if it.get("audit_kind") == "host_cert" else "algorithm"),
                "algorithmProperties": {
                    "primitive": "kem" if it.get("pqc_kex_supported") else "key-agree",
                    "executionEnvironment": it.get("audit_kind"),
                    "classicalSecurityLevel": int(it.get("symmetric_bits") or 128),
                    "nistQuantumSecurityLevel": 3 if it.get("pqc_kex_supported") else 0,
                },
                "protocolProperties": {
                    "type": str(it.get("protocol") or ""),
                    "cipherSuites": [{"name": str(it.get("cipher_suite") or ""), "identifiers": [str(it.get("kex_algorithm") or "")]}],
                } if "network" in str(it.get("audit_kind")) else None,
            },
            "properties": [
                {"name": "rastrosoc:quantum_grade", "value": str(it.get("quantum_grade") or "")},
                {"name": "rastrosoc:readiness_score", "value": str(it.get("readiness_score") or 0)},
                {"name": "rastrosoc:hndl_risk", "value": str(it.get("hndl_risk") or "")},
                {"name": "rastrosoc:pqc_kex_supported", "value": str(bool(it.get("pqc_kex_supported")))},
                {"name": "rastrosoc:public_key", "value": f"{it.get('public_key_algo')} ({it.get('public_key_bits')}b)"},
                {"name": "rastrosoc:nist_reference", "value": str(it.get("nist_reference") or "")},
                {"name": "rastrosoc:remediation", "value": str(it.get("remediation") or "")},
            ],
        }
        if comp["cryptoProperties"]["protocolProperties"] is None:
            del comp["cryptoProperties"]["protocolProperties"]
        components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{"vendor": "RastroSOC", "name": "RastroSOC PQC Readiness & CBOM Auditor", "version": "1.4.0"}],
            "properties": [
                {"name": "standards", "value": "NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NSA CNSA 2.0"},
            ],
        },
        "components": components,
    }
