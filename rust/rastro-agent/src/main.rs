use chrono::{FixedOffset, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

#[derive(Debug, Deserialize)]
struct PollJob {
    job_id: String,
    session_id: Option<String>,
    command: String,
    cwd: Option<String>,
    #[allow(dead_code)]
    agent_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct JobResult {
    job_id: String,
    session_id: String,
    agent_id: String,
    sensor_id: String,
    stdout: String,
    stderr: String,
    exit_code: i32,
    cwd: String,
    duration_ms: u64,
    transport: String,
}

fn wib_now() -> String {
    let wib = FixedOffset::east_opt(7 * 3600).unwrap();
    Utc::now().with_timezone(&wib).format("%Y-%m-%d %H:%M:%S WIB").to_string()
}

fn detect_hostname() -> String {
    if let Ok(h) = env::var("COMPUTERNAME").or_else(|_| env::var("HOSTNAME")) {
        let t = h.trim().to_string();
        if !t.is_empty() {
            return t;
        }
    }
    #[cfg(unix)]
    if let Ok(s) = fs::read_to_string("/etc/hostname") {
        let t = s.trim().to_string();
        if !t.is_empty() {
            return t;
        }
    }
    if let Ok(out) = Command::new("hostname").output() {
        let t = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !t.is_empty() {
            return t;
        }
    }
    "rastro-endpoint".to_string()
}

fn detect_primary_ip() -> String {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("10.100.31.111:443").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                return addr.ip().to_string();
            }
        }
    }
    "127.0.0.1".to_string()
}

fn detect_os_meta() -> (String, String, String, String) {
    #[cfg(target_os = "linux")]
    {
        let mut pretty = "Linux".to_string();
        let mut os_id = "linux".to_string();
        let mut os_ver = String::new();
        if let Ok(raw) = fs::read_to_string("/etc/os-release") {
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                    pretty = rest.trim_matches('"').to_string();
                } else if let Some(rest) = line.strip_prefix("ID=") {
                    os_id = rest.trim_matches('"').to_lowercase();
                } else if let Some(rest) = line.strip_prefix("VERSION_ID=") {
                    os_ver = rest.trim_matches('"').to_string();
                }
            }
        }
        let kernel = Command::new("uname")
            .arg("-r")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        return (pretty, os_id, os_ver, kernel);
    }
    #[cfg(target_os = "windows")]
    {
        let ps = "$os=Get-CimInstance Win32_OperatingSystem; @{c=$os.Caption;v=$os.Version;b=$os.BuildNumber} | ConvertTo-Json -Compress";
        if let Ok(out) = Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps])
            .output()
        {
            if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
                let cap = v.get("c").and_then(|x| x.as_str()).unwrap_or("Microsoft Windows").trim().to_string();
                let ver = v.get("v").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let bld = v.get("b").and_then(|x| x.as_str()).unwrap_or("").to_string();
                return (cap, "windows".to_string(), ver, bld);
            }
        }
        return ("Microsoft Windows".to_string(), "windows".to_string(), String::new(), String::new());
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        return (env::consts::OS.to_string(), env::consts::OS.to_string(), String::new(), String::new());
    }
}

fn detect_os_pretty() -> String {
    detect_os_meta().0
}

fn read_rss_mb() -> f64 {
    #[cfg(target_os = "linux")]
    if let Ok(s) = fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb: f64 = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
                return (kb / 1024.0 * 100.0).round() / 100.0;
            }
        }
    }
    0.0
}

fn collect_packages() -> Vec<Value> {
    #[cfg(target_os = "linux")]
    {
        let mut pkgs = Vec::new();
        if let Ok(out) = Command::new("dpkg-query")
            .args(["-W", "-f=${Package}\t${Version}\n"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if pkgs.len() >= 1500 {
                        break;
                    }
                    if let Some((name, ver)) = line.split_once('\t') {
                        let n = name.trim();
                        let v = ver.trim();
                        if !n.is_empty() && !v.is_empty() {
                            pkgs.push(json!({"name": n, "version": v}));
                        }
                    }
                }
                if !pkgs.is_empty() {
                    return pkgs;
                }
            }
        }
        if let Ok(out) = Command::new("rpm")
            .args(["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if pkgs.len() >= 1500 {
                        break;
                    }
                    if let Some((name, ver)) = line.split_once('\t') {
                        let n = name.trim();
                        let v = ver.trim();
                        if !n.is_empty() && !v.is_empty() {
                            pkgs.push(json!({"name": n, "version": v}));
                        }
                    }
                }
            }
        }
        return pkgs;
    }
    #[cfg(target_os = "windows")]
    {
        let ps = "$items = @(); foreach ($p in @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')) { $items += Get-ItemProperty $p -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object @{n='name';e={$_.DisplayName}}, @{n='version';e={if($_.DisplayVersion){$_.DisplayVersion}else{'unknown'}}} }; $items += Get-HotFix -ErrorAction SilentlyContinue | Select-Object @{n='name';e={$_.HotFixID}}, @{n='version';e={'installed'}}; $items | Select-Object -First 1000 | ConvertTo-Json -Compress";
        if let Ok(out) = Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps])
            .output()
        {
            if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
                if let Some(arr) = v.as_array() {
                    return arr.clone();
                } else if v.is_object() {
                    return vec![v];
                }
            }
        }
        return Vec::new();
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Vec::new()
    }
}

fn collect_open_ports() -> Vec<Value> {
    #[cfg(target_os = "linux")]
    {
        let mut ports = Vec::new();
        if let Ok(out) = Command::new("ss").args(["-tulnpH"]).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() < 5 {
                        continue;
                    }
                    let proto = cols[0].to_lowercase();
                    let state = cols[1].to_uppercase();
                    if proto.starts_with("tcp") && state != "LISTEN" {
                        continue;
                    }
                    let local = cols[4];
                    let (bind_raw, port_raw) = match local.rsplit_once(':') {
                        Some(pair) => pair,
                        None => continue,
                    };
                    let port: u16 = match port_raw.parse() {
                        Ok(p) if p > 0 => p,
                        _ => continue,
                    };
                    let bind_addr = bind_raw.trim_matches(|c| c == '[' || c == ']').to_string();
                    let exposed_all = matches!(bind_addr.as_str(), "0.0.0.0" | "*" | "::" | "");
                    let mut proc_name = String::new();
                    let mut pid: u32 = 0;
                    if cols.len() >= 7 {
                        let rest = cols[6..].join(" ");
                        if let Some(q1) = rest.find('"') {
                            if let Some(q2) = rest[q1 + 1..].find('"') {
                                proc_name = rest[q1 + 1..q1 + 1 + q2].to_string();
                            }
                        }
                        if let Some(pidx) = rest.find("pid=") {
                            let after = &rest[pidx + 4..];
                            let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                            pid = digits.parse().unwrap_or(0);
                        }
                    }
                    ports.push(json!({
                        "proto": if proto.starts_with("udp") { "udp" } else { "tcp" },
                        "bind_addr": bind_addr,
                        "port": port,
                        "process": proc_name,
                        "pid": pid,
                        "exposed_all": exposed_all,
                    }));
                }
            }
        }
        return ports;
    }
    #[cfg(target_os = "windows")]
    {
        let ps = "$pm=@{}; Get-Process | ForEach-Object { $pm[$_.Id]=$_.ProcessName }; Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object -First 200 @{n='proto';e={'tcp'}}, @{n='bind_addr';e={$_.LocalAddress}}, @{n='port';e={[int]$_.LocalPort}}, @{n='pid';e={[int]$_.OwningProcess}}, @{n='process';e={$pm[$_.OwningProcess]}}, @{n='exposed_all';e={$_.LocalAddress -in @('0.0.0.0','::','*')}} | ConvertTo-Json -Compress";
        if let Ok(out) = Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps])
            .output()
        {
            if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
                if let Some(arr) = v.as_array() {
                    return arr.clone();
                } else if v.is_object() {
                    return vec![v];
                }
            }
        }
        return Vec::new();
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn read_ssh_effective_param(param: &str) -> Option<String> {
    if let Ok(out) = Command::new("sshd").arg("-T").output() {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            let needle = format!("{} ", param.to_lowercase());
            for line in txt.lines() {
                let l = line.trim().to_lowercase();
                if let Some(val) = l.strip_prefix(&needle) {
                    return Some(val.trim().to_string());
                }
            }
        }
    }
    if let Ok(cfg) = fs::read_to_string("/etc/ssh/sshd_config") {
        let needle = param.to_lowercase();
        for line in cfg.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let mut parts = t.split_whitespace();
            if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                if k.to_lowercase() == needle {
                    return Some(v.to_lowercase());
                }
            }
        }
    }
    None
}

fn collect_posture_checks() -> Vec<Value> {
    #[cfg(target_os = "linux")]
    {
        let mut checks = Vec::new();

        // 1. SSH PermitRootLogin
        let root_login = read_ssh_effective_param("permitrootlogin").unwrap_or_else(|| "unknown".to_string());
        let root_pass = matches!(root_login.as_str(), "no" | "prohibit-password" | "forced-commands-only");
        checks.push(json!({
            "check_id": "CIS-LNX-SSH-ROOT",
            "title": "SSH Root Login Restricted (PermitRootLogin)",
            "severity": "high",
            "passed": root_pass,
            "evidence": format!("PermitRootLogin = {}", root_login),
            "remediation": "sed -i 's/^#*PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config && systemctl reload ssh"
        }));

        // 2. SSH PasswordAuthentication
        let pass_auth = read_ssh_effective_param("passwordauthentication").unwrap_or_else(|| "yes".to_string());
        let pass_ok = pass_auth == "no";
        checks.push(json!({
            "check_id": "CIS-LNX-SSH-PASS",
            "title": "SSH Password Authentication Disabled (Key-Only)",
            "severity": "medium",
            "passed": pass_ok,
            "evidence": format!("PasswordAuthentication = {}", pass_auth),
            "remediation": "sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && systemctl reload ssh"
        }));

        // 3. Host Firewall active
        let ufw_active = Command::new("ufw")
            .arg("status")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_lowercase().contains("status: active"))
            .unwrap_or(false);
        let ipt_active = if !ufw_active {
            Command::new("iptables")
                .args(["-S"])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).lines().filter(|l| l.starts_with("-A ")).count() > 0)
                .unwrap_or(false)
        } else {
            false
        };
        let fw_pass = ufw_active || ipt_active;
        checks.push(json!({
            "check_id": "CIS-LNX-FW",
            "title": "Linux Host Firewall Active (ufw/iptables)",
            "severity": "high",
            "passed": fw_pass,
            "evidence": if ufw_active { "ufw status: active" } else if ipt_active { "iptables rules present" } else { "No active ufw/iptables rules detected" },
            "remediation": "ufw allow 22/tcp && ufw allow 443/tcp && ufw --force enable"
        }));

        // 4. auditd active
        let auditd_ok = Command::new("systemctl")
            .args(["is-active", "auditd"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
            .unwrap_or(false);
        checks.push(json!({
            "check_id": "CIS-LNX-AUDITD",
            "title": "Kernel Audit Daemon (auditd) Running",
            "severity": "medium",
            "passed": auditd_ok,
            "evidence": if auditd_ok { "systemctl is-active auditd = active" } else { "auditd is not active" },
            "remediation": "systemctl enable --now auditd"
        }));

        // 5. sudo NOPASSWD ALL check
        let mut nopass_hits = Vec::new();
        if let Ok(s) = fs::read_to_string("/etc/sudoers") {
            if s.lines().any(|l| !l.trim_start().starts_with('#') && l.contains("NOPASSWD:") && l.contains("ALL")) {
                nopass_hits.push("/etc/sudoers".to_string());
            }
        }
        if let Ok(ents) = fs::read_dir("/etc/sudoers.d") {
            for ent in ents.flatten() {
                if let Ok(s) = fs::read_to_string(ent.path()) {
                    if s.lines().any(|l| !l.trim_start().starts_with('#') && l.contains("NOPASSWD:") && l.contains("ALL")) {
                        nopass_hits.push(ent.path().display().to_string());
                    }
                }
            }
        }
        let sudo_pass = nopass_hits.is_empty();
        checks.push(json!({
            "check_id": "CIS-LNX-SUDO-NOPASS",
            "title": "No Unrestricted NOPASSWD: ALL Sudoers Rules",
            "severity": "high",
            "passed": sudo_pass,
            "evidence": if sudo_pass { "No NOPASSWD ALL entries found".to_string() } else { format!("Found NOPASSWD:ALL in {}", nopass_hits.join(", ")) },
            "remediation": "Review /etc/sudoers.d/ and scope NOPASSWD rules to specific binaries"
        }));

        // 6. /etc/shadow permissions
        let (shadow_pass, shadow_ev) = match fs::metadata("/etc/shadow") {
            Ok(m) => {
                let mode = m.permissions().mode() & 0o777;
                (mode <= 0o640 && (mode & 0o007) == 0, format!("/etc/shadow mode = {:o}", mode))
            }
            Err(e) => (false, format!("stat failed: {}", e)),
        };
        checks.push(json!({
            "check_id": "CIS-LNX-SHADOW-PERM",
            "title": "Restricted Permissions on /etc/shadow (<= 0640)",
            "severity": "medium",
            "passed": shadow_pass,
            "evidence": shadow_ev,
            "remediation": "chmod 0640 /etc/shadow && chown root:shadow /etc/shadow"
        }));

        // 7. Kernel ASLR
        let aslr_val = fs::read_to_string("/proc/sys/kernel/randomize_va_space")
            .unwrap_or_default()
            .trim()
            .to_string();
        checks.push(json!({
            "check_id": "CIS-LNX-ASLR",
            "title": "Kernel Address Space Layout Randomization (ASLR = 2)",
            "severity": "low",
            "passed": aslr_val == "2",
            "evidence": format!("kernel.randomize_va_space = {}", if aslr_val.is_empty() { "unknown" } else { &aslr_val }),
            "remediation": "sysctl -w kernel.randomize_va_space=2"
        }));

        // 8. Core dumps restricted for SUID
        let dump_val = fs::read_to_string("/proc/sys/fs/suid_dumpable")
            .unwrap_or_default()
            .trim()
            .to_string();
        checks.push(json!({
            "check_id": "CIS-LNX-CORE-DUMP",
            "title": "SUID Core Dumps Restricted (fs.suid_dumpable = 0)",
            "severity": "low",
            "passed": dump_val == "0",
            "evidence": format!("fs.suid_dumpable = {}", if dump_val.is_empty() { "unknown" } else { &dump_val }),
            "remediation": "sysctl -w fs.suid_dumpable=0"
        }));

        return checks;
    }
    #[cfg(target_os = "windows")]
    {
        let ps = r#"
$res = @()
try {
  $fw = Get-NetFirewallProfile -ErrorAction SilentlyContinue
  $ok = ($fw | Where-Object { -not $_.Enabled }).Count -eq 0 -and $fw.Count -gt 0
  $res += @{check_id='CIS-WIN-FW'; title='Windows Defender Firewall Enabled (All Profiles)'; severity='high'; passed=[bool]$ok; evidence=(($fw | ForEach-Object {"$($_.Name)=$($_.Enabled)"}) -join ', '); remediation='Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True'}
} catch {}
try {
  $smb = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
  $ok = $null -ne $smb -and (-not $smb.EnableSMB1Protocol)
  $res += @{check_id='CIS-WIN-SMBV1'; title='SMBv1 Protocol Disabled'; severity='critical'; passed=[bool]$ok; evidence="EnableSMB1Protocol=$($smb.EnableSMB1Protocol)"; remediation='Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force'}
} catch {}
try {
  $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
  $ok = $null -ne $mp -and [bool]$mp.RealTimeProtectionEnabled
  $res += @{check_id='CIS-WIN-DEFENDER'; title='Microsoft Defender Real-Time Protection Enabled'; severity='high'; passed=[bool]$ok; evidence="RealTimeProtectionEnabled=$($mp.RealTimeProtectionEnabled)"; remediation='Set-MpPreference -DisableRealtimeMonitoring $false'}
} catch {}
try {
  $nla = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -ErrorAction SilentlyContinue).UserAuthentication
  $res += @{check_id='CIS-WIN-RDP-NLA'; title='RDP Network Level Authentication (NLA) Required'; severity='high'; passed=($nla -eq 1); evidence="UserAuthentication=$nla"; remediation="Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1"}
} catch {}
try {
  $uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA
  $res += @{check_id='CIS-WIN-UAC'; title='Windows User Account Control (UAC) Enabled'; severity='medium'; passed=($uac -eq 1); evidence="EnableLUA=$uac"; remediation="Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -Value 1"}
} catch {}
try {
  $g = Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
  $ok = $null -eq $g -or (-not $g.Enabled)
  $res += @{check_id='CIS-WIN-GUEST'; title='Built-in Guest Account Disabled'; severity='medium'; passed=[bool]$ok; evidence="GuestEnabled=$($g.Enabled)"; remediation="Disable-LocalUser -Name '$($g.Name)'"}
} catch {}
$res | ConvertTo-Json -Compress
"#;
        if let Ok(out) = Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps])
            .output()
        {
            if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
                if let Some(arr) = v.as_array() {
                    return arr.clone();
                } else if v.is_object() {
                    return vec![v];
                }
            }
        }
        return Vec::new();
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Vec::new()
    }
}

fn extract_first_semver(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx].is_ascii_digit() {
            let mut end = idx;
            let mut dots = 0u8;
            while end < bytes.len() {
                let b = bytes[end];
                if b.is_ascii_digit() {
                    end += 1;
                } else if b == b'.' {
                    dots += 1;
                    end += 1;
                } else if (b == b'p' || b == b'P') && dots >= 1 && end + 1 < bytes.len() && bytes[end + 1].is_ascii_digit() {
                    end += 1;
                } else {
                    break;
                }
            }
            if dots >= 1 {
                let cand = s[idx..end].trim_end_matches('.').to_string();
                if !cand.is_empty() {
                    return Some(cand);
                }
            }
            idx = end;
        } else {
            idx += 1;
        }
    }
    None
}

fn push_app_dep(
    out: &mut Vec<Value>,
    seen: &mut HashSet<String>,
    eco: &str,
    name: &str,
    ver: &str,
    src_path: &str,
) {
    if out.len() >= 400 {
        return;
    }
    let clean_name = name.trim();
    let clean_ver = ver
        .trim()
        .trim_start_matches(|c: char| matches!(c, '^' | '~' | '=' | '>' | '<' | 'v' | ' '))
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    if clean_name.is_empty() || clean_ver.is_empty() || clean_ver == "*" {
        return;
    }
    let key = format!("{}|{}|{}", eco, clean_name.to_lowercase(), clean_ver);
    if seen.insert(key) {
        out.push(json!({
            "ecosystem": eco,
            "name": clean_name,
            "version": clean_ver,
            "source_path": src_path,
        }));
    }
}

fn parse_manifest_file(path: &Path, fname: &str, out: &mut Vec<Value>, seen: &mut HashSet<String>, dir_has_lock: bool) {
    if out.len() >= 400 {
        return;
    }
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() > 4_194_304 {
            return;
        }
    }
    let txt = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return,
    };
    let spath = path.display().to_string();
    match fname {
        "package-lock.json" => {
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                if let Some(pkgs) = v.get("packages").and_then(|x| x.as_object()) {
                    for (k, val) in pkgs {
                        if let Some(ver) = val.get("version").and_then(|x| x.as_str()) {
                            let pkg = k.rsplit("node_modules/").next().unwrap_or("").trim();
                            if !pkg.is_empty() {
                                push_app_dep(out, seen, "npm", pkg, ver, &spath);
                            }
                        }
                    }
                }
                if let Some(deps) = v.get("dependencies").and_then(|x| x.as_object()) {
                    for (k, val) in deps {
                        if let Some(ver) = val.get("version").and_then(|x| x.as_str()) {
                            push_app_dep(out, seen, "npm", k, ver, &spath);
                        }
                    }
                }
            }
        }
        "package.json" if !dir_has_lock => {
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                for sec in ["dependencies", "devDependencies"] {
                    if let Some(deps) = v.get(sec).and_then(|x| x.as_object()) {
                        for (k, val) in deps {
                            if let Some(ver) = val.as_str() {
                                push_app_dep(out, seen, "npm", k, ver, &spath);
                            }
                        }
                    }
                }
            }
        }
        "composer.lock" => {
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                for sec in ["packages", "packages-dev"] {
                    if let Some(arr) = v.get(sec).and_then(|x| x.as_array()) {
                        for item in arr {
                            if let (Some(n), Some(ver)) = (
                                item.get("name").and_then(|x| x.as_str()),
                                item.get("version").and_then(|x| x.as_str()),
                            ) {
                                push_app_dep(out, seen, "Packagist", n, ver, &spath);
                            }
                        }
                    }
                }
            }
        }
        "requirements.txt" => {
            for line in txt.lines() {
                let t = line.split('#').next().unwrap_or("").trim();
                if t.is_empty() || t.starts_with('-') {
                    continue;
                }
                let t_no_marker = t.split(';').next().unwrap_or("").trim();
                if let Some((pkg, ver)) = t_no_marker.split_once("==") {
                    let clean_pkg = pkg.split('[').next().unwrap_or(pkg).trim();
                    push_app_dep(out, seen, "PyPI", clean_pkg, ver, &spath);
                }
            }
        }
        "go.mod" => {
            let mut in_block = false;
            for line in txt.lines() {
                let t = line.split("//").next().unwrap_or("").trim();
                if t.starts_with("require (") {
                    in_block = true;
                    continue;
                }
                if in_block && t == ")" {
                    in_block = false;
                    continue;
                }
                let entry = if let Some(rest) = t.strip_prefix("require ") {
                    Some(rest.trim())
                } else if in_block {
                    Some(t)
                } else {
                    None
                };
                if let Some(ent) = entry {
                    let mut parts = ent.split_whitespace();
                    if let (Some(m), Some(ver)) = (parts.next(), parts.next()) {
                        push_app_dep(out, seen, "Go", m, ver, &spath);
                    }
                }
            }
        }
        _ => {}
    }
}

fn scan_dir_manifests(dir: &Path, depth: u8, out: &mut Vec<Value>, seen: &mut HashSet<String>) {
    if depth > 3 || out.len() >= 400 || !dir.is_dir() {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return,
    };
    let mut subdirs = Vec::new();
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut has_lock = false;
    for ent in entries.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        let lower = name.to_lowercase();
        let p = ent.path();
        if p.is_dir() {
            if matches!(
                lower.as_str(),
                "node_modules" | ".git" | ".venv" | "venv" | "target" | "vendor" | "__pycache__" | "proc" | "sys" | "rust"
            ) {
                continue;
            }
            subdirs.push(p);
        } else if matches!(
            lower.as_str(),
            "package-lock.json" | "package.json" | "composer.lock" | "requirements.txt" | "go.mod"
        ) {
            if lower == "package-lock.json" {
                has_lock = true;
            }
            files.push((lower, p));
        }
    }
    for (fname, fpath) in files {
        parse_manifest_file(&fpath, &fname, out, seen, has_lock);
    }
    for sd in subdirs {
        if out.len() >= 400 {
            break;
        }
        scan_dir_manifests(&sd, depth + 1, out, seen);
    }
}

fn collect_app_dependencies() -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let custom_dirs = env::var("RASTRO_APP_SCAN_DIRS").ok();
    let roots: Vec<String> = if let Some(ref raw) = custom_dirs {
        raw.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    } else {
        #[cfg(windows)]
        {
            vec![
                "C:\\inetpub".to_string(),
                "C:\\xampp".to_string(),
                "C:\\wamp64".to_string(),
                "C:\\Apps".to_string(),
                "C:\\opt".to_string(),
            ]
        }
        #[cfg(not(windows))]
        {
            vec!["/var/www".to_string(), "/opt".to_string(), "/srv".to_string()]
        }
    };

    for root in roots {
        scan_dir_manifests(Path::new(&root), 0, &mut out, &mut seen);
    }

    let runtime_probes: &[(&str, &str, &[&str])] = &[
        ("php", "php", &["-v"]),
        ("node", "node", &["-v"]),
        ("python3", "python3", &["--version"]),
        ("java", "java", &["-version"]),
        ("nginx", "nginx", &["-v"]),
        ("apache", "apache2", &["-v"]),
        ("httpd", "httpd", &["-v"]),
        ("openssh", "sshd", &["-V"]),
    ];
    for (rname, bin, args) in runtime_probes {
        if let Ok(res) = Command::new(bin).args(*args).output() {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&res.stdout),
                String::from_utf8_lossy(&res.stderr)
            );
            if let Some(ver) = extract_first_semver(&combined) {
                let norm_name = if *rname == "httpd" { "apache" } else { *rname };
                push_app_dep(&mut out, &mut seen, "runtime", norm_name, &ver, "system-runtime");
            }
        }
    }

    out
}

fn run_cmd_text(bin: &str, args: &[&str]) -> String {
    match Command::new(bin).args(args).output() {
        Ok(res) => format!(
            "{}\n{}",
            String::from_utf8_lossy(&res.stdout),
            String::from_utf8_lossy(&res.stderr)
        )
        .trim()
        .to_string(),
        Err(_) => String::new(),
    }
}

fn collect_crypto_inventory() -> Value {
    let mut libraries: Vec<Value> = Vec::new();
    let mut certs_and_keys: Vec<Value> = Vec::new();
    let mut configs: Vec<Value> = Vec::new();

    // 1. Crypto libraries & runtimes
    let ossl = run_cmd_text("openssl", &["version"]);
    if let Some(ver) = extract_first_semver(&ossl) {
        let providers = run_cmd_text("openssl", &["list", "-providers"]);
        libraries.push(json!({
            "name": "openssl",
            "version": ver,
            "detail": ossl.lines().next().unwrap_or(""),
            "providers": providers.chars().take(240).collect::<String>(),
        }));
    }

    let sshv = run_cmd_text("ssh", &["-V"]);
    if let Some(ver) = extract_first_semver(&sshv) {
        libraries.push(json!({
            "name": "openssh",
            "version": ver,
            "detail": sshv.lines().next().unwrap_or(""),
            "providers": "",
        }));
    }

    let gov = run_cmd_text("go", &["version"]);
    if let Some(ver) = extract_first_semver(&gov) {
        libraries.push(json!({
            "name": "go",
            "version": ver,
            "detail": gov.lines().next().unwrap_or(""),
            "providers": "",
        }));
    }

    #[cfg(not(windows))]
    {
        let pyc = run_cmd_text(
            "python3",
            &["-c", "import cryptography; print(cryptography.__version__)"],
        );
        if let Some(ver) = extract_first_semver(&pyc) {
            libraries.push(json!({
                "name": "python-cryptography",
                "version": ver,
                "detail": format!("cryptography {}", ver),
                "providers": "",
            }));
        }

        // 2a. SSH Public Host Keys (/etc/ssh/ssh_host_*.pub) - strictly .pub only
        if let Ok(entries) = fs::read_dir("/etc/ssh") {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.starts_with("ssh_host_") && name.ends_with(".pub") {
                    if let Ok(txt) = fs::read_to_string(ent.path()) {
                        if txt.contains("PRIVATE KEY") {
                            continue;
                        }
                        let parts: Vec<&str> = txt.split_whitespace().collect();
                        if !parts.is_empty() {
                            let alg = parts[0];
                            let bits = if alg.contains("ed25519") {
                                255
                            } else if alg.contains("nistp384") {
                                384
                            } else if alg.contains("nistp521") {
                                521
                            } else if alg.contains("nistp256") {
                                256
                            } else {
                                2048
                            };
                            certs_and_keys.push(json!({
                                "kind": "ssh_host_key",
                                "path": ent.path().display().to_string(),
                                "algorithm": alg,
                                "bits": bits,
                                "signature_algo": alg,
                                "subject": parts.get(2).copied().unwrap_or("ssh-host"),
                                "not_after": "permanent",
                            }));
                        }
                    }
                }
            }
        }

        // 2b. Nginx public TLS certificates + config audit (strictly skip private keys)
        let mut nginx_cert_paths: HashSet<String> = HashSet::new();
        let mut nginx_cfg_lines: Vec<String> = Vec::new();
        let mut nginx_files = vec![PathBuf::from("/etc/nginx/nginx.conf")];
        for dir in &["/etc/nginx/sites-enabled", "/etc/nginx/conf.d"] {
            if let Ok(entries) = fs::read_dir(dir) {
                for ent in entries.flatten() {
                    nginx_files.push(ent.path());
                }
            }
        }
        for nf in nginx_files {
            if let Ok(raw) = fs::read_to_string(&nf) {
                for line in raw.lines() {
                    let tr = line.trim();
                    if tr.starts_with('#') {
                        continue;
                    }
                    if tr.starts_with("ssl_certificate ") && !tr.starts_with("ssl_certificate_key") {
                        let p = tr
                            .trim_start_matches("ssl_certificate ")
                            .trim_end_matches(';')
                            .trim()
                            .to_string();
                        if !p.is_empty() && !p.to_lowercase().contains("privkey") {
                            nginx_cert_paths.insert(p);
                        }
                    }
                    if tr.starts_with("ssl_protocols")
                        || tr.starts_with("ssl_ecdh_curve")
                        || tr.starts_with("ssl_ciphers")
                    {
                        nginx_cfg_lines.push(tr.trim_end_matches(';').to_string());
                    }
                }
            }
        }
        if !nginx_cfg_lines.is_empty() {
            configs.push(json!({
                "service": "nginx",
                "summary": nginx_cfg_lines.join(" | ").chars().take(480).collect::<String>(),
            }));
        }

        for cp in nginx_cert_paths.into_iter().take(12) {
            if let Ok(head) = fs::read_to_string(&cp) {
                if head.contains("PRIVATE KEY") || !head.contains("BEGIN CERTIFICATE") {
                    continue;
                }
            } else {
                continue;
            }
            let xtxt = run_cmd_text("openssl", &["x509", "-in", &cp, "-noout", "-subject", "-enddate", "-text"]);
            if !xtxt.is_empty() {
                let mut algo = "X509".to_string();
                let mut bits = 0u16;
                let mut sig = "unknown".to_string();
                let mut subj = String::new();
                let mut not_after = String::new();
                for ln in xtxt.lines() {
                    let t = ln.trim();
                    if let Some(rest) = t.strip_prefix("subject=") {
                        subj = rest.trim().to_string();
                    } else if let Some(rest) = t.strip_prefix("notAfter=") {
                        not_after = rest.trim().to_string();
                    } else if t.starts_with("Signature Algorithm:") && sig == "unknown" {
                        sig = t.trim_start_matches("Signature Algorithm:").trim().to_string();
                    } else if t.contains("Public-Key:") || t.contains("RSA Public-Key:") {
                        if let Some(num) = t.split(|c: char| !c.is_ascii_digit()).find(|s| !s.is_empty()) {
                            bits = num.parse::<u16>().unwrap_or(0);
                        }
                        if t.contains("RSA") {
                            algo = format!("RSA-{}", bits);
                        } else if t.contains("EC") || t.contains("ASN1") {
                            algo = format!("ECDSA-{}", bits);
                        }
                    } else if t.contains("ED25519") {
                        algo = "Ed25519".to_string();
                        bits = 255;
                    }
                }
                certs_and_keys.push(json!({
                    "kind": "x509_public_cert",
                    "path": cp,
                    "algorithm": algo,
                    "bits": bits,
                    "signature_algo": sig,
                    "subject": subj,
                    "not_after": not_after,
                }));
            }
        }

        // 3. SSHD crypto posture
        let mut sshd_lines: Vec<String> = Vec::new();
        let mut ssh_files = vec![PathBuf::from("/etc/ssh/sshd_config")];
        if let Ok(entries) = fs::read_dir("/etc/ssh/sshd_config.d") {
            for ent in entries.flatten() {
                ssh_files.push(ent.path());
            }
        }
        for sf in ssh_files {
            if let Ok(raw) = fs::read_to_string(&sf) {
                for line in raw.lines() {
                    let tr = line.trim();
                    if tr.starts_with('#') {
                        continue;
                    }
                    let low = tr.to_lowercase();
                    if low.starts_with("kexalgorithms")
                        || low.starts_with("hostkeyalgorithms")
                        || low.starts_with("ciphers")
                        || low.starts_with("macs")
                    {
                        sshd_lines.push(tr.to_string());
                    }
                }
            }
        }
        configs.push(json!({
            "service": "openssh-sshd",
            "summary": if sshd_lines.is_empty() {
                format!("sshd_config default KEX ({})", sshv.lines().next().unwrap_or("OpenSSH"))
            } else {
                sshd_lines.join(" | ").chars().take(480).collect::<String>()
            },
        }));
    }

    #[cfg(windows)]
    {
        let ps_out = run_cmd_text(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "Get-ChildItem Cert:\\LocalMachine\\My | Select-Object -First 15 Subject, @{N='Algo';E={$_.PublicKey.Oid.FriendlyName}}, @{N='Bits';E={$_.PublicKey.Key.KeySize}}, @{N='Sig';E={$_.SignatureAlgorithm.FriendlyName}}, @{N='NotAfter';E={$_.NotAfter.ToString('yyyy-MM-dd')}} | ConvertTo-Json -Compress",
            ],
        );
        if let Ok(val) = serde_json::from_str::<Value>(&ps_out) {
            let items = if val.is_array() {
                val.as_array().cloned().unwrap_or_default()
            } else if val.is_object() {
                vec![val]
            } else {
                vec![]
            };
            for it in items {
                let alg = it.get("Algo").and_then(|x| x.as_str()).unwrap_or("RSA");
                let bits = it.get("Bits").and_then(|x| x.as_u64()).unwrap_or(0);
                certs_and_keys.push(json!({
                    "kind": "windows_cert_store",
                    "path": "Cert:\\LocalMachine\\My",
                    "algorithm": format!("{}-{}", alg, bits),
                    "bits": bits,
                    "signature_algo": it.get("Sig").and_then(|x| x.as_str()).unwrap_or("-"),
                    "subject": it.get("Subject").and_then(|x| x.as_str()).unwrap_or(""),
                    "not_after": it.get("NotAfter").and_then(|x| x.as_str()).unwrap_or(""),
                }));
            }
        }
    }

    json!({
        "libraries": libraries,
        "certs_and_keys": certs_and_keys,
        "configs": configs,
    })
}

fn collect_container_workloads() -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    #[cfg(not(windows))]
    {
        let mut seen_ids: HashSet<String> = HashSet::new();

        // 1. Kubernetes CRI / containerd via crictl (read-only)
        let cri_raw = run_cmd_text("crictl", &["ps", "-o", "json"]);
        if let Ok(val) = serde_json::from_str::<Value>(&cri_raw) {
            if let Some(arr) = val.get("containers").and_then(|x| x.as_array()) {
                for c in arr.iter().take(40) {
                    let cid = c.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    if cid.is_empty() || seen_ids.contains(&cid) {
                        continue;
                    }
                    seen_ids.insert(cid.clone());
                    let labels = c.get("labels").cloned().unwrap_or_else(|| json!({}));
                    let cname = c
                        .get("metadata")
                        .and_then(|m| m.get("name"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("container")
                        .to_string();
                    let pod_name = labels
                        .get("io.kubernetes.pod.name")
                        .and_then(|x| x.as_str())
                        .unwrap_or(&cname)
                        .to_string();
                    let ns = labels
                        .get("io.kubernetes.pod.namespace")
                        .and_then(|x| x.as_str())
                        .unwrap_or("default")
                        .to_string();
                    let img = c
                        .get("image")
                        .and_then(|m| m.get("image"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("unknown")
                        .to_string();

                    let mut priv_flag = false;
                    let mut hnet = false;
                    let mut hpid = false;
                    let mut root_flag = false;
                    let mut sock_flag = false;
                    let mut flags: Vec<String> = Vec::new();

                    let insp = run_cmd_text("crictl", &["inspect", &cid]);
                    if let Ok(iv) = serde_json::from_str::<Value>(&insp) {
                        let sctx = iv
                            .pointer("/status/linux/securityContext")
                            .or_else(|| iv.pointer("/info/runtimeSpec/linux"));
                        if let Some(sc) = sctx {
                            if sc.get("privileged").and_then(|x| x.as_bool()) == Some(true) {
                                priv_flag = true;
                                flags.push("privileged".to_string());
                            }
                        }
                        if let Some(uid) = iv.pointer("/info/runtimeSpec/process/user/uid").and_then(|x| x.as_u64()) {
                            if uid == 0 {
                                root_flag = true;
                                flags.push("runAsRoot".to_string());
                            }
                        }
                        if let Some(mounts) = iv.pointer("/status/mounts").and_then(|x| x.as_array()) {
                            for m in mounts {
                                let hp = m.get("hostPath").and_then(|x| x.as_str()).unwrap_or("");
                                if hp.contains("docker.sock") || hp.contains("containerd.sock") {
                                    sock_flag = true;
                                    flags.push("runtime_socket_mounted".to_string());
                                }
                            }
                        }
                        if let Some(nss) = iv.pointer("/info/runtimeSpec/linux/namespaces").and_then(|x| x.as_array()) {
                            let has_net_ns = nss.iter().any(|n| n.get("type").and_then(|t| t.as_str()) == Some("network"));
                            let has_pid_ns = nss.iter().any(|n| n.get("type").and_then(|t| t.as_str()) == Some("pid"));
                            if !has_net_ns {
                                hnet = true;
                                flags.push("hostNetwork".to_string());
                            }
                            if !has_pid_ns {
                                hpid = true;
                                flags.push("hostPID".to_string());
                            }
                        }
                    }
                    out.push(json!({
                        "container_id": cid,
                        "container_name": cname,
                        "pod_name": pod_name,
                        "namespace": ns,
                        "image": img,
                        "runtime": "containerd-cri",
                        "state": "running",
                        "privileged": priv_flag,
                        "host_network": hnet,
                        "host_pid": hpid,
                        "run_as_root": root_flag,
                        "sock_mounted": sock_flag,
                        "risk_flags": flags,
                    }));
                }
            }
        }

        // 2. Docker runtime containers
        let d_raw = run_cmd_text(
            "docker",
            &["ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}"],
        );
        for line in d_raw.lines().take(40) {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 3 {
                continue;
            }
            let cid = cols[0].trim().to_string();
            if cid.is_empty() || seen_ids.contains(&cid) {
                continue;
            }
            seen_ids.insert(cid.clone());
            let cname = cols[1].trim().to_string();
            let img = cols[2].trim().to_string();
            let state = cols.get(3).copied().unwrap_or("running").trim().to_string();
            let mut priv_flag = false;
            let mut hnet = false;
            let mut hpid = false;
            let mut root_flag = false;
            let mut sock_flag = false;
            let mut flags: Vec<String> = Vec::new();
            let insp = run_cmd_text("docker", &["inspect", &cid]);
            if let Ok(iv) = serde_json::from_str::<Value>(&insp) {
                if let Some(obj) = iv.as_array().and_then(|a| a.first()) {
                    if obj.pointer("/HostConfig/Privileged").and_then(|x| x.as_bool()) == Some(true) {
                        priv_flag = true;
                        flags.push("privileged".to_string());
                    }
                    if obj.pointer("/HostConfig/NetworkMode").and_then(|x| x.as_str()) == Some("host") {
                        hnet = true;
                        flags.push("hostNetwork".to_string());
                    }
                    if obj.pointer("/HostConfig/PidMode").and_then(|x| x.as_str()) == Some("host") {
                        hpid = true;
                        flags.push("hostPID".to_string());
                    }
                    let u = obj.pointer("/Config/User").and_then(|x| x.as_str()).unwrap_or("");
                    if u.is_empty() || u == "0" || u == "root" {
                        root_flag = true;
                        flags.push("runAsRoot".to_string());
                    }
                    if let Some(mounts) = obj.get("Mounts").and_then(|x| x.as_array()) {
                        for m in mounts {
                            let src = m.get("Source").and_then(|x| x.as_str()).unwrap_or("");
                            if src.contains("docker.sock") || src.contains("containerd.sock") {
                                sock_flag = true;
                                flags.push("runtime_socket_mounted".to_string());
                            }
                        }
                    }
                }
            }
            out.push(json!({
                "container_id": cid,
                "container_name": cname,
                "pod_name": cname,
                "namespace": "docker",
                "image": img,
                "runtime": "docker",
                "state": state,
                "privileged": priv_flag,
                "host_network": hnet,
                "host_pid": hpid,
                "run_as_root": root_flag,
                "sock_mounted": sock_flag,
                "risk_flags": flags,
            }));
        }

        // 3. Cgroup fallback when container socket exists without crictl/docker CLI
        if out.is_empty()
            && (Path::new("/run/containerd/containerd.sock").exists()
                || Path::new("/var/run/docker.sock").exists())
        {
            if let Ok(entries) = fs::read_dir("/proc") {
                for ent in entries.flatten().take(400) {
                    if !ent.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                        continue;
                    }
                    if let Ok(cg) = fs::read_to_string(ent.path().join("cgroup")) {
                        if cg.contains("kubepods") || cg.contains("containerd") || cg.contains("docker") {
                            let cid = cg.lines().next().unwrap_or("container").trim().chars().take(48).collect::<String>();
                            if !seen_ids.contains(&cid) {
                                seen_ids.insert(cid.clone());
                                out.push(json!({
                                    "container_id": cid,
                                    "container_name": "runtime-workload",
                                    "pod_name": "k8s-pod",
                                    "namespace": "kubepods",
                                    "image": "cgroup-detected",
                                    "runtime": "containerd",
                                    "state": "running",
                                    "privileged": false,
                                    "host_network": false,
                                    "host_pid": false,
                                    "run_as_root": false,
                                    "sock_mounted": false,
                                    "risk_flags": [],
                                }));
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn build_exposure_payload(agent_id: &str, sensor_id: &str, hostname: &str, host_ip: &str) -> (String, Value) {
    let (os_pretty, os_id, os_version, kernel) = detect_os_meta();
    let packages = collect_packages();
    let app_dependencies = collect_app_dependencies();
    let open_ports = collect_open_ports();
    let posture_checks = collect_posture_checks();
    let crypto_inventory = collect_crypto_inventory();
    let containers = collect_container_workloads();

    let canonical = json!({
        "os": os_pretty,
        "os_id": os_id,
        "os_version": os_version,
        "kernel": kernel,
        "packages": packages,
        "app_dependencies": app_dependencies,
        "open_ports": open_ports,
        "posture_checks": posture_checks,
        "crypto_inventory": crypto_inventory,
        "containers": containers,
    });
    let mut hasher = Sha256::new();
    hasher.update(canonical.to_string().as_bytes());
    let inv_hash = hex::encode(hasher.finalize());

    let payload = json!({
        "agent_id": agent_id,
        "sensor_id": sensor_id,
        "hostname": hostname,
        "ip": host_ip,
        "os": os_pretty,
        "os_id": os_id,
        "os_version": os_version,
        "kernel": kernel,
        "platform": env::consts::OS,
        "arch": env::consts::ARCH,
        "version": env!("CARGO_PKG_VERSION"),
        "inventory_hash": inv_hash,
        "packages": packages,
        "app_dependencies": app_dependencies,
        "open_ports": open_ports,
        "posture_checks": posture_checks,
        "crypto_inventory": crypto_inventory,
        "containers": containers,
        "scanned_wib": wib_now(),
    });
    (inv_hash, payload)
}

fn sha256_file_hex(p: &Path) -> Option<String> {
    let f = File::open(p).ok()?;
    let mut reader = BufReader::new(f);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some(hex::encode(hasher.finalize()))
}

fn collect_fim_snapshot() -> HashMap<String, String> {
    let mut snap = HashMap::new();
    #[cfg(not(windows))]
    {
        let mut files = vec![
            "/etc/passwd".to_string(),
            "/etc/shadow".to_string(),
            "/etc/sudoers".to_string(),
            "/etc/ssh/sshd_config".to_string(),
            "/etc/crontab".to_string(),
            "/etc/hosts".to_string(),
        ];
        if let Ok(extra) = env::var("RASTRO_FIM_PATHS") {
            for p in extra.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()) {
                files.push(p);
            }
        }
        for fp in files {
            if snap.len() >= 120 {
                break;
            }
            if let Some(h) = sha256_file_hex(Path::new(&fp)) {
                snap.insert(fp, h);
            }
        }
        for dir_p in ["/etc/sudoers.d", "/etc/cron.d", "/etc/systemd/system"] {
            if let Ok(rd) = fs::read_dir(dir_p) {
                for ent in rd.flatten() {
                    if snap.len() >= 120 {
                        break;
                    }
                    let p = ent.path();
                    if p.is_file() {
                        if let Ok(m) = ent.metadata() {
                            let mtime = m
                                .modified()
                                .ok()
                                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            snap.insert(p.display().to_string(), format!("{}:{}", m.len(), mtime));
                        }
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        let ps = r#"
$m = @{}
$hosts = 'C:\Windows\System32\drivers\etc\hosts'
if (Test-Path $hosts) { $m[$hosts] = (Get-FileHash $hosts -Algorithm SHA256).Hash }
foreach ($rk in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')) {
  if (Test-Path $rk) {
    $props = Get-ItemProperty $rk -ErrorAction SilentlyContinue
    $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
      $m["$rk\\$($_.Name)"] = "$($_.Value)"
    }
  }
}
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | Select-Object -First 40 | ForEach-Object {
  $m["Task:$($_.TaskPath)$($_.TaskName)"] = "$($_.State)"
}
$m | ConvertTo-Json -Compress
"#;
        if let Ok(out) = Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps])
            .output()
        {
            if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&out.stdout) {
                for (k, v) in obj {
                    if snap.len() >= 120 {
                        break;
                    }
                    snap.insert(k, v.as_str().unwrap_or(&v.to_string()).to_string());
                }
            }
        }
    }
    snap
}

fn diff_fim_snapshots(prev: &HashMap<String, String>, cur: &HashMap<String, String>) -> Vec<Value> {
    let mut events = Vec::new();
    let now_s = wib_now();
    for (k, v) in cur {
        let low = k.to_lowercase();
        let sev = if low.contains("shadow") || low.contains("sudoers") || low.contains("sshd_config") || low.contains("\\run") || low.contains("task:") {
            "high"
        } else {
            "medium"
        };
        match prev.get(k) {
            None => events.push(json!({
                "event_type": "created",
                "path": k,
                "prev_hash": "",
                "new_hash": v,
                "severity": sev,
                "ts_wib": now_s,
            })),
            Some(old) if old != v => events.push(json!({
                "event_type": "modified",
                "path": k,
                "prev_hash": old,
                "new_hash": v,
                "severity": sev,
                "ts_wib": now_s,
            })),
            _ => {}
        }
    }
    for (k, old) in prev {
        if !cur.contains_key(k) {
            events.push(json!({
                "event_type": "deleted",
                "path": k,
                "prev_hash": old,
                "new_hash": "",
                "severity": "medium",
                "ts_wib": now_s,
            }));
        }
    }
    events
}

fn send_agent_events(
    http: &ureq::Agent,
    server: &str,
    token: &str,
    agent_id: &str,
    sensor_id: &str,
    hostname: &str,
    ip: &str,
    events: Vec<Value>,
) {
    if events.is_empty() {
        return;
    }
    let _ = http
        .post(&format!("{}/rastro-api/agent/events", server))
        .set("X-Rastro-Agent-Token", token)
        .send_json(json!({
            "agent_id": agent_id,
            "sensor_id": sensor_id,
            "hostname": hostname,
            "ip": ip,
            "events": events,
        }));
}

fn perform_self_update(http: &ureq::Agent, server: &str, force: bool) -> Result<(String, bool), String> {
    let manifest_url = format!("{}/rastro-assets/rastro-agent-manifest.json", server);
    let mresp = http.get(&manifest_url).call().map_err(|e| format!("Manifest fetch failed: {}", e))?;
    let mval: Value = mresp.into_json().map_err(|e| format!("Manifest parse failed: {}", e))?;
    let target_ver = mval.get("version").and_then(|x| x.as_str()).unwrap_or("").trim();
    if target_ver.is_empty() {
        return Err("Manifest missing version".to_string());
    }
    if target_ver == env!("CARGO_PKG_VERSION") && !force {
        return Ok((format!("Already on latest version v{}", env!("CARGO_PKG_VERSION")), false));
    }

    #[cfg(windows)]
    let (dl_path, hash_key) = ("rastro-agent-windows-amd64.exe", "windows_amd64_sha256");
    #[cfg(not(windows))]
    let (dl_path, hash_key) = ("rastro-agent-linux-amd64", "linux_amd64_sha256");

    let expected_sha = mval.get(hash_key).and_then(|x| x.as_str()).unwrap_or("").trim().to_lowercase();
    if expected_sha.len() != 64 {
        return Err(format!("Manifest missing valid {}", hash_key));
    }

    let bin_url = format!("{}/rastro-assets/{}", server, dl_path);
    let bresp = http.get(&bin_url).call().map_err(|e| format!("Binary download failed: {}", e))?;
    let mut bytes: Vec<u8> = Vec::with_capacity(3 * 1024 * 1024);
    bresp.into_reader().take(25 * 1024 * 1024).read_to_end(&mut bytes).map_err(|e| format!("Read binary failed: {}", e))?;

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let actual_sha = hex::encode(hasher.finalize());
    if actual_sha != expected_sha {
        return Err(format!("SHA-256 mismatch: expected {}, got {}", expected_sha, actual_sha));
    }

    let cur_exe = env::current_exe().map_err(|e| format!("current_exe failed: {}", e))?;
    let mut new_path = cur_exe.clone();
    let new_name = format!("{}.new", cur_exe.file_name().and_then(|x| x.to_str()).unwrap_or("rastro-agent"));
    new_path.set_file_name(new_name);
    fs::write(&new_path, &bytes).map_err(|e| format!("Write failed ({}): {}", new_path.display(), e))?;

    #[cfg(unix)]
    {
        fs::set_permissions(&new_path, fs::Permissions::from_mode(0o750)).map_err(|e| format!("chmod failed: {}", e))?;
        fs::rename(&new_path, &cur_exe).map_err(|e| format!("rename failed: {}", e))?;
    }
    #[cfg(windows)]
    {
        let ps_cmd = format!(
            "Start-Sleep -Seconds 1; Move-Item -Force '{}' '{}'; try {{ Start-Service RastroAgent -ErrorAction Stop }} catch {{ Start-Process -FilePath '{}' -WindowStyle Hidden }}",
            new_path.display(),
            cur_exe.display(),
            cur_exe.display()
        );
        Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps_cmd])
            .spawn()
            .map_err(|e| format!("Spawn swapper failed: {}", e))?;
    }

    Ok((format!("Updated v{} -> v{} (SHA-256 verified); restarting agent", env!("CARGO_PKG_VERSION"), target_ver), true))
}

fn send_exposure_report(http: &ureq::Agent, server: &str, token: &str, payload: &Value) -> Result<Value, String> {
    match http
        .post(&format!("{}/rastro-api/agent/exposure", server))
        .set("X-Rastro-Agent-Token", token)
        .send_json(payload.clone())
    {
        Ok(resp) => {
            let status = resp.status();
            let val = resp.into_json::<Value>().unwrap_or_else(|_| json!({"status": status}));
            Ok(val)
        }
        Err(ureq::Error::Status(code, resp)) => {
            let txt = resp.into_string().unwrap_or_default();
            Err(format!("HTTP {}: {}", code, txt))
        }
        Err(e) => Err(format!("Transport error: {}", e)),
    }
}

fn build_http_agent(insecure: bool) -> ureq::Agent {
    let builder = ureq::AgentBuilder::new().timeout(Duration::from_secs(30));
    if insecure {
        let cfg = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth();
        builder.tls_config(Arc::new(cfg)).build()
    } else {
        builder.build()
    }
}

fn trunc_64k(s: String) -> String {
    const LIM: usize = 65536;
    if s.len() <= LIM {
        return s;
    }
    let mut end = LIM;
    while !s.is_char_boundary(end) && end > 0 {
        end -= 1;
    }
    format!("{}\n... [truncated to 64 KB]", &s[..end])
}

fn run_shell_command(cmd_line: &str, cwd: &Path) -> (i32, String, String) {
    #[cfg(windows)]
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd_line])
        .current_dir(cwd)
        .output();
    #[cfg(not(windows))]
    let out = Command::new("/bin/sh")
        .args(["-c", cmd_line])
        .current_dir(cwd)
        .output();

    match out {
        Ok(o) => (
            o.status.code().unwrap_or(0),
            trunc_64k(String::from_utf8_lossy(&o.stdout).to_string()),
            trunc_64k(String::from_utf8_lossy(&o.stderr).to_string()),
        ),
        Err(e) => (1, String::new(), format!("Command execution failed: {}", e)),
    }
}

fn resolve_path(arg: &str, cwd: &Path) -> PathBuf {
    let p = Path::new(arg);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

fn split_verb(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    if let Some(pos) = trimmed.find(char::is_whitespace) {
        (trimmed[..pos].to_lowercase(), trimmed[pos..].trim().to_string())
    } else {
        (trimmed.to_lowercase(), String::new())
    }
}

fn execute_native_rtr(
    job: &PollJob,
    cwd_map: &mut HashMap<String, PathBuf>,
    fim_baseline: &mut HashMap<String, String>,
    agent_id: &str,
    sensor_id: &str,
    http: &ureq::Agent,
    server: &str,
    token: &str,
) -> (JobResult, bool) {
    let mut should_restart = false;
    let t0 = Instant::now();
    let sess_id = job.session_id.clone().unwrap_or_else(|| "default".to_string());
    let default_dir = job
        .cwd
        .as_deref()
        .filter(|s| !s.is_empty() && Path::new(s).is_dir())
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let cwd = cwd_map.entry(sess_id.clone()).or_insert(default_dir);
    let (verb, arg) = split_verb(&job.command);

    let mut code = 0i32;
    let mut stdout = String::new();
    let mut stderr = String::new();

    match verb.as_str() {
        "ping" => {
            stdout = json!({
                "pong": true,
                "agent_id": agent_id,
                "sensor_id": sensor_id,
                "version": env!("CARGO_PKG_VERSION"),
                "os": env::consts::OS,
                "arch": env::consts::ARCH,
                "rss_mb": read_rss_mb(),
                "capabilities": ["rtr-native", "exposure-inventory", "cis-posture", "open-ports", "app-sbom", "self-update", "fim-watcher", "persistence-watch"],
                "ts_wib": wib_now(),
            })
            .to_string();
        }
        "fim_scan" => {
            let cur_fim = collect_fim_snapshot();
            let evs = diff_fim_snapshots(fim_baseline, &cur_fim);
            let cnt = evs.len();
            if cnt > 0 {
                let h = detect_hostname();
                let ip = detect_primary_ip();
                send_agent_events(http, server, token, agent_id, sensor_id, &h, &ip, evs.clone());
            }
            *fim_baseline = cur_fim;
            stdout = json!({"ok": true, "tracked_entries": fim_baseline.len(), "changes_detected": cnt, "events": evs}).to_string();
        }
        "self_update" => {
            let force = arg.trim().eq_ignore_ascii_case("force");
            match perform_self_update(http, server, force) {
                Ok((msg, restart_flag)) => {
                    stdout = json!({"ok": true, "message": msg, "restarting": restart_flag}).to_string();
                    should_restart = restart_flag;
                }
                Err(e) => {
                    code = 1;
                    stderr = e;
                }
            }
        }
        "exposure_scan" => {
            let hostname = detect_hostname();
            let host_ip = detect_primary_ip();
            let (_hash, payload) = build_exposure_payload(agent_id, sensor_id, &hostname, &host_ip);
            match send_exposure_report(http, server, token, &payload) {
                Ok(val) => {
                    stdout = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                }
                Err(e) => {
                    code = 1;
                    stderr = format!("Exposure scan upload failed: {}", e);
                }
            }
        }
        "pwd" => {
            stdout = cwd.display().to_string();
        }
        "cd" => {
            let target = if arg.is_empty() {
                cwd.clone()
            } else {
                resolve_path(&arg, cwd)
            };
            match fs::canonicalize(&target) {
                Ok(c) if c.is_dir() => {
                    *cwd = c;
                    stdout = cwd.display().to_string();
                }
                Ok(_) => {
                    code = 1;
                    stderr = format!("Not a directory: {}", target.display());
                }
                Err(e) => {
                    code = 1;
                    stderr = format!("cd failed: {}", e);
                }
            }
        }
        "ls" | "dir" => {
            let target = if arg.is_empty() { cwd.clone() } else { resolve_path(&arg, cwd) };
            match fs::read_dir(&target) {
                Ok(entries) => {
                    let mut lines = Vec::new();
                    for ent in entries.flatten().take(250) {
                        let name = ent.file_name().to_string_lossy().to_string();
                        let meta = ent.metadata();
                        let (kind, size) = match meta {
                            Ok(m) if m.is_dir() => ("<DIR>", 0),
                            Ok(m) => ("FILE ", m.len()),
                            Err(_) => ("?    ", 0),
                        };
                        lines.push(format!("{} {:>10}  {}", kind, size, name));
                    }
                    lines.sort();
                    stdout = if lines.is_empty() { "(empty directory)".to_string() } else { lines.join("\n") };
                }
                Err(e) => {
                    code = 1;
                    stderr = format!("ls failed: {}", e);
                }
            }
        }
        "cat" | "type" => {
            if arg.is_empty() {
                code = 1;
                stderr = "Usage: cat <path>".to_string();
            } else {
                let target = resolve_path(&arg, cwd);
                match fs::read(&target) {
                    Ok(bytes) => {
                        let slice = if bytes.len() > 65536 { &bytes[..65536] } else { &bytes };
                        stdout = String::from_utf8_lossy(slice).to_string();
                        if bytes.len() > 65536 {
                            stdout.push_str("\n... [file truncated to 64 KB]");
                        }
                    }
                    Err(e) => {
                        code = 1;
                        stderr = format!("Read failed ({}): {}", target.display(), e);
                    }
                }
            }
        }
        "hash" => {
            if arg.is_empty() {
                code = 1;
                stderr = "Usage: hash <path>".to_string();
            } else {
                let target = resolve_path(&arg, cwd);
                match File::open(&target) {
                    Ok(f) => {
                        let mut reader = BufReader::new(f);
                        let mut hasher = Sha256::new();
                        let mut buf = [0u8; 65536];
                        let mut total = 0u64;
                        loop {
                            match reader.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    hasher.update(&buf[..n]);
                                    total += n as u64;
                                }
                                Err(e) => {
                                    code = 1;
                                    stderr = format!("Hash read failed: {}", e);
                                    break;
                                }
                            }
                        }
                        if code == 0 {
                            stdout = format!("SHA256  {}  ({} bytes)  {}", hex::encode(hasher.finalize()), total, target.display());
                        }
                    }
                    Err(e) => {
                        code = 1;
                        stderr = format!("Open failed ({}): {}", target.display(), e);
                    }
                }
            }
        }
        "env" => {
            let mut items: Vec<String> = env::vars()
                .filter(|(k, _)| !k.to_uppercase().contains("TOKEN") && !k.to_uppercase().contains("PASSWORD"))
                .map(|(k, v)| format!("{}={}", k, v))
                .collect();
            items.sort();
            stdout = trunc_64k(items.join("\n"));
        }
        "whoami" => {
            #[cfg(windows)]
            let (c, o, e) = run_shell_command("whoami /all", cwd);
            #[cfg(not(windows))]
            let (c, o, e) = run_shell_command("id && whoami", cwd);
            code = c;
            stdout = o;
            stderr = e;
        }
        "sysinfo" => {
            #[cfg(windows)]
            let cmd_s = "Get-CimInstance Win32_OperatingSystem | Select-Object CSName,Caption,Version,OSArchitecture,LastBootUpTime | Format-List";
            #[cfg(not(windows))]
            let cmd_s = "uname -a && free -m && uptime";
            let (c, o, e) = run_shell_command(cmd_s, cwd);
            code = c;
            stdout = format!(
                "Agent        : rastro-agent-rust v{}\nSensor ID    : #{}\nHostname     : {}\nOS / Arch    : {} ({})\nIP Address   : {}\nAgent RSS    : {} MB\nTime WIB     : {}\n\n{}",
                env!("CARGO_PKG_VERSION"), sensor_id, detect_hostname(), detect_os_pretty(), env::consts::ARCH, detect_primary_ip(), read_rss_mb(), wib_now(), o
            );
            stderr = e;
        }
        "ps" => {
            #[cfg(windows)]
            let cmd_s = if arg.is_empty() {
                "Get-Process | Sort-Object CPU -Descending | Select-Object -First 45 Id,ProcessName,CPU,WorkingSet | Format-Table -AutoSize"
                    .to_string()
            } else {
                format!("Get-Process | Where-Object {{ $_.ProcessName -match '{}' }} | Select-Object Id,ProcessName,CPU,WorkingSet | Format-Table -AutoSize", arg.replace('\'', ""))
            };
            #[cfg(not(windows))]
            let cmd_s = if arg.is_empty() {
                "ps -eo pid,ppid,user,%cpu,%mem,comm,args --sort=-%cpu | head -n 45".to_string()
            } else {
                format!("ps -eo pid,ppid,user,%cpu,%mem,comm,args | grep -i '{}' | grep -v grep | head -n 45", arg.replace('\'', ""))
            };
            let (c, o, e) = run_shell_command(&cmd_s, cwd);
            code = c;
            stdout = o;
            stderr = e;
        }
        "netstat" => {
            #[cfg(windows)]
            let cmd_s = "Get-NetTCPConnection | Select-Object -First 60 State,LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess | Format-Table -AutoSize";
            #[cfg(not(windows))]
            let cmd_s = "ss -tunap | head -n 60";
            let (c, o, e) = run_shell_command(cmd_s, cwd);
            code = c;
            stdout = o;
            stderr = e;
        }
        "ifconfig" | "ipconfig" => {
            #[cfg(windows)]
            let cmd_s = "ipconfig /all";
            #[cfg(not(windows))]
            let cmd_s = "ip -brief addr && ip route";
            let (c, o, e) = run_shell_command(cmd_s, cwd);
            code = c;
            stdout = o;
            stderr = e;
        }
        "kill" => {
            if let Ok(pid) = arg.trim().parse::<u32>() {
                #[cfg(windows)]
                let cmd_s = format!("Stop-Process -Id {} -Force -ErrorAction Stop; Write-Output 'Terminated PID {}'", pid, pid);
                #[cfg(not(windows))]
                let cmd_s = format!("kill -9 {} && echo 'Terminated PID {}'", pid, pid);
                let (c, o, e) = run_shell_command(&cmd_s, cwd);
                code = c;
                stdout = o;
                stderr = e;
            } else {
                code = 1;
                stderr = "Usage: kill <pid>".to_string();
            }
        }
        "shell" | "run" => {
            if arg.is_empty() {
                code = 1;
                stderr = "Usage: run <command>".to_string();
            } else {
                let (c, o, e) = run_shell_command(&arg, cwd);
                code = c;
                stdout = o;
                stderr = e;
            }
        }
        _ => {
            let (c, o, e) = run_shell_command(&job.command, cwd);
            code = c;
            stdout = o;
            stderr = e;
        }
    }

    (
        JobResult {
            job_id: job.job_id.clone(),
            session_id: sess_id,
            agent_id: agent_id.to_string(),
            sensor_id: sensor_id.to_string(),
            stdout,
            stderr,
            exit_code: code,
            cwd: cwd.display().to_string(),
            duration_ms: t0.elapsed().as_millis() as u64,
            transport: "rust-native-rtr".to_string(),
        },
        should_restart,
    )
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut server = env::var("RASTRO_SERVER_URL").unwrap_or_else(|_| "https://127.0.0.1".to_string());
    let mut token = env::var("RASTRO_AGENT_TOKEN").unwrap_or_default();
    let mut sensor_id = env::var("RASTRO_SENSOR_ID").unwrap_or_default();
    let mut insecure = env::var("RASTRO_INSECURE").map(|v| v == "1" || v == "true").unwrap_or(true);
    let exposure_interval_sec: u64 = env::var("RASTRO_EXPOSURE_INTERVAL_SEC")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&v| v >= 300)
        .unwrap_or(21600);

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--server" if i + 1 < args.len() => {
                server = args[i + 1].clone();
                i += 1;
            }
            "--token" if i + 1 < args.len() => {
                token = args[i + 1].clone();
                i += 1;
            }
            "--sensor-id" if i + 1 < args.len() => {
                sensor_id = args[i + 1].clone();
                i += 1;
            }
            "--insecure" => insecure = true,
            _ => {}
        }
        i += 1;
    }

    if token.is_empty() {
        eprintln!("[rastro-agent] ERROR: RASTRO_AGENT_TOKEN / --token is required");
        std::process::exit(2);
    }

    let server = server.trim_end_matches('/').to_string();
    let hostname = detect_hostname();
    let host_ip = detect_primary_ip();
    let agent_id = format!(
        "rust-{}-{}",
        env::consts::OS,
        hostname.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect::<String>()
    );
    if sensor_id.is_empty() {
        sensor_id = agent_id.clone();
    }

    let http = build_http_agent(insecure);
    let mut cwd_map: HashMap<String, PathBuf> = HashMap::new();
    let mut backoff = 1u64;

    eprintln!(
        "[rastro-agent] RastroSOC Rust Unified Sensor v{} starting | server={} | agent_id={} | sensor_id={}",
        env!("CARGO_PKG_VERSION"), server, agent_id, sensor_id
    );

    // Initial register
    loop {
        let reg_body = json!({
            "agent_id": agent_id,
            "sensor_id": sensor_id,
            "hostname": hostname,
            "ip": host_ip,
            "os": detect_os_pretty(),
            "platform": env::consts::OS,
            "arch": env::consts::ARCH,
            "version": env!("CARGO_PKG_VERSION"),
            "rss_mb": read_rss_mb(),
            "capabilities": ["rtr-native", "shell", "hash", "ps", "netstat", "exposure-inventory", "cis-posture", "open-ports", "app-sbom", "pqc-cbom", "cwpp-containers", "self-update", "fim-watcher", "persistence-watch"]
        });
        match http
            .post(&format!("{}/rastro-api/agent/register", server))
            .set("X-Rastro-Agent-Token", &token)
            .send_json(reg_body)
        {
            Ok(resp) if resp.status() == 200 => {
                if let Ok(val) = resp.into_json::<Value>() {
                    if let Some(sid) = val.get("sensor_id").and_then(|x| x.as_str()) {
                        if !sid.is_empty() {
                            sensor_id = sid.to_string();
                        }
                    }
                }
                backoff = 1;
                break;
            }
            Ok(resp) => eprintln!("[rastro-agent] register HTTP {}, retrying...", resp.status()),
            Err(e) => eprintln!("[rastro-agent] register error: {}, retrying...", e),
        }
        thread::sleep(Duration::from_secs(backoff));
        backoff = (backoff * 2).min(15);
    }

    // Initial exposure collection on startup (non-blocking retry on next interval if API fails)
    let mut last_inv_hash = String::new();
    let (init_hash, init_payload) = build_exposure_payload(&agent_id, &sensor_id, &hostname, &host_ip);
    match send_exposure_report(&http, &server, &token, &init_payload) {
        Ok(v) => {
            last_inv_hash = init_hash;
            eprintln!("[rastro-agent] initial exposure inventory uploaded: {}", v);
        }
        Err(e) => eprintln!("[rastro-agent] initial exposure upload skipped/error: {}", e),
    }
    let mut last_exposure = Instant::now();
    let mut last_exposure_upload = Instant::now();

    // Baseline FIM & persistence snapshot (no boot noise)
    let mut fim_baseline = collect_fim_snapshot();
    let fim_interval_sec: u64 = env::var("RASTRO_FIM_INTERVAL_SEC")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&v| v >= 15)
        .unwrap_or(60);
    let mut last_fim = Instant::now();

    // Main poll loop
    let mut last_reg = Instant::now();
    loop {
        if last_reg.elapsed() >= Duration::from_secs(45) {
            let _ = http
                .post(&format!("{}/rastro-api/agent/register", server))
                .set("X-Rastro-Agent-Token", &token)
                .send_json(json!({
                    "agent_id": agent_id,
                    "sensor_id": sensor_id,
                    "hostname": hostname,
                    "ip": detect_primary_ip(),
                    "os": detect_os_pretty(),
                    "platform": env::consts::OS,
                    "arch": env::consts::ARCH,
                    "version": env!("CARGO_PKG_VERSION"),
                    "rss_mb": read_rss_mb(),
                    "capabilities": ["rtr-native", "shell", "hash", "ps", "netstat", "exposure-inventory", "cis-posture", "open-ports", "app-sbom", "pqc-cbom", "cwpp-containers", "self-update", "fim-watcher", "persistence-watch"],
                }));
            last_reg = Instant::now();
        }

        if last_fim.elapsed() >= Duration::from_secs(fim_interval_sec) {
            let cur_fim = collect_fim_snapshot();
            let evs = diff_fim_snapshots(&fim_baseline, &cur_fim);
            if !evs.is_empty() {
                send_agent_events(&http, &server, &token, &agent_id, &sensor_id, &hostname, &detect_primary_ip(), evs);
            }
            fim_baseline = cur_fim;
            last_fim = Instant::now();
        }

        if last_exposure.elapsed() >= Duration::from_secs(exposure_interval_sec) {
            let cur_ip = detect_primary_ip();
            let (new_hash, exp_payload) = build_exposure_payload(&agent_id, &sensor_id, &hostname, &cur_ip);
            if new_hash != last_inv_hash || last_exposure_upload.elapsed() >= Duration::from_secs(86400) {
                match send_exposure_report(&http, &server, &token, &exp_payload) {
                    Ok(_) => {
                        last_inv_hash = new_hash;
                        last_exposure_upload = Instant::now();
                    }
                    Err(e) => eprintln!("[rastro-agent] periodic exposure error: {}", e),
                }
            }
            last_exposure = Instant::now();
        }

        let poll_url = format!("{}/rastro-api/agent/poll?agent_id={}&timeout=18", server, agent_id);
        match http.get(&poll_url).set("X-Rastro-Agent-Token", &token).call() {
            Ok(resp) => {
                backoff = 1;
                if resp.status() == 200 {
                    if let Ok(job) = resp.into_json::<PollJob>() {
                        let (res, should_restart) = execute_native_rtr(&job, &mut cwd_map, &mut fim_baseline, &agent_id, &sensor_id, &http, &server, &token);
                        let _ = http
                            .post(&format!("{}/rastro-api/agent/result", server))
                            .set("X-Rastro-Agent-Token", &token)
                            .send_json(&res);
                        if should_restart {
                            thread::sleep(Duration::from_millis(300));
                            std::process::exit(0);
                        }
                    }
                }
            }
            Err(ureq::Error::Status(204, _)) => {
                backoff = 1;
            }
            Err(e) => {
                eprintln!("[rastro-agent] poll error: {}", e);
                thread::sleep(Duration::from_secs(backoff));
                backoff = (backoff * 2).min(15);
            }
        }
    }
}
