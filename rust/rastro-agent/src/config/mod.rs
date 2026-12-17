use chrono::{FixedOffset, Utc};
#[cfg(target_os = "windows")]
use serde_json::Value;
use std::env;
use std::fs;
use std::net::UdpSocket;
use std::process::Command;

pub fn wib_now() -> String {
    let wib = FixedOffset::east_opt(7 * 3600).unwrap();
    Utc::now().with_timezone(&wib).format("%Y-%m-%d %H:%M:%S WIB").to_string()
}

pub fn detect_hostname() -> String {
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

pub fn detect_primary_ip() -> String {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("10.100.31.111:443").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                return addr.ip().to_string();
            }
        }
    }
    "127.0.0.1".to_string()
}

pub fn detect_os_meta() -> (String, String, String, String) {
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

pub fn detect_os_pretty() -> String {
    detect_os_meta().0
}

pub fn read_rss_mb() -> f64 {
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
