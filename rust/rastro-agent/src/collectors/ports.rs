use serde_json::{json, Value};
use std::process::Command;

pub fn collect_open_ports() -> Vec<Value> {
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
