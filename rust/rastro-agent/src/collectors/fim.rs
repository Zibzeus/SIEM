use crate::config::wib_now;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;

pub fn sha256_file_hex(p: &Path) -> Option<String> {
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

pub fn collect_fim_snapshot() -> HashMap<String, String> {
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

pub fn diff_fim_snapshots(prev: &HashMap<String, String>, cur: &HashMap<String, String>) -> Vec<Value> {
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
