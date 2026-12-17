use serde_json::{json, Value};
use std::process::Command;

pub fn collect_packages() -> Vec<Value> {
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
