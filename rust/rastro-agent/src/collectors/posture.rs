use serde_json::{json, Value};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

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

pub fn collect_posture_checks() -> Vec<Value> {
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
