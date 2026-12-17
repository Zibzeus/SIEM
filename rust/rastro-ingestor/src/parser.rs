use chrono::{DateTime, FixedOffset, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertRow {
    pub ts: String,
    pub alert_id: String,
    pub rule_id: String,
    pub rule_level: u8,
    pub rule_description: String,
    pub rule_groups: Vec<String>,
    pub mitre_ids: Vec<String>,
    pub agent_id: String,
    pub agent_name: String,
    pub decoder_name: String,
    pub location: String,
    pub source: String,
    pub source_ip: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_mac: String,
    pub dst_mac: String,
    pub det_id: String,
    pub det_title: String,
    pub det_category: String,
    pub det_risk_score: u16,
    pub det_cef_severity: u8,
    pub det_url: String,
    pub det_description: String,
    pub full_log: String,
    pub raw_json: String,
    pub proc_name: String,
    pub proc_cmd: String,
    pub proc_parent: String,
    pub proc_user: String,
    pub proc_pid: String,
    pub ioa_id: String,
    pub ioa_name: String,
    pub kernel_syscall: String,
    pub kernel_ppid: String,
    pub kernel_uid: String,
    pub kernel_cwd: String,
    pub kernel_exe: String,
}

pub struct RegexBank {
    ipv4: Regex,
    mac: Regex,
    sudo_cmd: Regex,
    cef_kv: Regex,
    ioa_patterns: Vec<(&'static str, &'static str, &'static str, Regex)>,
}

impl RegexBank {
    pub fn new() -> Self {
        Self {
            ipv4: Regex::new(r"^\d{1,3}(?:\.\d{1,3}){3}$").unwrap(),
            mac: Regex::new(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$").unwrap(),
            sudo_cmd: Regex::new(r"COMMAND=([^\r\n]+)").unwrap(),
            cef_kv: Regex::new(r"(?:^|\s)(\w+)=").unwrap(),
            ioa_patterns: vec![
                ("IOA-001", "Encoded / Hidden PowerShell", "T1059.001", Regex::new(r"(?i)(?:-enc\b|-encodedcommand\b|-w\s+hidden\b|downloadstring|frombase64string|iex\s*\()").unwrap()),
                ("IOA-002", "Credential Dumping / LSASS / Shadow", "T1003.001", Regex::new(r"(?i)(?:mimikatz|sekurlsa|procdump.*lsass|comsvcs\.dll.*minidump|ntdsutil|/etc/shadow)").unwrap()),
                ("IOA-003", "Ransomware Shadow Copy Inhibit", "T1490", Regex::new(r"(?i)(?:vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete|bcdedit.*recoveryenabled.*no)").unwrap()),
                ("IOA-004", "LOLBin Proxy Execution", "T1218", Regex::new(r"(?i)(?:certutil.*-urlcache|mshta.*http|rundll32.*javascript|bitsadmin.*/transfer)").unwrap()),
                ("IOA-005", "Linux Reverse Shell / Pipe-to-Shell", "T1059.004", Regex::new(r"(?i)(?:bash\s+-i.*>/dev/tcp|nc\s+.*-e\s+/bin|pty\.spawn|(?:curl|wget).*\|.*(?:ba)?sh)").unwrap()),
                ("IOA-013", "Kernel Syscall Anomaly", "T1055", Regex::new(r"(?i)(?:ptrace|init_module|finit_module|delete_module|insmod\s+|modprobe\s+)").unwrap()),
            ],
        }
    }
}

fn val_str<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("")
}

fn val_u64(v: &Value, k: &str, default: u64) -> u64 {
    match v.get(k) {
        Some(Value::Number(n)) => n.as_u64().or_else(|| n.as_f64().map(|f| f.max(0.0) as u64)).unwrap_or(default),
        Some(Value::String(s)) => s.trim().parse::<f64>().map(|f| f.max(0.0) as u64).unwrap_or(default),
        _ => default,
    }
}

fn parse_ts_ch(ts_str: &str) -> String {
    let trimmed = ts_str.trim();
    if !trimmed.is_empty() {
        let mut norm = trimmed.to_string();
        if norm.ends_with('Z') {
            norm.pop();
            norm.push_str("+00:00");
        } else if norm.len() >= 5 {
            let bytes = norm.as_bytes();
            let n = bytes.len();
            if (bytes[n - 5] == b'+' || bytes[n - 5] == b'-') && bytes[n - 3] != b':' {
                let tail = norm[n - 2..].to_string();
                norm.truncate(n - 2);
                norm.push(':');
                norm.push_str(&tail);
            }
        }
        if let Ok(dt) = DateTime::<FixedOffset>::parse_from_rfc3339(&norm) {
            return dt.with_timezone(&Utc).format("%Y-%m-%d %H:%M:%S%.3f").to_string();
        }
    }
    Utc::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string()
}

fn syscall_name(raw: &str) -> &str {
    match raw {
        "59" | "221" => "execve",
        "322" => "execveat",
        "101" | "117" => "ptrace",
        "105" => "setuid",
        "106" => "setgid",
        "175" => "init_module",
        "313" => "finit_module",
        "176" => "delete_module",
        "2" => "open",
        "257" => "openat",
        "42" => "connect",
        "62" => "kill",
        "90" => "chmod",
        "92" => "chown",
        _ => raw,
    }
}

fn ioa_from_rule(rid: &str) -> (&'static str, &'static str) {
    match rid {
        "102001" => ("IOA-001", "Encoded / Hidden PowerShell"),
        "102002" => ("IOA-002", "Credential Dumping / LSASS / Shadow"),
        "102003" => ("IOA-003", "Ransomware Shadow Copy Inhibit"),
        "102004" => ("IOA-004", "LOLBin Proxy Execution"),
        "102005" => ("IOA-005", "Linux Reverse Shell / Pipe-to-Shell"),
        "102006" => ("IOA-006", "Web Server or Office Shell Spawn"),
        "102007" => ("IOA-007", "AD / Privilege Discovery"),
        "102008" => ("IOA-008", "Persistence Creation"),
        "102009" => ("IOA-009", "Defense Evasion / Log Clear"),
        "102010" => ("IOA-010", "Lateral Movement / Proxy Tooling"),
        "102014" => ("IOA-013", "Kernel Syscall Anomaly (ptrace/module/priv)"),
        _ => ("", ""),
    }
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(arr)) => arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => vec![],
    }
}

fn trunc(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) && end > 0 {
        end -= 1;
    }
    s[..end].to_string()
}

pub fn normalize_alert_line(line: &str, re: &RegexBank) -> Option<AlertRow> {
    let obj: Value = serde_json::from_str(line).ok()?;
    let rule = obj.get("rule").unwrap_or(&Value::Null);
    let agent = obj.get("agent").unwrap_or(&Value::Null);
    let decoder = obj.get("decoder").unwrap_or(&Value::Null);
    let data = obj.get("data").unwrap_or(&Value::Null);
    let det = data.get("detection").unwrap_or(&Value::Null);
    let rec = data.get("record").unwrap_or(&Value::Null);
    let ctx = data.get("context").unwrap_or(&Value::Null);

    let groups = str_list(rule.get("groups"));
    let mitre_ids = str_list(rule.get("mitre").and_then(|m| m.get("id")));
    let decoder_name = val_str(decoder, "name").to_string();

    let source = if groups.iter().any(|g| g == "extrahop") || decoder_name.starts_with("eh-") {
        "ndr"
    } else if groups.iter().any(|g| g == "ods_cef") || decoder_name.starts_with("ods-") {
        "syslog"
    } else {
        "endpoint"
    }
    .to_string();

    let location = val_str(&obj, "location").to_string();
    let agent_ip = val_str(agent, "ip");
    let source_ip = if re.ipv4.is_match(&location) {
        location.clone()
    } else if re.ipv4.is_match(agent_ip) {
        agent_ip.to_string()
    } else {
        "10.100.31.111".to_string()
    };

    let client_sender = rec.get("client").and_then(|c| c.get("senderAddr")).and_then(|x| x.as_str()).unwrap_or("");
    let server_sender = rec.get("server").and_then(|s| s.get("senderAddr")).and_then(|x| x.as_str()).unwrap_or("");

    let mut src_ip = [
        val_str(det, "src_ip"),
        val_str(data, "srcip"),
        val_str(rec, "clientAddr"),
        val_str(ctx, "client_ip"),
        client_sender,
    ]
    .iter()
    .copied()
    .find(|s| !s.is_empty())
    .unwrap_or("")
    .to_string();

    let mut dst_ip = [
        val_str(det, "dst_ip"),
        val_str(data, "dstip"),
        val_str(rec, "serverAddr"),
        val_str(ctx, "server_ip"),
        server_sender,
    ]
    .iter()
    .copied()
    .find(|s| !s.is_empty())
    .unwrap_or("")
    .to_string();

    let mut src_mac = val_str(det, "src_mac").to_string();
    let mut dst_mac = val_str(det, "dst_mac").to_string();

    if re.mac.is_match(&src_ip) {
        if src_mac.is_empty() {
            src_mac = src_ip.clone();
        }
        src_ip.clear();
    }
    if re.mac.is_match(&dst_ip) {
        if dst_mac.is_empty() {
            dst_mac = dst_ip.clone();
        }
        dst_ip.clear();
    }

    let full_log_str = val_str(&obj, "full_log").to_string();
    let mut proc_name = String::new();
    let mut proc_cmd = String::new();
    let mut proc_parent = String::new();
    let mut proc_user = String::new();
    let mut proc_pid = String::new();
    let mut kernel_syscall = String::new();
    let mut kernel_ppid = String::new();
    let mut kernel_uid = String::new();
    let mut kernel_cwd = String::new();
    let mut kernel_exe = String::new();

    if let Some(win) = data.get("win") {
        if let Some(ed) = win.get("eventdata").and_then(|x| x.as_object()) {
            let img = ed.get("image").or_else(|| ed.get("newProcessName")).and_then(|x| x.as_str()).unwrap_or("");
            if !img.is_empty() {
                proc_name = img.rsplit('\\').next().unwrap_or(img).to_string();
            } else if ed.get("scriptBlockText").is_some() {
                proc_name = "powershell.exe".to_string();
            }
            let cmd_raw = ed.get("commandLine").or_else(|| ed.get("scriptBlockText")).and_then(|x| x.as_str()).unwrap_or("");
            proc_cmd = trunc(cmd_raw, 2000);
            proc_parent = ed.get("parentImage").or_else(|| ed.get("parentProcessName")).and_then(|x| x.as_str()).unwrap_or("").to_string();
            proc_user = ed.get("user").or_else(|| ed.get("subjectUserName")).and_then(|x| x.as_str()).unwrap_or("").to_string();
            proc_pid = ed.get("processId").or_else(|| ed.get("newProcessId")).and_then(|x| x.as_str()).unwrap_or("").to_string();
            let eid = win.get("system").and_then(|s| s.get("eventID")).and_then(|x| x.as_str()).unwrap_or("");
            if location.to_lowercase().contains("sysmon") || groups.iter().any(|g| g == "windows_sysmon") {
                kernel_syscall = if eid.is_empty() { "Sysmon".to_string() } else { format!("Sysmon-EID{}", eid) };
            } else if !eid.is_empty() {
                kernel_syscall = format!("Win-EID{}", eid);
            }
            kernel_ppid = ed.get("parentProcessId").and_then(|x| x.as_str()).unwrap_or("").to_string();
            kernel_uid = ed.get("user").or_else(|| ed.get("subjectUserSid")).or_else(|| ed.get("subjectUserName")).and_then(|x| x.as_str()).unwrap_or("").to_string();
            kernel_cwd = ed.get("currentDirectory").and_then(|x| x.as_str()).unwrap_or("").to_string();
            kernel_exe = img.to_string();
        }
    }

    if let Some(aud) = data.get("audit").and_then(|x| x.as_object()) {
        let exe = aud.get("exe").or_else(|| aud.get("comm")).and_then(|x| x.as_str()).unwrap_or("");
        if !exe.is_empty() && proc_name.is_empty() {
            proc_name = exe.rsplit('/').next().unwrap_or(exe).to_string();
        }
        if proc_cmd.is_empty() {
            if let Some(ex) = aud.get("execve").and_then(|x| x.as_object()) {
                let mut pairs: Vec<(usize, String)> = ex
                    .iter()
                    .filter_map(|(k, v)| {
                        if let Some(rest) = k.strip_prefix('a') {
                            if let Ok(idx) = rest.parse::<usize>() {
                                return Some((idx, v.as_str().map(|s| s.to_string()).unwrap_or_else(|| v.to_string())));
                            }
                        }
                        None
                    })
                    .collect();
                pairs.sort_by_key(|p| p.0);
                let joined = pairs.into_iter().map(|p| p.1).collect::<Vec<_>>().join(" ");
                proc_cmd = trunc(&joined, 2000);
            } else if let Some(cmd) = aud.get("command").and_then(|x| x.as_str()) {
                proc_cmd = trunc(cmd, 2000);
            } else if let Some(fname) = aud.get("file").and_then(|f| f.get("name")).and_then(|x| x.as_str()) {
                proc_cmd = trunc(&format!("{} -> {}", if exe.is_empty() { "audit" } else { exe }, fname), 2000);
            }
        }
        if proc_user.is_empty() {
            proc_user = aud.get("auid").or_else(|| aud.get("uid")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        }
        if proc_pid.is_empty() {
            proc_pid = aud.get("pid").and_then(|x| x.as_str()).unwrap_or("").to_string();
        }
        if proc_parent.is_empty() {
            proc_parent = aud.get("ppid").and_then(|x| x.as_str()).unwrap_or("").to_string();
        }
        if kernel_syscall.is_empty() {
            let raw_sc = aud.get("syscall").and_then(|x| x.as_str()).unwrap_or("");
            kernel_syscall = if !raw_sc.is_empty() {
                syscall_name(raw_sc).to_string()
            } else if aud.get("execve").is_some() {
                "execve".to_string()
            } else {
                String::new()
            };
        }
        if kernel_ppid.is_empty() {
            kernel_ppid = aud.get("ppid").and_then(|x| x.as_str()).unwrap_or("").to_string();
        }
        if kernel_uid.is_empty() {
            kernel_uid = aud.get("uid").or_else(|| aud.get("euid")).or_else(|| aud.get("auid")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        }
        if kernel_cwd.is_empty() {
            let dir_name = aud.get("directory").and_then(|d| d.get("name")).and_then(|x| x.as_str()).unwrap_or("");
            kernel_cwd = aud.get("cwd").and_then(|x| x.as_str()).unwrap_or(dir_name).to_string();
        }
        if kernel_exe.is_empty() {
            kernel_exe = aud.get("exe").or_else(|| aud.get("command")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        }
    }

    if proc_cmd.is_empty() && !full_log_str.is_empty() {
        if let Some(caps) = re.sudo_cmd.captures(&full_log_str) {
            let cmd = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            proc_cmd = trunc(cmd, 2000);
            let first = proc_cmd.split_whitespace().next().unwrap_or("");
            if proc_name.is_empty() && !first.is_empty() {
                proc_name = first.rsplit('/').next().unwrap_or(first).to_string();
            }
            if proc_user.is_empty() {
                let u = val_str(data, "srcuser");
                proc_user = if u.is_empty() { val_str(data, "dstuser") } else { u }.to_string();
            }
            if kernel_syscall.is_empty() {
                kernel_syscall = "sudo/exec".to_string();
            }
            if kernel_exe.is_empty() && !first.is_empty() {
                kernel_exe = first.to_string();
            }
            if kernel_uid.is_empty() {
                let u = val_str(data, "dstuser");
                kernel_uid = if u.is_empty() { val_str(data, "srcuser") } else { u }.to_string();
            }
        }
    }

    if proc_cmd.is_empty() {
        let dcmd = val_str(data, "command");
        if !dcmd.is_empty() {
            proc_cmd = trunc(dcmd, 2000);
            if proc_name.is_empty() {
                if let Some(first) = proc_cmd.split_whitespace().next() {
                    proc_name = first.rsplit('/').next().unwrap_or(first).to_string();
                }
            }
            if kernel_syscall.is_empty() {
                kernel_syscall = "exec".to_string();
            }
        }
    }

    let rid_str = val_str(rule, "id").to_string();
    let (ioa_id, ioa_name) = ioa_from_rule(&rid_str);
    let ts_raw = val_str(&obj, "timestamp");
    let ts_raw = if ts_raw.is_empty() { val_str(&obj, "@timestamp") } else { ts_raw };

    let det_title = {
        let t = val_str(det, "title");
        if t.is_empty() { val_str(data, "cef_name") } else { t }
    }
    .to_string();
    let det_desc = {
        let d = val_str(det, "description");
        if d.is_empty() { val_str(data, "cef_msg") } else { d }
    }
    .to_string();
    let cef_sev = val_u64(det, "cef_severity", val_u64(data, "cef_severity", 0)).min(255) as u8;

    Some(AlertRow {
        ts: parse_ts_ch(ts_raw),
        alert_id: val_str(&obj, "id").to_string(),
        rule_id: rid_str,
        rule_level: val_u64(rule, "level", 0).min(255) as u8,
        rule_description: val_str(rule, "description").to_string(),
        rule_groups: groups,
        mitre_ids,
        agent_id: val_str(agent, "id").to_string(),
        agent_name: val_str(agent, "name").to_string(),
        decoder_name,
        location,
        source,
        source_ip,
        src_ip,
        dst_ip,
        src_mac,
        dst_mac,
        det_id: val_str(det, "id").to_string(),
        det_title,
        det_category: val_str(det, "category").to_string(),
        det_risk_score: val_u64(det, "risk_score", 0).min(65535) as u16,
        det_cef_severity: cef_sev,
        det_url: val_str(det, "url").to_string(),
        det_description: det_desc,
        full_log: full_log_str,
        raw_json: line.trim_end_matches(&['\r', '\n'][..]).to_string(),
        proc_name,
        proc_cmd,
        proc_parent,
        proc_user,
        proc_pid,
        ioa_id: ioa_id.to_string(),
        ioa_name: ioa_name.to_string(),
        kernel_syscall,
        kernel_ppid,
        kernel_uid,
        kernel_cwd,
        kernel_exe,
    })
}

pub fn parse_direct_syslog_line(raw: &str, peer_ip: &str, re: &RegexBank) -> Option<AlertRow> {
    let line = raw.trim();
    if line.is_empty() {
        return None;
    }
    let now_ts = Utc::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string();
    let alert_id = format!("rastro-sys-{}", Utc::now().timestamp_nanos_opt().unwrap_or(0));

    let mut source = "syslog".to_string();
    let mut rule_id = "103000".to_string();
    let mut rule_level: u8 = 5;
    let mut det_title = trunc(line, 180);
    let mut det_category = "direct_syslog".to_string();
    let mut det_cef_severity: u8 = 5;
    let mut src_ip = String::new();
    let mut dst_ip = String::new();
    let mut mitre_ids: Vec<String> = Vec::new();
    let mut ioa_id = String::new();
    let mut ioa_name = String::new();
    let mut groups = vec!["rastro_direct_syslog".to_string()];

    if let Some(idx) = line.find("CEF:0|") {
        let cef = &line[idx..];
        let parts: Vec<&str> = cef.splitn(8, '|').collect();
        if parts.len() >= 7 {
            let vendor = parts[1];
            let product = parts[2];
            let sig_id = parts[4];
            let name = parts[5];
            let sev_raw = parts[6].trim().parse::<u16>().unwrap_or(5);
            let ext = parts.get(7).copied().unwrap_or("");
            det_title = name.to_string();
            det_category = format!("{}/{}", vendor, product);
            det_cef_severity = sev_raw.min(255) as u8;
            rule_level = (sev_raw.max(3)).min(15) as u8;
            rule_id = if sig_id.is_empty() { "103001".to_string() } else { trunc(sig_id, 32) };
            if vendor.to_lowercase().contains("extrahop") {
                source = "ndr".to_string();
                groups.push("extrahop".to_string());
            } else {
                groups.push("direct_cef".to_string());
            }
            let matches: Vec<_> = re.cef_kv.captures_iter(ext).collect();
            for i in 0..matches.len() {
                let m_full = matches[i].get(0).unwrap();
                let k = matches[i].get(1).map(|m| m.as_str()).unwrap_or("");
                let val_start = m_full.end();
                let val_end = if i + 1 < matches.len() {
                    matches[i + 1].get(0).unwrap().start()
                } else {
                    ext.len()
                };
                let v = ext[val_start..val_end].trim();
                match k {
                    "src" | "sourceAddress" => src_ip = v.to_string(),
                    "dst" | "destinationAddress" => dst_ip = v.to_string(),
                    "cs1" | "mitre" if v.starts_with('T') => mitre_ids.push(v.to_string()),
                    _ => {}
                }
            }
        }
    }

    for (iid, iname, mid, pat) in &re.ioa_patterns {
        if pat.is_match(line) {
            ioa_id = (*iid).to_string();
            ioa_name = (*iname).to_string();
            mitre_ids.push((*mid).to_string());
            rule_level = rule_level.max(10);
            break;
        }
    }

    let raw_obj = serde_json::json!({
        "ingest": "rastro-ingestor-direct",
        "peer_ip": peer_ip,
        "line": line
    })
    .to_string();

    Some(AlertRow {
        ts: now_ts,
        alert_id,
        rule_id,
        rule_level,
        rule_description: det_title.clone(),
        rule_groups: groups,
        mitre_ids,
        agent_id: "syslog-direct".to_string(),
        agent_name: peer_ip.to_string(),
        decoder_name: "rastro-rust-syslog".to_string(),
        location: peer_ip.to_string(),
        source,
        source_ip: peer_ip.to_string(),
        src_ip,
        dst_ip,
        src_mac: String::new(),
        dst_mac: String::new(),
        det_id: String::new(),
        det_title,
        det_category,
        det_risk_score: (rule_level as u16) * 8,
        det_cef_severity,
        det_url: String::new(),
        det_description: trunc(line, 512),
        full_log: line.to_string(),
        raw_json: raw_obj,
        proc_name: String::new(),
        proc_cmd: String::new(),
        proc_parent: String::new(),
        proc_user: String::new(),
        proc_pid: String::new(),
        ioa_id,
        ioa_name,
        kernel_syscall: String::new(),
        kernel_ppid: String::new(),
        kernel_uid: String::new(),
        kernel_cwd: String::new(),
        kernel_exe: String::new(),
    })
}

pub fn parse_telemetry_message(payload: &[u8], re: &RegexBank) -> Result<Vec<AlertRow>, String> {
    let txt = std::str::from_utf8(payload).map_err(|e| format!("Invalid UTF-8 payload: {}", e))?;
    let trimmed = txt.trim();
    if trimmed.is_empty() {
        return Err("Empty telemetry payload".to_string());
    }

    if trimmed.starts_with('[') {
        let rows: Vec<AlertRow> = serde_json::from_str(trimmed)
            .map_err(|e| format!("Invalid AlertRow JSON array: {}", e))?;
        if rows.is_empty() {
            return Err("Empty AlertRow array".to_string());
        }
        return Ok(rows);
    }

    if trimmed.starts_with('{') {
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("Malformed JSON payload: {}", e))?;

        if let Some(raw_sys) = val.get("raw_syslog").and_then(|x| x.as_str()) {
            let pip = val.get("peer_ip").and_then(|x| x.as_str()).unwrap_or("127.0.0.1");
            return parse_direct_syslog_line(raw_sys, pip, re)
                .map(|r| vec![r])
                .ok_or_else(|| "Unparseable wrapped syslog".to_string());
        }

        if val.get("rule").is_none() && val.get("ts").is_some() && val.get("alert_id").is_some() {
            let row: AlertRow = serde_json::from_value(val)
                .map_err(|e| format!("Invalid pre-normalized AlertRow: {}", e))?;
            if row.alert_id.is_empty() || row.ts.is_empty() {
                return Err("Pre-normalized AlertRow missing alert_id or ts".to_string());
            }
            return Ok(vec![row]);
        }

        if val.get("rule").is_some() && val.get("id").is_some() {
            return normalize_alert_line(trimmed, re)
                .map(|r| vec![r])
                .ok_or_else(|| "Failed to normalize Wazuh alert JSON".to_string());
        }

        return Err("Unrecognized telemetry JSON schema".to_string());
    }

    if trimmed.contains("CEF:0|") || trimmed.starts_with('<') {
        return parse_direct_syslog_line(trimmed, "127.0.0.1", re)
            .map(|r| vec![r])
            .ok_or_else(|| "Failed to parse syslog line".to_string());
    }

    Err("Unrecognized non-JSON non-CEF telemetry payload".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_telemetry_variants_and_poison_pill() {
        let re = RegexBank::new();

        let norm_json = r#"{"ts":"2026-12-17 02:00:00.000","alert_id":"test-1","rule_id":"100","rule_level":8,"source":"ndr","src_ip":"10.0.0.5"}"#;
        let r1 = parse_telemetry_message(norm_json.as_bytes(), &re).expect("normalized");
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].alert_id, "test-1");
        assert_eq!(r1[0].rule_level, 8);

        let cef = "CEF:0|ExtraHop|Reveal(x)|9.0|EH-1|Suspicious SMB Scan|8|src=10.100.31.50 dst=10.100.31.111";
        let r2 = parse_telemetry_message(cef.as_bytes(), &re).expect("cef");
        assert_eq!(r2[0].source, "ndr");
        assert_eq!(r2[0].src_ip, "10.100.31.50");

        assert!(parse_telemetry_message(b"{not-valid-json", &re).is_err());
        assert!(parse_telemetry_message(br#"{"unrelated":true}"#, &re).is_err());
        assert!(parse_telemetry_message(b"garbled non cef random text", &re).is_err());
    }
}
