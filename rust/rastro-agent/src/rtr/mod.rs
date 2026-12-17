use crate::collectors::build_exposure_payload;
use crate::collectors::fim::{collect_fim_snapshot, diff_fim_snapshots};
use crate::config::{detect_hostname, detect_os_pretty, detect_primary_ip, read_rss_mb, wib_now};
use crate::transport::{send_agent_events, send_exposure_report};
use crate::updater::perform_self_update;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Deserialize)]
pub struct PollJob {
    pub job_id: String,
    pub session_id: Option<String>,
    pub command: String,
    pub cwd: Option<String>,
    #[allow(dead_code)]
    pub agent_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct JobResult {
    pub job_id: String,
    pub session_id: String,
    pub agent_id: String,
    pub sensor_id: String,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub cwd: String,
    pub duration_ms: u64,
    pub transport: String,
}

const ALLOWED_NATIVE_VERBS: [&str; 19] = [
    "ping",
    "fim_scan",
    "self_update",
    "exposure_scan",
    "pwd",
    "cd",
    "ls",
    "dir",
    "cat",
    "type",
    "hash",
    "env",
    "whoami",
    "sysinfo",
    "ps",
    "netstat",
    "ifconfig",
    "ipconfig",
    "kill",
];
const ALLOWED_SHELL_VERBS: [&str; 3] = ["shell", "run", "exec"];

pub fn is_verb_allowed(verb: &str) -> bool {
    let v = verb.trim().to_lowercase();
    ALLOWED_NATIVE_VERBS.contains(&v.as_str()) || ALLOWED_SHELL_VERBS.contains(&v.as_str())
}

pub fn trunc_64k(s: String) -> String {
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

pub fn run_shell_command(cmd_line: &str, cwd: &Path) -> (i32, String, String) {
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

pub fn resolve_path(arg: &str, cwd: &Path) -> PathBuf {
    let p = Path::new(arg);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

pub fn split_verb(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    if let Some(pos) = trimmed.find(char::is_whitespace) {
        (trimmed[..pos].to_lowercase(), trimmed[pos..].trim().to_string())
    } else {
        (trimmed.to_lowercase(), String::new())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn execute_native_rtr(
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

    if !is_verb_allowed(&verb) {
        return (
            JobResult {
                job_id: job.job_id.clone(),
                session_id: sess_id,
                agent_id: agent_id.to_string(),
                sensor_id: sensor_id.to_string(),
                stdout: String::new(),
                stderr: format!("BLOCKED_BY_ALLOWLIST: Command '{}' is not in the permitted agent RTR allowlist.", verb),
                exit_code: 126,
                cwd: cwd.display().to_string(),
                duration_ms: t0.elapsed().as_millis() as u64,
                transport: "rust-native-rtr".to_string(),
            },
            false,
        );
    }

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
                if pid == 0 {
                    code = 126;
                    stderr = "BLOCKED_BY_SANITIZER: Invalid PID 0".to_string();
                } else {
                    #[cfg(windows)]
                    let cmd_s = format!("Stop-Process -Id {} -Force -ErrorAction Stop; Write-Output 'Terminated PID {}'", pid, pid);
                    #[cfg(not(windows))]
                    let cmd_s = format!("kill -9 {} && echo 'Terminated PID {}'", pid, pid);
                    let (c, o, e) = run_shell_command(&cmd_s, cwd);
                    code = c;
                    stdout = o;
                    stderr = e;
                }
            } else {
                code = 1;
                stderr = "Usage: kill <pid>".to_string();
            }
        }
        "shell" | "run" | "exec" => {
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
            code = 126;
            stderr = format!(
                "BLOCKED_BY_ALLOWLIST: Command '{}' is not in the permitted agent RTR allowlist.",
                verb
            );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_allowlist_and_split_verb() {
        assert!(is_verb_allowed("ps"));
        assert!(is_verb_allowed("run"));
        assert!(!is_verb_allowed("evil_arbitrary_bin"));
        assert_eq!(split_verb("  PS  nginx "), ("ps".to_string(), "nginx".to_string()));
        assert_eq!(split_verb("ping"), ("ping".to_string(), "".to_string()));
    }

    #[test]
    fn test_resolve_path_and_trunc_64k() {
        let cwd = Path::new("/tmp/rastro");
        assert_eq!(resolve_path("foo.log", cwd), PathBuf::from("/tmp/rastro/foo.log"));
        assert_eq!(resolve_path("/etc/hosts", cwd), PathBuf::from("/etc/hosts"));

        let huge = "x".repeat(70000);
        let cut = trunc_64k(huge);
        assert!(cut.contains("truncated to 64 KB"));
        assert!(cut.len() < 66000);
    }
}
