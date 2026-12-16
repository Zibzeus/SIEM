use chrono::{FixedOffset, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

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

fn detect_os_pretty() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = fs::read_to_string("/etc/os-release") {
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                    return rest.trim_matches('"').to_string();
                }
            }
        }
        return "Linux".to_string();
    }
    #[cfg(target_os = "windows")]
    {
        return "Microsoft Windows".to_string();
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        return env::consts::OS.to_string();
    }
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

fn execute_native_rtr(job: &PollJob, cwd_map: &mut HashMap<String, PathBuf>, agent_id: &str, sensor_id: &str) -> JobResult {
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
                "ts_wib": wib_now(),
            })
            .to_string();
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
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut server = env::var("RASTRO_SERVER_URL").unwrap_or_else(|_| "https://127.0.0.1".to_string());
    let mut token = env::var("RASTRO_AGENT_TOKEN").unwrap_or_default();
    let mut sensor_id = env::var("RASTRO_SENSOR_ID").unwrap_or_default();
    let mut insecure = env::var("RASTRO_INSECURE").map(|v| v == "1" || v == "true").unwrap_or(true);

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

    eprintln!("[rastro-agent] RastroSOC Rust Native Agent v{} starting | server={} | agent_id={} | sensor_id={}", env!("CARGO_PKG_VERSION"), server, agent_id, sensor_id);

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
            "capabilities": ["rtr-native", "shell", "hash", "ps", "netstat"]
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
                }));
            last_reg = Instant::now();
        }

        let poll_url = format!("{}/rastro-api/agent/poll?agent_id={}&timeout=18", server, agent_id);
        match http.get(&poll_url).set("X-Rastro-Agent-Token", &token).call() {
            Ok(resp) => {
                backoff = 1;
                if resp.status() == 200 {
                    if let Ok(job) = resp.into_json::<PollJob>() {
                        let res = execute_native_rtr(&job, &mut cwd_map, &agent_id, &sensor_id);
                        let _ = http
                            .post(&format!("{}/rastro-api/agent/result", server))
                            .set("X-Rastro-Agent-Token", &token)
                            .send_json(&res);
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
