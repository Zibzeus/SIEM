mod collectors;
mod config;
mod rtr;
mod transport;
mod updater;

use collectors::build_exposure_payload;
use collectors::fim::{collect_fim_snapshot, diff_fim_snapshots};
use config::{detect_hostname, detect_os_pretty, detect_primary_ip, read_rss_mb};
use rtr::{execute_native_rtr, PollJob};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::env;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};
use transport::{build_http_agent, send_agent_events, send_exposure_report};

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut server = env::var("RASTRO_SERVER_URL").unwrap_or_else(|_| "https://127.0.0.1".to_string());
    let mut token = env::var("RASTRO_AGENT_TOKEN").unwrap_or_default();
    let mut sensor_id = env::var("RASTRO_SENSOR_ID").unwrap_or_default();
    let mut insecure = env::var("RASTRO_INSECURE")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(true);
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
        hostname
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
            .collect::<String>()
    );
    if sensor_id.is_empty() {
        sensor_id = agent_id.clone();
    }

    let http = build_http_agent(insecure);
    let mut cwd_map: HashMap<String, PathBuf> = HashMap::new();
    let mut backoff = 1u64;

    eprintln!(
        "[rastro-agent] RastroSOC Rust Unified Sensor v{} starting | server={} | agent_id={} | sensor_id={}",
        env!("CARGO_PKG_VERSION"),
        server,
        agent_id,
        sensor_id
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

    let mut fim_baseline = collect_fim_snapshot();
    let fim_interval_sec: u64 = env::var("RASTRO_FIM_INTERVAL_SEC")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&v| v >= 15)
        .unwrap_or(60);
    let mut last_fim = Instant::now();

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
                send_agent_events(
                    &http,
                    &server,
                    &token,
                    &agent_id,
                    &sensor_id,
                    &hostname,
                    &detect_primary_ip(),
                    evs,
                );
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
                        let (res, should_restart) = execute_native_rtr(
                            &job,
                            &mut cwd_map,
                            &mut fim_baseline,
                            &agent_id,
                            &sensor_id,
                            &http,
                            &server,
                            &token,
                        );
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
