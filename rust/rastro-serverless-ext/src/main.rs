use chrono::{FixedOffset, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
            SignatureScheme::ED25519,
        ]
    }
}

fn wib_now() -> String {
    let wib = FixedOffset::east_opt(7 * 3600).unwrap();
    Utc::now().with_timezone(&wib).format("%Y-%m-%d %H:%M:%S WIB").to_string()
}

#[allow(deprecated)]
fn build_http_agent(insecure: bool) -> ureq::Agent {
    let mut builder = ureq::AgentBuilder::new().timeout(Duration::from_secs(12));
    if insecure {
        let cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth();
        builder = builder.tls_config(Arc::new(cfg));
    }
    builder.build()
}

fn detect_function_meta() -> (String, String) {
    if let Ok(fn_name) = env::var("AWS_LAMBDA_FUNCTION_NAME") {
        return (fn_name, "aws_lambda".to_string());
    }
    if let Ok(svc) = env::var("K_SERVICE") {
        return (svc, "gcp_cloudrun".to_string());
    }
    if let Ok(fn_name) = env::var("RASTRO_FUNCTION_NAME") {
        let prov = env::var("RASTRO_PROVIDER").unwrap_or_else(|_| "cloud_run".to_string());
        return (fn_name, prov);
    }
    let host = env::var("HOSTNAME").unwrap_or_else(|_| "serverless-workload".to_string());
    let prov = env::var("RASTRO_PROVIDER").unwrap_or_else(|_| "cloud_run".to_string());
    (host, prov)
}

fn scan_tmp_executables(seen_tmp: &mut HashSet<String>) -> Vec<Value> {
    let mut events = Vec::new();
    let (fn_name, _prov) = detect_function_meta();
    let dir = env::var("RASTRO_TMP_DIR").unwrap_or_else(|_| "/tmp".to_string());
    if let Ok(entries) = fs::read_dir(&dir) {
        for ent in entries.flatten().take(128) {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let ps = p.display().to_string();
            if seen_tmp.contains(&ps) {
                continue;
            }
            let name_l = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_lowercase();
            let mut is_suspicious = name_l.ends_with(".sh")
                || name_l.ends_with(".elf")
                || name_l.ends_with(".py")
                || name_l.contains("xmrig")
                || name_l.contains("payload");
            #[cfg(unix)]
            if !is_suspicious {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(md) = ent.metadata() {
                    if md.permissions().mode() & 0o111 != 0 {
                        is_suspicious = true;
                    }
                }
            }
            if is_suspicious {
                seen_tmp.insert(ps.clone());
                events.push(json!({
                    "function_name": fn_name,
                    "action": "tmp_executable_drop",
                    "message": format!("/tmp/ executable or script detected: {}", ps),
                    "actor": "rastro-serverless-ext",
                    "status_code": 200,
                    "ts_wib": wib_now(),
                }));
            }
        }
    }
    events
}

fn post_events(http: &ureq::Agent, server: &str, token: &str, provider: &str, events: &[Value]) {
    if events.is_empty() {
        return;
    }
    let url = format!(
        "{}/rastro-api/ingest/serverless?provider={}",
        server.trim_end_matches('/'),
        provider
    );
    match http
        .post(&url)
        .set("X-Rastro-Ingest-Token", token)
        .send_json(json!({ "events": events }))
    {
        Ok(resp) => {
            if resp.status() >= 300 {
                eprintln!("[rastro-serverless-ext] ingest HTTP {}", resp.status());
            }
        }
        Err(e) => eprintln!("[rastro-serverless-ext] forward error: {}", e),
    }
}

fn start_lambda_telemetry_listener(port: u16, fn_name: String, queue: Arc<Mutex<Vec<Value>>>) {
    let bind_addr = format!("127.0.0.1:{}", port);
    let listener = match TcpListener::bind(&bind_addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[rastro-serverless-ext] telemetry bind {} failed: {}", bind_addr, e);
            return;
        }
    };
    eprintln!("[rastro-serverless-ext] Telemetry API listener on http://{}/telemetry", bind_addr);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let mut content_len: usize = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let tr = line.trim();
                if tr.is_empty() {
                    break;
                }
                if let Some((k, v)) = tr.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
            }
            let mut body_buf = vec![0u8; content_len.min(512 * 1024)];
            if content_len > 0 && reader.read_exact(&mut body_buf).is_ok() {
                if let Ok(val) = serde_json::from_slice::<Value>(&body_buf) {
                    let recs = val.as_array().cloned().unwrap_or_else(|| vec![val]);
                    if let Ok(mut q) = queue.lock() {
                        for r in recs {
                            let rtype = r.get("type").and_then(|x| x.as_str()).unwrap_or("function");
                            let msg = r.get("record").map(|x| x.to_string()).unwrap_or_else(|| r.to_string());
                            q.push(json!({
                                "function_name": fn_name,
                                "action": rtype,
                                "message": msg.chars().take(600).collect::<String>(),
                                "actor": "lambda-telemetry-api",
                                "status_code": 200,
                                "ts_wib": wib_now(),
                            }));
                        }
                    }
                }
            }
            let mut sock = reader.into_inner();
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
            let _ = sock.flush();
        }
    });
}

fn run_lambda_extension(http: &ureq::Agent, server: &str, token: &str, runtime_api: &str) {
    let (fn_name, _prov) = detect_function_meta();
    let ext_port: u16 = env::var("RASTRO_EXT_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4243);
    let queue: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    start_lambda_telemetry_listener(ext_port, fn_name.clone(), Arc::clone(&queue));

    let reg_url = format!("http://{}/2020-01-01/extension/register", runtime_api);
    let reg_resp = match ureq::post(&reg_url)
        .set("Lambda-Extension-Name", "rastro-serverless-ext")
        .send_json(json!({ "events": ["INVOKE", "SHUTDOWN"] }))
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[rastro-serverless-ext] Lambda register failed: {}", e);
            return;
        }
    };
    let ext_id = reg_resp
        .header("Lambda-Extension-Identifier")
        .unwrap_or("")
        .to_string();
    if ext_id.is_empty() {
        eprintln!("[rastro-serverless-ext] Missing Lambda-Extension-Identifier");
        return;
    }

    // Subscribe to AWS Lambda Telemetry API
    let tel_url = format!("http://{}/2022-07-01/telemetry", runtime_api);
    let _ = ureq::put(&tel_url)
        .set("Lambda-Extension-Identifier", &ext_id)
        .send_json(json!({
            "schemaVersion": "2022-12-13",
            "types": ["platform", "function", "extension"],
            "buffering": { "maxItems": 250, "maxBytes": 262144, "timeoutMs": 500 },
            "destination": { "protocol": "HTTP", "URI": format!("http://127.0.0.1:{}/telemetry", ext_port) }
        }));

    let mut seen_tmp: HashSet<String> = HashSet::new();
    let next_url = format!("http://{}/2020-01-01/extension/event/next", runtime_api);
    loop {
        let ev_res = ureq::get(&next_url)
            .set("Lambda-Extension-Identifier", &ext_id)
            .call();
        match ev_res {
            Ok(resp) => {
                let ev: Value = resp.into_json().unwrap_or_else(|_| json!({}));
                let etype = ev.get("eventType").and_then(|x| x.as_str()).unwrap_or("");
                let mut batch = scan_tmp_executables(&mut seen_tmp);
                if let Ok(mut q) = queue.lock() {
                    batch.append(&mut *q);
                }
                if !batch.is_empty() {
                    post_events(http, server, token, "aws_lambda", &batch);
                }
                if etype == "SHUTDOWN" {
                    break;
                }
            }
            Err(e) => {
                eprintln!("[rastro-serverless-ext] event/next error: {}", e);
                thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

fn run_sidecar(http: &ureq::Agent, server: &str, token: &str, test_once: bool) {
    let (fn_name, provider) = detect_function_meta();
    let watch_log = env::var("RASTRO_WATCH_LOG").ok();
    let mut seen_tmp: HashSet<String> = HashSet::new();
    let mut log_offset: u64 = 0;

    if test_once {
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let mut events = vec![json!({
            "function_name": fn_name,
            "action": "UpdateFunctionConfiguration",
            "message": format!("rastro-serverless-ext v{} CWPP sidecar self-test (ts={})", env!("CARGO_PKG_VERSION"), ts),
            "actor": "rastro-serverless-ext",
            "status_code": 200,
            "ts_wib": wib_now(),
        })];
        events.extend(scan_tmp_executables(&mut seen_tmp));
        post_events(http, server, token, &provider, &events);
        println!(
            "[rastro-serverless-ext] --test-once sent {} event(s) for provider={} to {}",
            events.len(),
            provider,
            server
        );
        return;
    }

    loop {
        let mut batch = scan_tmp_executables(&mut seen_tmp);
        if let Some(ref lp) = watch_log {
            if Path::new(lp).exists() {
                if let Ok(mut f) = fs::File::open(lp) {
                    use std::io::{Seek, SeekFrom};
                    if let Ok(md) = f.metadata() {
                        if md.len() < log_offset {
                            log_offset = 0;
                        }
                        let _ = f.seek(SeekFrom::Start(log_offset));
                        let mut chunk = String::new();
                        if f.read_to_string(&mut chunk).is_ok() && !chunk.is_empty() {
                            log_offset += chunk.len() as u64;
                            for line in chunk.lines().take(50) {
                                let t = line.trim();
                                if !t.is_empty() {
                                    batch.push(json!({
                                        "function_name": fn_name,
                                        "action": "runtime_log",
                                        "message": t.chars().take(600).collect::<String>(),
                                        "actor": "rastro-sidecar",
                                        "status_code": 200,
                                        "ts_wib": wib_now(),
                                    }));
                                }
                            }
                        }
                    }
                }
            }
        }
        if !batch.is_empty() {
            post_events(http, server, token, &provider, &batch);
        }
        thread::sleep(Duration::from_secs(10));
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut server = env::var("RASTRO_SERVER_URL").unwrap_or_else(|_| "https://10.100.31.111".to_string());
    let mut token = env::var("RASTRO_INGEST_TOKEN").unwrap_or_default();
    let mut insecure = env::var("RASTRO_INSECURE").map(|v| v == "1" || v == "true").unwrap_or(true);
    let mut test_once = false;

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
            "--insecure" => insecure = true,
            "--test-once" => test_once = true,
            _ => {}
        }
        i += 1;
    }

    if token.is_empty() {
        eprintln!("[rastro-serverless-ext] ERROR: RASTRO_INGEST_TOKEN / --token is required");
        std::process::exit(2);
    }

    let http = build_http_agent(insecure);
    if !test_once {
        if let Ok(runtime_api) = env::var("AWS_LAMBDA_RUNTIME_API") {
            if !runtime_api.trim().is_empty() {
                run_lambda_extension(&http, &server, &token, runtime_api.trim());
                return;
            }
        }
    }
    run_sidecar(&http, &server, &token, test_once);
}
