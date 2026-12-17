mod nats_js;
mod parser;

use nats_js::{compute_backoff_ms, JsMessage, NatsJsClient};
use parser::{parse_direct_syslog_line, parse_telemetry_message, AlertRow, RegexBank};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

const STREAM_TELEMETRY: &str = "RASTRO_TELEMETRY";
const STREAM_DLQ: &str = "RASTRO_DLQ";
const CONSUMER_INGESTOR: &str = "ch_ingestor";
const DLQ_SUBJECT: &str = "rastro.dlq.telemetry";

#[derive(Debug, Default, Serialize, Deserialize)]
struct OffsetState {
    inode: u64,
    offset: u64,
}

struct Metrics {
    start: Instant,
    nats_enabled: AtomicBool,
    nats_connected: AtomicBool,
    nats_published: AtomicU64,
    nats_consumed: AtomicU64,
    total_ingested: AtomicU64,
    syslog_ingested: AtomicU64,
    file_ingested: AtomicU64,
    batches_flushed: AtomicU64,
    flush_errors: AtomicU64,
    retry_count: AtomicU64,
    dlq_published: AtomicU64,
    current_backoff_ms: AtomicU64,
    in_flight_batch: AtomicU64,
    stream_pending: AtomicU64,
}

impl Metrics {
    fn new(nats_enabled: bool) -> Self {
        Self {
            start: Instant::now(),
            nats_enabled: AtomicBool::new(nats_enabled),
            nats_connected: AtomicBool::new(false),
            nats_published: AtomicU64::new(0),
            nats_consumed: AtomicU64::new(0),
            total_ingested: AtomicU64::new(0),
            syslog_ingested: AtomicU64::new(0),
            file_ingested: AtomicU64::new(0),
            batches_flushed: AtomicU64::new(0),
            flush_errors: AtomicU64::new(0),
            retry_count: AtomicU64::new(0),
            dlq_published: AtomicU64::new(0),
            current_backoff_ms: AtomicU64::new(0),
            in_flight_batch: AtomicU64::new(0),
            stream_pending: AtomicU64::new(0),
        }
    }
}

enum FlushOutcome {
    Ok,
    Transient(String),
    Permanent4xx(String),
}

fn read_rss_mb() -> f64 {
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

fn load_offset(path: &str) -> OffsetState {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<OffsetState>(&s).ok())
        .unwrap_or_default()
}

fn save_offset(path: &str, inode: u64, offset: u64) {
    let tmp = format!("{}.tmp", path);
    if let Ok(json) = serde_json::to_string(&OffsetState { inode, offset }) {
        if fs::write(&tmp, json).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }
}

fn flush_clickhouse(agent: &ureq::Agent, ch_url: &str, rows: &[AlertRow]) -> FlushOutcome {
    if rows.is_empty() {
        return FlushOutcome::Ok;
    }
    let mut body = String::with_capacity(rows.len() * 1024);
    for r in rows {
        if let Ok(line) = serde_json::to_string(r) {
            body.push_str(&line);
            body.push('\n');
        }
    }
    let url = format!(
        "{}?query=INSERT%20INTO%20rastrosoc.alerts%20FORMAT%20JSONEachRow",
        ch_url.trim_end_matches('/')
    );
    match agent.post(&url).send_bytes(body.as_bytes()) {
        Ok(resp) if resp.status() == 200 => FlushOutcome::Ok,
        Ok(resp) => {
            let st = resp.status();
            let txt = resp.into_string().unwrap_or_default();
            let msg = format!("ClickHouse HTTP {}: {}", st, &txt[..txt.len().min(200)]);
            if (400..500).contains(&st) {
                FlushOutcome::Permanent4xx(msg)
            } else {
                FlushOutcome::Transient(msg)
            }
        }
        Err(ureq::Error::Status(code, resp)) => {
            let txt = resp.into_string().unwrap_or_default();
            let msg = format!("ClickHouse HTTP {}: {}", code, &txt[..txt.len().min(200)]);
            if (400..500).contains(&code) {
                FlushOutcome::Permanent4xx(msg)
            } else {
                FlushOutcome::Transient(msg)
            }
        }
        Err(e) => FlushOutcome::Transient(format!("ClickHouse transport error: {}", e)),
    }
}

fn spawn_metrics_server(addr: String, metrics: Arc<Metrics>, running: Arc<AtomicBool>) {
    thread::spawn(move || {
        let Ok(listener) = TcpListener::bind(&addr) else {
            eprintln!("[rastro-ingestor] Failed to bind metrics addr {}", addr);
            return;
        };
        let _ = listener.set_nonblocking(true);
        while running.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf);
                    let body = serde_json::json!({
                        "ok": true,
                        "engine": "rust",
                        "version": env!("CARGO_PKG_VERSION"),
                        "nats_enabled": metrics.nats_enabled.load(Ordering::Relaxed),
                        "nats_connected": metrics.nats_connected.load(Ordering::Relaxed),
                        "nats_published": metrics.nats_published.load(Ordering::Relaxed),
                        "nats_consumed": metrics.nats_consumed.load(Ordering::Relaxed),
                        "total_ingested": metrics.total_ingested.load(Ordering::Relaxed),
                        "file_ingested": metrics.file_ingested.load(Ordering::Relaxed),
                        "syslog_ingested": metrics.syslog_ingested.load(Ordering::Relaxed),
                        "batches_flushed": metrics.batches_flushed.load(Ordering::Relaxed),
                        "flush_errors": metrics.flush_errors.load(Ordering::Relaxed),
                        "retry_count": metrics.retry_count.load(Ordering::Relaxed),
                        "dlq_published": metrics.dlq_published.load(Ordering::Relaxed),
                        "current_backoff_ms": metrics.current_backoff_ms.load(Ordering::Relaxed),
                        "in_flight_batch": metrics.in_flight_batch.load(Ordering::Relaxed),
                        "stream_pending": metrics.stream_pending.load(Ordering::Relaxed),
                        "uptime_sec": metrics.start.elapsed().as_secs(),
                        "rss_mb": read_rss_mb(),
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => thread::sleep(Duration::from_millis(50)),
            }
        }
    });
}

fn spawn_syslog_listeners(addr: String, tx: mpsc::SyncSender<AlertRow>, running: Arc<AtomicBool>, re: Arc<RegexBank>, metrics: Arc<Metrics>) {
    let tx_u = tx.clone();
    let run_u = running.clone();
    let re_u = re.clone();
    let met_u = metrics.clone();
    let addr_u = addr.clone();
    thread::spawn(move || {
        let Ok(sock) = UdpSocket::bind(&addr_u) else {
            eprintln!("[rastro-ingestor] Failed to bind UDP syslog {}", addr_u);
            return;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
        let mut buf = [0u8; 65535];
        while run_u.load(Ordering::Relaxed) {
            if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                let txt = String::from_utf8_lossy(&buf[..n]);
                let pip = peer.ip().to_string();
                for line in txt.lines() {
                    if let Some(row) = parse_direct_syslog_line(line, &pip, &re_u) {
                        if tx_u.send(row).is_ok() {
                            met_u.syslog_ingested.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    });

    thread::spawn(move || {
        let Ok(listener) = TcpListener::bind(&addr) else {
            eprintln!("[rastro-ingestor] Failed to bind TCP syslog {}", addr);
            return;
        };
        let _ = listener.set_nonblocking(true);
        while running.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    let tx_c = tx.clone();
                    let re_c = re.clone();
                    let met_c = metrics.clone();
                    thread::spawn(move || handle_tcp_syslog(stream, peer.ip().to_string(), tx_c, re_c, met_c));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(50)),
                Err(_) => thread::sleep(Duration::from_millis(50)),
            }
        }
    });
}

fn handle_tcp_syslog(stream: TcpStream, peer_ip: String, tx: mpsc::SyncSender<AlertRow>, re: Arc<RegexBank>, metrics: Arc<Metrics>) {
    let reader = BufReader::new(stream);
    for line in reader.lines().map_while(Result::ok) {
        if let Some(row) = parse_direct_syslog_line(&line, &peer_ip, &re) {
            if tx.send(row).is_ok() {
                metrics.syslog_ingested.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn publish_rows_durable(client_opt: &mut Option<NatsJsClient>, nats_addr: &str, subject_hint: Option<&str>, rows: &[AlertRow], metrics: &Metrics) -> bool {
    if rows.is_empty() {
        return true;
    }
    if client_opt.is_none() {
        match NatsJsClient::connect(nats_addr, "rastro-ingestor-producer") {
            Ok(c) => *client_opt = Some(c),
            Err(e) => {
                eprintln!("[rastro-ingestor] NATS producer connect err: {}", e);
                return false;
            }
        }
    }
    let client = client_opt.as_mut().unwrap();
    for r in rows {
        let subj = subject_hint.unwrap_or_else(|| {
            if r.source == "ndr" {
                "rastro.telemetry.ndr"
            } else if r.source == "syslog" {
                "rastro.telemetry.syslog"
            } else {
                "rastro.telemetry.alerts"
            }
        });
        let payload = match serde_json::to_vec(r) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if let Err(e) = client.publish_js(subj, &payload) {
            eprintln!("[rastro-ingestor] NATS publish_js err: {}", e);
            *client_opt = None;
            return false;
        }
        metrics.nats_published.fetch_add(1, Ordering::Relaxed);
    }
    true
}

fn spawn_file_tailer(
    alerts_path: String,
    offset_path: String,
    nats_addr: String,
    running: Arc<AtomicBool>,
    re: Arc<RegexBank>,
    metrics: Arc<Metrics>,
) {
    thread::spawn(move || {
        let mut nats_client: Option<NatsJsClient> = None;
        let state = load_offset(&offset_path);
        let mut inode = state.inode;
        let mut offset = state.offset;
        let mut attempt = 0u32;

        while running.load(Ordering::Relaxed) {
            let Ok(meta) = fs::metadata(&alerts_path) else {
                thread::sleep(Duration::from_millis(400));
                continue;
            };
            let cur_ino = meta.ino();
            let cur_len = meta.len();
            if cur_ino != inode || cur_len < offset {
                inode = cur_ino;
                offset = 0;
            }
            if cur_len == offset {
                thread::sleep(Duration::from_millis(200));
                continue;
            }
            let Ok(file) = File::open(&alerts_path) else {
                thread::sleep(Duration::from_millis(300));
                continue;
            };
            let mut reader = BufReader::new(file);
            if reader.seek(SeekFrom::Start(offset)).is_err() {
                thread::sleep(Duration::from_millis(200));
                continue;
            }

            let mut batch: Vec<AlertRow> = Vec::with_capacity(200);
            let mut new_offset = offset;
            let mut line = String::new();
            while running.load(Ordering::Relaxed) && batch.len() < 200 {
                line.clear();
                let Ok(bytes) = reader.read_line(&mut line) else { break };
                if bytes == 0 || !line.ends_with('\n') {
                    break;
                }
                new_offset += bytes as u64;
                if let Some(row) = parser::normalize_alert_line(&line, &re) {
                    batch.push(row);
                }
            }

            if batch.is_empty() {
                offset = new_offset;
                save_offset(&offset_path, inode, offset);
                continue;
            }

            if publish_rows_durable(&mut nats_client, &nats_addr, None, &batch, &metrics) {
                metrics.file_ingested.fetch_add(batch.len() as u64, Ordering::Relaxed);
                offset = new_offset;
                save_offset(&offset_path, inode, offset);
                attempt = 0;
            } else {
                attempt += 1;
                let wait = compute_backoff_ms(attempt, 200, 5000);
                thread::sleep(Duration::from_millis(wait));
            }
        }
    });
}

fn spawn_syslog_nats_bridge(
    rx_sys: mpsc::Receiver<AlertRow>,
    nats_addr: String,
    running: Arc<AtomicBool>,
    metrics: Arc<Metrics>,
) {
    thread::spawn(move || {
        let mut nats_client: Option<NatsJsClient> = None;
        let mut attempt = 0u32;
        while running.load(Ordering::Relaxed) {
            let first = match rx_sys.recv_timeout(Duration::from_millis(250)) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let mut batch = vec![first];
            while batch.len() < 200 {
                match rx_sys.try_recv() {
                    Ok(r) => batch.push(r),
                    Err(_) => break,
                }
            }
            while running.load(Ordering::Relaxed) {
                if publish_rows_durable(&mut nats_client, &nats_addr, None, &batch, &metrics) {
                    attempt = 0;
                    break;
                }
                attempt += 1;
                let wait = compute_backoff_ms(attempt, 200, 5000);
                thread::sleep(Duration::from_millis(wait));
            }
        }
    });
}

fn run_nats_consumer_loop(
    nats_addr: &str,
    ch_url: &str,
    batch_size: usize,
    http_agent: &ureq::Agent,
    re: &RegexBank,
    running: &Arc<AtomicBool>,
    metrics: &Arc<Metrics>,
) {
    let mut backoff_attempt = 0u32;
    let mut last_pending_check = Instant::now();

    while running.load(Ordering::Relaxed) {
        let mut client = match NatsJsClient::connect(nats_addr, "rastro-ingestor-consumer") {
            Ok(c) => c,
            Err(e) => {
                metrics.nats_connected.store(false, Ordering::Relaxed);
                let wait = compute_backoff_ms(backoff_attempt, 250, 5000);
                metrics.current_backoff_ms.store(wait, Ordering::Relaxed);
                backoff_attempt = backoff_attempt.saturating_add(1);
                eprintln!("[rastro-ingestor] NATS consumer reconnect in {}ms: {}", wait, e);
                thread::sleep(Duration::from_millis(wait));
                continue;
            }
        };

        if let Err(e) = client.ensure_stream(STREAM_TELEMETRY, &["rastro.telemetry.>"], false, 4 * 1024 * 1024 * 1024) {
            eprintln!("[rastro-ingestor] ensure_stream telemetry failed: {}", e);
            thread::sleep(Duration::from_secs(1));
            continue;
        }
        if let Err(e) = client.ensure_stream(STREAM_DLQ, &["rastro.dlq.>"], false, 512 * 1024 * 1024) {
            eprintln!("[rastro-ingestor] ensure_stream dlq failed: {}", e);
        }
        if let Err(e) = client.ensure_pull_consumer(STREAM_TELEMETRY, CONSUMER_INGESTOR, 50) {
            eprintln!("[rastro-ingestor] ensure_pull_consumer failed: {}", e);
            thread::sleep(Duration::from_secs(1));
            continue;
        }

        metrics.nats_connected.store(true, Ordering::Relaxed);
        eprintln!("[rastro-ingestor] Connected to NATS JetStream ({}) stream={} consumer={}", nats_addr, STREAM_TELEMETRY, CONSUMER_INGESTOR);

        while running.load(Ordering::Relaxed) {
            if last_pending_check.elapsed() >= Duration::from_secs(2) {
                let pend = client.consumer_pending(STREAM_TELEMETRY, CONSUMER_INGESTOR);
                metrics.stream_pending.store(pend, Ordering::Relaxed);
                last_pending_check = Instant::now();
            }

            let msgs: Vec<JsMessage> = match client.fetch_batch(STREAM_TELEMETRY, CONSUMER_INGESTOR, batch_size, 300) {
                Ok(m) => m,
                Err(e) => {
                    metrics.nats_connected.store(false, Ordering::Relaxed);
                    eprintln!("[rastro-ingestor] JetStream fetch error: {}", e);
                    break;
                }
            };

            if msgs.is_empty() {
                metrics.in_flight_batch.store(0, Ordering::Relaxed);
                continue;
            }

            let mut valid_items: Vec<(String, Vec<AlertRow>)> = Vec::with_capacity(msgs.len());
            let mut flat_rows: Vec<AlertRow> = Vec::with_capacity(msgs.len());

            for m in msgs {
                match parse_telemetry_message(&m.payload, re) {
                    Ok(rows) => {
                        flat_rows.extend(rows.clone());
                        valid_items.push((m.reply_to, rows));
                    }
                    Err(reason) => {
                        let _ = client.publish_dlq(DLQ_SUBJECT, &m.subject, &reason, &m.payload);
                        let _ = client.term(&m.reply_to);
                        metrics.dlq_published.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }

            if flat_rows.is_empty() {
                continue;
            }

            metrics.in_flight_batch.store(flat_rows.len() as u64, Ordering::Relaxed);
            match flush_clickhouse(http_agent, ch_url, &flat_rows) {
                FlushOutcome::Ok => {
                    for (reply, _) in &valid_items {
                        let _ = client.ack(reply);
                    }
                    let row_cnt = flat_rows.len() as u64;
                    let msg_cnt = valid_items.len() as u64;
                    metrics.total_ingested.fetch_add(row_cnt, Ordering::Relaxed);
                    metrics.nats_consumed.fetch_add(msg_cnt, Ordering::Relaxed);
                    metrics.batches_flushed.fetch_add(1, Ordering::Relaxed);
                    metrics.in_flight_batch.store(0, Ordering::Relaxed);
                    metrics.current_backoff_ms.store(0, Ordering::Relaxed);
                    backoff_attempt = 0;
                }
                FlushOutcome::Transient(err) => {
                    metrics.flush_errors.fetch_add(1, Ordering::Relaxed);
                    metrics.retry_count.fetch_add(1, Ordering::Relaxed);
                    let wait = compute_backoff_ms(backoff_attempt, 200, 5000);
                    metrics.current_backoff_ms.store(wait, Ordering::Relaxed);
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    eprintln!("[rastro-ingestor] ClickHouse transient failure (NAK delay {}ms): {}", wait, err);
                    for (reply, _) in &valid_items {
                        let _ = client.nak_with_delay(reply, wait);
                    }
                    metrics.in_flight_batch.store(0, Ordering::Relaxed);
                    thread::sleep(Duration::from_millis(wait.min(1500)));
                }
                FlushOutcome::Permanent4xx(err) => {
                    metrics.flush_errors.fetch_add(1, Ordering::Relaxed);
                    eprintln!("[rastro-ingestor] ClickHouse 4xx schema error; isolating bad rows to DLQ: {}", err);
                    for (reply, rows) in &valid_items {
                        match flush_clickhouse(http_agent, ch_url, rows) {
                            FlushOutcome::Ok => {
                                let _ = client.ack(reply);
                                metrics.total_ingested.fetch_add(rows.len() as u64, Ordering::Relaxed);
                                metrics.nats_consumed.fetch_add(1, Ordering::Relaxed);
                            }
                            FlushOutcome::Transient(_) => {
                                let _ = client.nak_with_delay(reply, 500);
                            }
                            FlushOutcome::Permanent4xx(row_err) => {
                                let raw = serde_json::to_vec(rows).unwrap_or_default();
                                let _ = client.publish_dlq(DLQ_SUBJECT, "rastro.telemetry", &row_err, &raw);
                                let _ = client.term(reply);
                                metrics.dlq_published.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    metrics.in_flight_batch.store(0, Ordering::Relaxed);
                }
            }
        }
    }
}

fn run_direct_fallback_loop(
    alerts_path: &str,
    offset_path: &str,
    ch_url: &str,
    batch_size: usize,
    rx_sys: mpsc::Receiver<AlertRow>,
    http_agent: &ureq::Agent,
    re: &RegexBank,
    running: &Arc<AtomicBool>,
    metrics: &Arc<Metrics>,
) {
    let mut state = load_offset(offset_path);
    let mut inode = state.inode;
    let mut offset = state.offset;
    let mut sys_buf: Vec<AlertRow> = Vec::with_capacity(batch_size);
    let mut last_sys_flush = Instant::now();

    while running.load(Ordering::Relaxed) {
        while sys_buf.len() < batch_size {
            match rx_sys.try_recv() {
                Ok(row) => sys_buf.push(row),
                Err(_) => break,
            }
        }
        if sys_buf.len() >= batch_size || (!sys_buf.is_empty() && last_sys_flush.elapsed() >= Duration::from_millis(300)) {
            if matches!(flush_clickhouse(http_agent, ch_url, &sys_buf), FlushOutcome::Ok) {
                metrics.total_ingested.fetch_add(sys_buf.len() as u64, Ordering::Relaxed);
                metrics.batches_flushed.fetch_add(1, Ordering::Relaxed);
                sys_buf.clear();
                last_sys_flush = Instant::now();
            } else {
                metrics.flush_errors.fetch_add(1, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(500));
            }
        }

        let Ok(meta) = fs::metadata(alerts_path) else {
            thread::sleep(Duration::from_millis(300));
            continue;
        };
        let cur_ino = meta.ino();
        let cur_len = meta.len();
        if cur_ino != inode || cur_len < offset {
            inode = cur_ino;
            offset = 0;
        }
        if cur_len == offset {
            thread::sleep(Duration::from_millis(200));
            continue;
        }
        let Ok(file) = File::open(alerts_path) else {
            thread::sleep(Duration::from_millis(300));
            continue;
        };
        let mut reader = BufReader::new(file);
        if reader.seek(SeekFrom::Start(offset)).is_err() {
            thread::sleep(Duration::from_millis(200));
            continue;
        }

        let mut batch: Vec<AlertRow> = Vec::with_capacity(batch_size);
        let mut new_offset = offset;
        let mut line = String::new();
        while running.load(Ordering::Relaxed) && batch.len() < batch_size {
            line.clear();
            let Ok(bytes) = reader.read_line(&mut line) else { break };
            if bytes == 0 || !line.ends_with('\n') {
                break;
            }
            new_offset += bytes as u64;
            if let Some(row) = parser::normalize_alert_line(&line, re) {
                batch.push(row);
            }
        }
        if !batch.is_empty() {
            if matches!(flush_clickhouse(http_agent, ch_url, &batch), FlushOutcome::Ok) {
                let n = batch.len() as u64;
                metrics.file_ingested.fetch_add(n, Ordering::Relaxed);
                metrics.total_ingested.fetch_add(n, Ordering::Relaxed);
                metrics.batches_flushed.fetch_add(1, Ordering::Relaxed);
                offset = new_offset;
                save_offset(offset_path, inode, offset);
            } else {
                metrics.flush_errors.fetch_add(1, Ordering::Relaxed);
                thread::sleep(Duration::from_secs(2));
            }
        }
        state.inode = inode;
        state.offset = offset;
    }
}

fn main() {
    let alerts_path = std::env::var("RASTRO_ALERTS_PATH").unwrap_or_else(|_| "/var/ossec/logs/alerts/alerts.json".to_string());
    let offset_path = std::env::var("RASTRO_OFFSET_PATH").unwrap_or_else(|_| "/var/lib/rastrosoc/ch_offset.json".to_string());
    let ch_url = std::env::var("RASTRO_CH_URL").unwrap_or_else(|_| "http://127.0.0.1:8123/".to_string());
    let syslog_addr = std::env::var("RASTRO_SYSLOG_ADDR").unwrap_or_else(|_| "0.0.0.0:5514".to_string());
    let metrics_addr = std::env::var("RASTRO_METRICS_ADDR").unwrap_or_else(|_| "127.0.0.1:9108".to_string());
    let nats_url = std::env::var("RASTRO_NATS_URL").unwrap_or_else(|_| "127.0.0.1:4222".to_string());
    let batch_size: usize = std::env::var("RASTRO_BATCH_SIZE")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&v| v > 0 && v <= 5000)
        .unwrap_or(500);

    let nats_enabled = !nats_url.trim().is_empty() && nats_url.trim().to_lowercase() != "disabled";
    let running = Arc::new(AtomicBool::new(true));
    let r_sig = running.clone();
    let _ = ctrlc::set_handler(move || {
        r_sig.store(false, Ordering::SeqCst);
    });

    let metrics = Arc::new(Metrics::new(nats_enabled));
    let re = Arc::new(RegexBank::new());
    let (tx_sys, rx_sys) = mpsc::sync_channel::<AlertRow>(8192);

    spawn_metrics_server(metrics_addr.clone(), metrics.clone(), running.clone());
    spawn_syslog_listeners(syslog_addr.clone(), tx_sys, running.clone(), re.clone(), metrics.clone());

    let http_agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(15)).build();
    eprintln!(
        "[rastro-ingestor] Rust v{} started | nats={} | tail={} | syslog={} | metrics={}",
        env!("CARGO_PKG_VERSION"),
        if nats_enabled { &nats_url } else { "disabled" },
        alerts_path,
        syslog_addr,
        metrics_addr
    );

    if nats_enabled {
        spawn_file_tailer(
            alerts_path,
            offset_path,
            nats_url.clone(),
            running.clone(),
            re.clone(),
            metrics.clone(),
        );
        spawn_syslog_nats_bridge(rx_sys, nats_url.clone(), running.clone(), metrics.clone());
        run_nats_consumer_loop(&nats_url, &ch_url, batch_size, &http_agent, &re, &running, &metrics);
    } else {
        run_direct_fallback_loop(
            &alerts_path,
            &offset_path,
            &ch_url,
            batch_size,
            rx_sys,
            &http_agent,
            &re,
            &running,
            &metrics,
        );
    }
}
