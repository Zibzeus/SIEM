use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct JsMessage {
    pub subject: String,
    pub reply_to: String,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct NatsControlFrame {
    pub is_hmsg: bool,
    pub subject: String,
    pub reply_to: String,
    pub hdr_len: usize,
    pub total_len: usize,
}

pub fn parse_control_line(line: &str) -> Option<NatsControlFrame> {
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }
    match parts[0] {
        "MSG" => {
            // MSG <subject> <sid> [reply-to] <#bytes>
            if parts.len() == 4 {
                let len = parts[3].parse::<usize>().ok()?;
                Some(NatsControlFrame {
                    is_hmsg: false,
                    subject: parts[1].to_string(),
                    reply_to: String::new(),
                    hdr_len: 0,
                    total_len: len,
                })
            } else if parts.len() == 5 {
                let len = parts[4].parse::<usize>().ok()?;
                Some(NatsControlFrame {
                    is_hmsg: false,
                    subject: parts[1].to_string(),
                    reply_to: parts[3].to_string(),
                    hdr_len: 0,
                    total_len: len,
                })
            } else {
                None
            }
        }
        "HMSG" => {
            // HMSG <subject> <sid> [reply-to] <#header bytes> <#total bytes>
            if parts.len() == 5 {
                let hlen = parts[3].parse::<usize>().ok()?;
                let tlen = parts[4].parse::<usize>().ok()?;
                Some(NatsControlFrame {
                    is_hmsg: true,
                    subject: parts[1].to_string(),
                    reply_to: String::new(),
                    hdr_len: hlen,
                    total_len: tlen,
                })
            } else if parts.len() == 6 {
                let hlen = parts[4].parse::<usize>().ok()?;
                let tlen = parts[5].parse::<usize>().ok()?;
                Some(NatsControlFrame {
                    is_hmsg: true,
                    subject: parts[1].to_string(),
                    reply_to: parts[3].to_string(),
                    hdr_len: hlen,
                    total_len: tlen,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn extract_nats_status(headers: &[u8]) -> Option<u16> {
    let txt = String::from_utf8_lossy(headers);
    let first = txt.lines().next()?.trim();
    if let Some(rest) = first.strip_prefix("NATS/1.0 ") {
        let code_str = rest.split_whitespace().next()?;
        return code_str.parse::<u16>().ok();
    }
    None
}

pub fn compute_backoff_ms(attempt: u32, base_ms: u64, max_ms: u64) -> u64 {
    let shift = attempt.min(16);
    base_ms.saturating_mul(1u64 << shift).min(max_ms)
}

pub fn build_dlq_envelope(ts_utc: &str, orig_subject: &str, reason: &str, raw_payload: &[u8]) -> Vec<u8> {
    let preview = String::from_utf8_lossy(raw_payload);
    let truncated = if preview.len() > 8192 { &preview[..8192] } else { preview.as_ref() };
    json!({
        "ts_utc": ts_utc,
        "orig_subject": orig_subject,
        "reason": reason,
        "payload_size": raw_payload.len(),
        "raw_preview": truncated,
    })
    .to_string()
    .into_bytes()
}

pub struct NatsJsClient {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    seq: u64,
    inbox_prefix: String,
}

impl NatsJsClient {
    pub fn connect(addr: &str, client_name: &str) -> Result<Self, String> {
        let stream = TcpStream::connect(addr).map_err(|e| format!("NATS connect ({}): {}", addr, e))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_nodelay(true);
        let mut writer = stream.try_clone().map_err(|e| format!("NATS clone: {}", e))?;
        let mut reader = BufReader::new(stream);

        let mut info_line = String::new();
        reader.read_line(&mut info_line).map_err(|e| format!("NATS INFO read: {}", e))?;
        if !info_line.starts_with("INFO ") {
            return Err(format!("Unexpected NATS greeting: {}", info_line.trim()));
        }

        let conn_json = json!({
            "verbose": false,
            "pedantic": false,
            "tls_required": false,
            "name": client_name,
            "lang": "rust",
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": 1,
            "headers": true,
            "no_responders": true,
        })
        .to_string();
        writer
            .write_all(format!("CONNECT {}\r\nPING\r\n", conn_json).as_bytes())
            .map_err(|e| format!("NATS CONNECT write: {}", e))?;
        writer.flush().map_err(|e| format!("NATS flush: {}", e))?;

        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            if Instant::now() > deadline {
                return Err("NATS handshake PONG timeout".to_string());
            }
            let mut line = String::new();
            reader.read_line(&mut line).map_err(|e| format!("NATS PONG read: {}", e))?;
            let tr = line.trim();
            if tr == "PONG" {
                break;
            }
            if tr == "PING" {
                writer.write_all(b"PONG\r\n").map_err(|e| format!("PONG reply: {}", e))?;
                let _ = writer.flush();
            } else if tr.starts_with("-ERR") {
                return Err(format!("NATS handshake error: {}", tr));
            }
        }

        let pid = std::process::id();
        let nanos = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0) & 0xFFFF_FFFF;
        Ok(Self {
            reader,
            writer,
            seq: 1,
            inbox_prefix: format!("_INBOX.rastro.{}.{}", pid, nanos),
        })
    }

    fn next_inbox(&mut self) -> (String, u64) {
        self.seq += 1;
        let sid = self.seq;
        (format!("{}.{}", self.inbox_prefix, sid), sid)
    }

    fn send_cmd(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.writer.write_all(bytes).map_err(|e| format!("NATS write: {}", e))?;
        self.writer.flush().map_err(|e| format!("NATS flush: {}", e))
    }

    pub fn publish_raw(&mut self, subject: &str, reply_to: Option<&str>, payload: &[u8]) -> Result<(), String> {
        let header = match reply_to {
            Some(r) if !r.is_empty() => format!("PUB {} {} {}\r\n", subject, r, payload.len()),
            _ => format!("PUB {} {}\r\n", subject, payload.len()),
        };
        self.writer.write_all(header.as_bytes()).map_err(|e| format!("NATS PUB hdr: {}", e))?;
        self.writer.write_all(payload).map_err(|e| format!("NATS PUB body: {}", e))?;
        self.writer.write_all(b"\r\n").map_err(|e| format!("NATS PUB crlf: {}", e))?;
        self.writer.flush().map_err(|e| format!("NATS flush: {}", e))
    }

    fn read_frame(&mut self) -> Result<Option<JsMessage>, String> {
        let mut line = String::new();
        match self.reader.read_line(&mut line) {
            Ok(0) => return Err("NATS EOF".to_string()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                return Ok(None);
            }
            Err(e) => return Err(format!("NATS read_line: {}", e)),
        }

        let tr = line.trim();
        if tr.is_empty() || tr == "+OK" || tr == "PONG" {
            return Ok(None);
        }
        if tr == "PING" {
            self.send_cmd(b"PONG\r\n")?;
            return Ok(None);
        }
        if tr.starts_with("-ERR") {
            return Err(format!("NATS server error: {}", tr));
        }

        if let Some(ctrl) = parse_control_line(&line) {
            let mut buf = vec![0u8; ctrl.total_len + 2];
            self.reader
                .read_exact(&mut buf)
                .map_err(|e| format!("NATS payload read ({}B): {}", ctrl.total_len, e))?;
            let payload_slice = if ctrl.is_hmsg && ctrl.hdr_len <= ctrl.total_len {
                let hdrs = &buf[..ctrl.hdr_len];
                if let Some(st) = extract_nats_status(hdrs) {
                    if st == 404 || st == 408 || st == 503 {
                        return Ok(Some(JsMessage {
                            subject: format!("__STATUS_{}", st),
                            reply_to: ctrl.reply_to,
                            payload: Vec::new(),
                        }));
                    }
                }
                buf[ctrl.hdr_len..ctrl.total_len].to_vec()
            } else {
                buf[..ctrl.total_len].to_vec()
            };
            return Ok(Some(JsMessage {
                subject: ctrl.subject,
                reply_to: ctrl.reply_to,
                payload: payload_slice,
            }));
        }

        Ok(None)
    }

    pub fn request_json(&mut self, subject: &str, body: &Value, timeout_ms: u64) -> Result<Value, String> {
        let (inbox, sid) = self.next_inbox();
        self.send_cmd(format!("SUB {} {}\r\n", inbox, sid).as_bytes())?;
        let payload = body.to_string();
        let pub_res = self.publish_raw(subject, Some(&inbox), payload.as_bytes());
        if let Err(e) = pub_res {
            let _ = self.send_cmd(format!("UNSUB {}\r\n", sid).as_bytes());
            return Err(e);
        }

        let _ = self.reader.get_ref().set_read_timeout(Some(Duration::from_millis(timeout_ms.min(500))));
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut resp_val: Option<Value> = None;

        while Instant::now() < deadline {
            match self.read_frame()? {
                Some(msg) if msg.subject == "__STATUS_503" => {
                    let _ = self.send_cmd(format!("UNSUB {}\r\n", sid).as_bytes());
                    return Err("NATS no responders (JetStream not ready)".to_string());
                }
                Some(msg) if !msg.subject.starts_with("__STATUS_") => {
                    resp_val = Some(
                        serde_json::from_slice::<Value>(&msg.payload)
                            .map_err(|e| format!("NATS JSON decode: {}", e))?,
                    );
                    break;
                }
                _ => {}
            }
        }
        let _ = self.send_cmd(format!("UNSUB {}\r\n", sid).as_bytes());
        resp_val.ok_or_else(|| format!("NATS request timeout on {}", subject))
    }

    pub fn ensure_stream(&mut self, name: &str, subjects: &[&str], workqueue: bool, max_bytes: i64) -> Result<(), String> {
        let info_subj = format!("$JS.API.STREAM.INFO.{}", name);
        if let Ok(info) = self.request_json(&info_subj, &json!({}), 2500) {
            if info.get("config").is_some() {
                return Ok(());
            }
        }
        let create_subj = format!("$JS.API.STREAM.CREATE.{}", name);
        let cfg = json!({
            "name": name,
            "subjects": subjects,
            "retention": if workqueue { "workqueue" } else { "limits" },
            "storage": "file",
            "max_msgs": -1,
            "max_bytes": max_bytes,
            "max_age": 7 * 24 * 3600 * 1_000_000_000i64,
            "discard": "old",
            "num_replicas": 1,
        });
        let resp = self.request_json(&create_subj, &cfg, 3500)?;
        if let Some(err) = resp.get("error") {
            return Err(format!("Create stream {} failed: {}", name, err));
        }
        Ok(())
    }

    pub fn ensure_pull_consumer(&mut self, stream: &str, durable: &str, max_deliver: i64) -> Result<(), String> {
        let info_subj = format!("$JS.API.CONSUMER.INFO.{}.{}", stream, durable);
        if let Ok(info) = self.request_json(&info_subj, &json!({}), 2500) {
            if info.get("config").is_some() {
                return Ok(());
            }
        }
        let create_subj = format!("$JS.API.CONSUMER.CREATE.{}.{}", stream, durable);
        let cfg = json!({
            "stream_name": stream,
            "durable_name": durable,
            "config": {
                "durable_name": durable,
                "ack_policy": "explicit",
                "deliver_policy": "all",
                "replay_policy": "instant",
                "ack_wait": 30_000_000_000i64,
                "max_deliver": max_deliver,
                "max_ack_pending": 4096,
            }
        });
        let resp = self.request_json(&create_subj, &cfg, 3500)?;
        if let Some(err) = resp.get("error") {
            return Err(format!("Create consumer {}/{} failed: {}", stream, durable, err));
        }
        Ok(())
    }

    pub fn publish_js(&mut self, subject: &str, payload: &[u8]) -> Result<u64, String> {
        let (inbox, sid) = self.next_inbox();
        self.send_cmd(format!("SUB {} {}\r\n", inbox, sid).as_bytes())?;
        if let Err(e) = self.publish_raw(subject, Some(&inbox), payload) {
            let _ = self.send_cmd(format!("UNSUB {}\r\n", sid).as_bytes());
            return Err(e);
        }
        let _ = self.reader.get_ref().set_read_timeout(Some(Duration::from_millis(250)));
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut seq_out: Option<u64> = None;
        while Instant::now() < deadline {
            match self.read_frame()? {
                Some(msg) if !msg.subject.starts_with("__STATUS_") => {
                    let v: Value = serde_json::from_slice(&msg.payload)
                        .map_err(|e| format!("PubAck JSON parse: {}", e))?;
                    if let Some(err) = v.get("error") {
                        let _ = self.send_cmd(format!("UNSUB {}\r\n", sid).as_bytes());
                        return Err(format!("JetStream PubAck error: {}", err));
                    }
                    seq_out = Some(v.get("seq").and_then(|s| s.as_u64()).unwrap_or(0));
                    break;
                }
                _ => {}
            }
        }
        let _ = self.send_cmd(format!("UNSUB {}\r\n", sid).as_bytes());
        seq_out.ok_or_else(|| format!("JetStream PubAck timeout on {}", subject))
    }

    pub fn publish_dlq(&mut self, dlq_subject: &str, orig_subject: &str, reason: &str, raw_payload: &[u8]) -> Result<u64, String> {
        let ts_utc = chrono::Utc::now().to_rfc3339();
        let env = build_dlq_envelope(&ts_utc, orig_subject, reason, raw_payload);
        self.publish_js(dlq_subject, &env)
    }

    pub fn fetch_batch(&mut self, stream: &str, consumer: &str, batch_size: usize, expires_ms: u64) -> Result<Vec<JsMessage>, String> {
        let (inbox, sid) = self.next_inbox();
        self.send_cmd(format!("SUB {} {}\r\n", inbox, sid).as_bytes())?;
        let next_subj = format!("$JS.API.CONSUMER.MSG.NEXT.{}.{}", stream, consumer);
        let req_body = json!({
            "batch": batch_size,
            "expires": expires_ms * 1_000_000,
        })
        .to_string();
        if let Err(e) = self.publish_raw(&next_subj, Some(&inbox), req_body.as_bytes()) {
            let _ = self.send_cmd(format!("UNSUB {}\r\n", sid).as_bytes());
            return Err(e);
        }

        let _ = self.reader.get_ref().set_read_timeout(Some(Duration::from_millis(expires_ms.min(250))));
        let deadline = Instant::now() + Duration::from_millis(expires_ms + 350);
        let mut msgs = Vec::with_capacity(batch_size.min(64));

        while msgs.len() < batch_size && Instant::now() < deadline {
            match self.read_frame()? {
                Some(msg) if msg.subject == "__STATUS_404" || msg.subject == "__STATUS_408" => {
                    break;
                }
                Some(msg) if !msg.subject.starts_with("__STATUS_") => {
                    msgs.push(msg);
                }
                _ => {}
            }
        }

        let _ = self.send_cmd(format!("UNSUB {}\r\n", sid).as_bytes());
        Ok(msgs)
    }

    pub fn ack(&mut self, reply_to: &str) -> Result<(), String> {
        if reply_to.is_empty() {
            return Ok(());
        }
        self.publish_raw(reply_to, None, b"+ACK")
    }

    pub fn nak_with_delay(&mut self, reply_to: &str, delay_ms: u64) -> Result<(), String> {
        if reply_to.is_empty() {
            return Ok(());
        }
        let body = format!("-NAK {{\"delay\":{}}}", delay_ms * 1_000_000);
        self.publish_raw(reply_to, None, body.as_bytes())
    }

    pub fn term(&mut self, reply_to: &str) -> Result<(), String> {
        if reply_to.is_empty() {
            return Ok(());
        }
        self.publish_raw(reply_to, None, b"+TERM")
    }

    pub fn consumer_pending(&mut self, stream: &str, consumer: &str) -> u64 {
        let info_subj = format!("$JS.API.CONSUMER.INFO.{}.{}", stream, consumer);
        if let Ok(info) = self.request_json(&info_subj, &json!({}), 1500) {
            let pending = info.get("num_pending").and_then(|v| v.as_u64()).unwrap_or(0);
            let ack_pending = info.get("num_ack_pending").and_then(|v| v.as_u64()).unwrap_or(0);
            return pending + ack_pending;
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_msg_and_hmsg_control_lines() {
        let f1 = parse_control_line("MSG rastro.telemetry.syslog 12 _INBOX.reply 42\r\n").expect("MSG");
        assert!(!f1.is_hmsg);
        assert_eq!(f1.subject, "rastro.telemetry.syslog");
        assert_eq!(f1.reply_to, "_INBOX.reply");
        assert_eq!(f1.total_len, 42);

        let f2 = parse_control_line("HMSG $JS.ACK.RASTRO_TELEMETRY.ch_ingestor.1 99 36 120\r\n").expect("HMSG");
        assert!(f2.is_hmsg);
        assert_eq!(f2.hdr_len, 36);
        assert_eq!(f2.total_len, 120);

        assert_eq!(extract_nats_status(b"NATS/1.0 404 No Messages\r\n\r\n"), Some(404));
        assert_eq!(extract_nats_status(b"NATS/1.0 408 Request Timeout\r\n\r\n"), Some(408));
    }

    #[test]
    fn test_exponential_backoff_and_dlq_envelope() {
        assert_eq!(compute_backoff_ms(0, 200, 5000), 200);
        assert_eq!(compute_backoff_ms(1, 200, 5000), 400);
        assert_eq!(compute_backoff_ms(2, 200, 5000), 800);
        assert_eq!(compute_backoff_ms(10, 200, 5000), 5000);

        let env = build_dlq_envelope("2026-12-17T02:00:00Z", "rastro.telemetry.syslog", "bad json", b"{bad");
        let parsed: Value = serde_json::from_slice(&env).expect("valid dlq json");
        assert_eq!(parsed["orig_subject"], "rastro.telemetry.syslog");
        assert_eq!(parsed["reason"], "bad json");
        assert_eq!(parsed["raw_preview"], "{bad");
    }
}
