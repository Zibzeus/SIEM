#!/usr/bin/env python3
"""Pure-Python NATS JetStream client & durable SQLite/ClickHouse async job ledger for RastroSOC."""
import json
import os
import socket
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from typing import Any

import requests

STREAM_TELEMETRY = "RASTRO_TELEMETRY"
STREAM_JOBS = "RASTRO_JOBS"
STREAM_DLQ = "RASTRO_DLQ"
CONSUMER_WORKER = "rastro_worker"
DEFAULT_NATS_URL = "127.0.0.1:4222"
DEFAULT_NATS_MON_URL = "http://127.0.0.1:8222"
ASYNC_JOBS_DB_PATH = "/var/lib/rastrosoc/async_jobs.db"


def _nats_addr() -> str:
    return (os.environ.get("RASTRO_NATS_URL") or DEFAULT_NATS_URL).strip()


def _nats_mon_url() -> str:
    return (os.environ.get("RASTRO_NATS_MON_URL") or DEFAULT_NATS_MON_URL).strip().rstrip("/")


def is_nats_configured() -> bool:
    addr = _nats_addr().lower()
    return bool(addr and addr != "disabled")


def _jobs_db_path() -> str:
    return os.environ.get("RASTRO_JOBS_DB") or ASYNC_JOBS_DB_PATH


def _jobs_conn() -> sqlite3.Connection:
    path = _jobs_db_path()
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    conn = sqlite3.connect(path, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS async_jobs (
            job_id TEXT PRIMARY KEY,
            job_type TEXT NOT NULL,
            status TEXT NOT NULL,
            actor TEXT NOT NULL DEFAULT 'admin',
            payload_json TEXT NOT NULL DEFAULT '{}',
            result_json TEXT NOT NULL DEFAULT '{}',
            error TEXT NOT NULL DEFAULT '',
            attempts INTEGER NOT NULL DEFAULT 0,
            duration_ms INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    return conn


def _utc_now_ms() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _parse_host_port(addr: str) -> tuple[str, int]:
    cleaned = addr.replace("nats://", "").strip()
    if ":" in cleaned:
        host, port_s = cleaned.rsplit(":", 1)
        return host.strip() or "127.0.0.1", int(port_s)
    return cleaned or "127.0.0.1", 4222


class NatsJsClient:
    """Synchronous NATS + JetStream wire-protocol TCP client (supports MSG, HMSG, PubAck, ACK/NAK/TERM)."""

    def __init__(self, sock: socket.socket, client_name: str = "rastrosoc-api"):
        self.sock = sock
        self._buf = bytearray()
        self._seq = 1
        self._inbox_prefix = f"_INBOX.rspy.{os.getpid()}.{uuid.uuid4().hex[:8]}"
        self._handshake(client_name)

    @classmethod
    def connect(cls, addr: str | None = None, client_name: str = "rastrosoc-api", timeout: float = 3.0) -> "NatsJsClient":
        target = addr or _nats_addr()
        host, port = _parse_host_port(target)
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        return cls(sock, client_name=client_name)

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()

    def _read_line(self) -> str:
        while True:
            idx = self._buf.find(b"\r\n")
            if idx != -1:
                line = bytes(self._buf[:idx]).decode("utf-8", errors="replace")
                del self._buf[: idx + 2]
                return line
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("NATS connection closed by peer")
            self._buf.extend(chunk)

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("NATS EOF reading payload")
            self._buf.extend(chunk)
        data = bytes(self._buf[:n])
        del self._buf[:n]
        return data

    def _handshake(self, client_name: str) -> None:
        info = self._read_line()
        if not info.startswith("INFO "):
            raise RuntimeError(f"Invalid NATS INFO banner: {info[:120]}")
        cfg = json.dumps(
            {
                "verbose": False,
                "pedantic": False,
                "tls_required": False,
                "name": client_name,
                "lang": "python",
                "version": "2.0.0",
                "protocol": 1,
                "headers": True,
                "no_responders": True,
            },
            separators=(",", ":"),
        )
        self.sock.sendall(f"CONNECT {cfg}\r\nPING\r\n".encode("utf-8"))
        while True:
            ln = self._read_line().strip()
            if ln == "PONG":
                return
            if ln == "PING":
                self.sock.sendall(b"PONG\r\n")
            elif ln.startswith("-ERR"):
                raise RuntimeError(f"NATS handshake error: {ln}")

    def _next_inbox(self) -> tuple[str, int]:
        self._seq += 1
        sid = self._seq
        return f"{self._inbox_prefix}.{sid}", sid

    def _publish_raw(self, subject: str, reply_to: str | None, payload: bytes) -> None:
        if reply_to:
            hdr = f"PUB {subject} {reply_to} {len(payload)}\r\n".encode("utf-8")
        else:
            hdr = f"PUB {subject} {len(payload)}\r\n".encode("utf-8")
        self.sock.sendall(hdr + payload + b"\r\n")

    def _read_frame(self) -> tuple[str, str, bytes] | None:
        try:
            line = self._read_line()
        except TimeoutError:
            return None
        tr = line.strip()
        if not tr or tr in ("+OK", "PONG"):
            return None
        if tr == "PING":
            self.sock.sendall(b"PONG\r\n")
            return None
        if tr.startswith("-ERR"):
            raise RuntimeError(f"NATS error: {tr}")
        parts = tr.split()
        if parts[0] == "MSG" and len(parts) in (4, 5):
            subj = parts[1]
            reply = parts[3] if len(parts) == 5 else ""
            nbytes = int(parts[-1])
            raw = self._read_exact(nbytes + 2)[:nbytes]
            return subj, reply, raw
        if parts[0] == "HMSG" and len(parts) in (5, 6):
            subj = parts[1]
            reply = parts[3] if len(parts) == 6 else ""
            hlen = int(parts[-2])
            tlen = int(parts[-1])
            raw = self._read_exact(tlen + 2)[:tlen]
            hdrs = raw[:hlen].decode("utf-8", errors="ignore")
            first_hdr = hdrs.splitlines()[0] if hdrs else ""
            if first_hdr.startswith("NATS/1.0 "):
                code = first_hdr.split()[1]
                if code in ("404", "408", "503"):
                    return f"__STATUS_{code}", reply, b""
            return subj, reply, raw[hlen:]
        return None

    def request_json(self, subject: str, body: dict, timeout: float = 3.0) -> dict:
        inbox, sid = self._next_inbox()
        self.sock.sendall(f"SUB {inbox} {sid}\r\n".encode("utf-8"))
        self._publish_raw(subject, inbox, json.dumps(body, separators=(",", ":")).encode("utf-8"))
        old_t = self.sock.gettimeout()
        self.sock.settimeout(min(timeout, 0.5))
        deadline = time.monotonic() + timeout
        try:
            while time.monotonic() < deadline:
                fr = self._read_frame()
                if fr is None:
                    continue
                subj, _rep, payload = fr
                if subj == "__STATUS_503":
                    raise RuntimeError("NATS JetStream no responders")
                if not subj.startswith("__STATUS_"):
                    return json.loads(payload.decode("utf-8"))
            raise TimeoutError(f"NATS request timeout on {subject}")
        finally:
            try:
                self.sock.settimeout(old_t)
                self.sock.sendall(f"UNSUB {sid}\r\n".encode("utf-8"))
            except Exception:
                pass

    def ensure_stream(self, name: str, subjects: list[str], workqueue: bool = False, max_bytes: int = 1024 * 1024 * 1024) -> None:
        try:
            info = self.request_json(f"$JS.API.STREAM.INFO.{name}", {}, timeout=2.0)
            if isinstance(info, dict) and info.get("config"):
                return
        except Exception:
            pass
        resp = self.request_json(
            f"$JS.API.STREAM.CREATE.{name}",
            {
                "name": name,
                "subjects": subjects,
                "retention": "workqueue" if workqueue else "limits",
                "storage": "file",
                "max_msgs": -1,
                "max_bytes": max_bytes,
                "max_age": 7 * 24 * 3600 * 1_000_000_000,
                "discard": "old",
                "num_replicas": 1,
            },
            timeout=3.0,
        )
        if resp.get("error"):
            raise RuntimeError(f"Create stream {name} failed: {resp['error']}")

    def ensure_pull_consumer(self, stream: str, durable: str, max_deliver: int = 5) -> None:
        try:
            info = self.request_json(f"$JS.API.CONSUMER.INFO.{stream}.{durable}", {}, timeout=2.0)
            if isinstance(info, dict) and info.get("config"):
                return
        except Exception:
            pass
        resp = self.request_json(
            f"$JS.API.CONSUMER.CREATE.{stream}.{durable}",
            {
                "stream_name": stream,
                "durable_name": durable,
                "config": {
                    "durable_name": durable,
                    "ack_policy": "explicit",
                    "deliver_policy": "all",
                    "replay_policy": "instant",
                    "ack_wait": 120_000_000_000,
                    "max_deliver": max_deliver,
                    "max_ack_pending": 256,
                },
            },
            timeout=3.0,
        )
        if resp.get("error"):
            raise RuntimeError(f"Create consumer {stream}/{durable} failed: {resp['error']}")

    def publish_js(self, subject: str, payload: bytes, timeout: float = 3.0) -> int:
        inbox, sid = self._next_inbox()
        self.sock.sendall(f"SUB {inbox} {sid}\r\n".encode("utf-8"))
        self._publish_raw(subject, inbox, payload)
        old_t = self.sock.gettimeout()
        self.sock.settimeout(min(timeout, 0.5))
        deadline = time.monotonic() + timeout
        try:
            while time.monotonic() < deadline:
                fr = self._read_frame()
                if fr is None:
                    continue
                subj, _rep, body = fr
                if not subj.startswith("__STATUS_"):
                    ack = json.loads(body.decode("utf-8"))
                    if ack.get("error"):
                        raise RuntimeError(f"JetStream PubAck error: {ack['error']}")
                    return int(ack.get("seq") or 0)
            raise TimeoutError(f"JetStream PubAck timeout on {subject}")
        finally:
            try:
                self.sock.settimeout(old_t)
                self.sock.sendall(f"UNSUB {sid}\r\n".encode("utf-8"))
            except Exception:
                pass

    def fetch_batch(self, stream: str, consumer: str, batch: int = 4, expires_ms: int = 1500) -> list[tuple[str, str, bytes]]:
        inbox, sid = self._next_inbox()
        self.sock.sendall(f"SUB {inbox} {sid}\r\n".encode("utf-8"))
        req = json.dumps({"batch": batch, "expires": expires_ms * 1_000_000}, separators=(",", ":")).encode("utf-8")
        self._publish_raw(f"$JS.API.CONSUMER.MSG.NEXT.{stream}.{consumer}", inbox, req)
        old_t = self.sock.gettimeout()
        self.sock.settimeout(0.35)
        deadline = time.monotonic() + (expires_ms / 1000.0) + 0.5
        msgs: list[tuple[str, str, bytes]] = []
        try:
            while len(msgs) < batch and time.monotonic() < deadline:
                fr = self._read_frame()
                if fr is None:
                    continue
                subj, rep, body = fr
                if subj in ("__STATUS_404", "__STATUS_408"):
                    break
                if not subj.startswith("__STATUS_"):
                    msgs.append((subj, rep, body))
            return msgs
        finally:
            try:
                self.sock.settimeout(old_t)
                self.sock.sendall(f"UNSUB {sid}\r\n".encode("utf-8"))
            except Exception:
                pass

    def ack(self, reply_to: str) -> None:
        if reply_to:
            self._publish_raw(reply_to, None, b"+ACK")

    def nak_with_delay(self, reply_to: str, delay_ms: int = 1000) -> None:
        if reply_to:
            self._publish_raw(reply_to, None, f'-NAK {{"delay":{int(delay_ms) * 1_000_000}}}'.encode("utf-8"))

    def term(self, reply_to: str) -> None:
        if reply_to:
            self._publish_raw(reply_to, None, b"+TERM")


def ensure_streams(addr: str | None = None) -> bool:
    if not is_nats_configured():
        return False
    with NatsJsClient.connect(addr=addr, client_name="rastro-bootstrap") as client:
        client.ensure_stream(STREAM_TELEMETRY, ["rastro.telemetry.>"], workqueue=False, max_bytes=4 * 1024 * 1024 * 1024)
        client.ensure_stream(STREAM_DLQ, ["rastro.dlq.>"], workqueue=False, max_bytes=512 * 1024 * 1024)
        client.ensure_stream(STREAM_JOBS, ["rastro.jobs.>"], workqueue=True, max_bytes=256 * 1024 * 1024)
        client.ensure_pull_consumer(STREAM_JOBS, CONSUMER_WORKER, max_deliver=4)
    return True


def publish_telemetry(subject: str, rows: list[dict], addr: str | None = None) -> tuple[bool, int]:
    """Publish normalized telemetry rows durably to NATS JetStream; returns (ok, count)."""
    if not rows or not is_nats_configured():
        return False, 0
    try:
        with NatsJsClient.connect(addr=addr, client_name="rastro-api-telemetry", timeout=2.5) as client:
            client.ensure_stream(STREAM_TELEMETRY, ["rastro.telemetry.>"], workqueue=False, max_bytes=4 * 1024 * 1024 * 1024)
            sent = 0
            for r in rows:
                payload = json.dumps(r, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                client.publish_js(subject, payload, timeout=2.5)
                sent += 1
            return True, sent
    except Exception:
        return False, 0


def _mirror_job_clickhouse(ch_insert_fn: Any, rec: dict) -> None:
    if not ch_insert_fn:
        return
    try:
        ch_insert_fn("rastrosoc.async_jobs", [rec])
    except Exception:
        pass


def publish_job(
    job_type: str,
    payload: dict,
    actor: str = "admin",
    ch_insert_fn: Any = None,
    addr: str | None = None,
) -> dict:
    """Persist QUEUED async job record and enqueue durably onto NATS JetStream RASTRO_JOBS."""
    if not is_nats_configured():
        raise RuntimeError("NATS JetStream is disabled or not configured")
    job_id = "job-" + uuid.uuid4().hex[:12]
    now_s = _utc_now_ms()
    rec = {
        "job_id": job_id,
        "job_type": str(job_type or "").strip(),
        "status": "QUEUED",
        "actor": str(actor or "admin"),
        "payload_json": json.dumps(payload or {}, ensure_ascii=False),
        "result_json": "{}",
        "error": "",
        "attempts": 0,
        "duration_ms": 0,
        "created_at": now_s,
        "updated_at": now_s,
    }

    conn = _jobs_conn()
    try:
        conn.execute(
            """
            INSERT INTO async_jobs (
                job_id, job_type, status, actor, payload_json, result_json, error,
                attempts, duration_ms, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec["job_id"], rec["job_type"], rec["status"], rec["actor"],
                rec["payload_json"], rec["result_json"], rec["error"],
                rec["attempts"], rec["duration_ms"], rec["created_at"], rec["updated_at"],
            ),
        )
    finally:
        conn.close()
    _mirror_job_clickhouse(ch_insert_fn, rec)

    msg_body = json.dumps({"job_id": job_id, "job_type": rec["job_type"], "actor": rec["actor"], "payload": payload or {}}, ensure_ascii=False).encode("utf-8")
    with NatsJsClient.connect(addr=addr, client_name="rastro-api-jobs", timeout=3.0) as client:
        client.ensure_stream(STREAM_JOBS, ["rastro.jobs.>"], workqueue=True, max_bytes=256 * 1024 * 1024)
        client.ensure_pull_consumer(STREAM_JOBS, CONSUMER_WORKER, max_deliver=4)
        client.publish_js(f"rastro.jobs.{rec['job_type']}", msg_body, timeout=3.0)

    return _decode_job_row(rec)


def update_job_status(
    job_id: str,
    status: str,
    result: Any = None,
    error: str = "",
    duration_ms: int = 0,
    attempts: int = 1,
    ch_insert_fn: Any = None,
) -> dict | None:
    now_s = _utc_now_ms()
    res_json = json.dumps(result if result is not None else {}, ensure_ascii=False)
    conn = _jobs_conn()
    try:
        conn.execute(
            """
            UPDATE async_jobs
            SET status = ?, result_json = ?, error = ?, duration_ms = ?, attempts = ?, updated_at = ?
            WHERE job_id = ?
            """,
            (str(status).upper(), res_json, str(error or "")[:2000], int(duration_ms), int(attempts), now_s, job_id),
        )
        row = conn.execute("SELECT * FROM async_jobs WHERE job_id = ?", (job_id,)).fetchone()
        if not row:
            return None
        raw_rec = dict(row)
    finally:
        conn.close()
    _mirror_job_clickhouse(ch_insert_fn, raw_rec)
    return _decode_job_row(raw_rec)


def _decode_job_row(row: dict) -> dict:
    out = dict(row)
    for src_k, dst_k in (("payload_json", "payload"), ("result_json", "result")):
        try:
            out[dst_k] = json.loads(out.get(src_k) or "{}")
        except Exception:
            out[dst_k] = {}
    return out


def get_job(job_id: str) -> dict | None:
    conn = _jobs_conn()
    try:
        row = conn.execute("SELECT * FROM async_jobs WHERE job_id = ?", (str(job_id or "").strip(),)).fetchone()
        return _decode_job_row(dict(row)) if row else None
    finally:
        conn.close()


def list_jobs(status: str = "", job_type: str = "", limit: int = 50) -> list[dict]:
    lim = max(1, min(200, int(limit)))
    clauses = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status.strip().upper())
    if job_type:
        clauses.append("job_type = ?")
        params.append(job_type.strip())
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    conn = _jobs_conn()
    try:
        rows = conn.execute(
            f"SELECT * FROM async_jobs{where} ORDER BY created_at DESC LIMIT ?",  # nosec B608 - internal SQLite query with parameterized ? values
            (*params, lim),
        ).fetchall()
        return [_decode_job_row(dict(r)) for r in rows]
    finally:
        conn.close()


def nats_health() -> dict:
    """Inspect live NATS JetStream status via monitoring HTTP API (falls back to TCP ping)."""
    if not is_nats_configured():
        return {"enabled": False, "connected": False}
    try:
        r = requests.get(f"{_nats_mon_url()}/jsz", params={"streams": "true"}, timeout=0.6)
        if r.status_code == 200:
            data = r.json() or {}
            streams = {}
            for acc in (data.get("account_details") or []):
                for st in (acc.get("stream_detail") or []):
                    nm = st.get("name")
                    st_state = st.get("state") or {}
                    if nm:
                        streams[nm] = {
                            "messages": st_state.get("messages", 0),
                            "bytes": st_state.get("bytes", 0),
                            "consumers": st_state.get("consumer_count", 0),
                        }
            return {
                "enabled": True,
                "connected": True,
                "jetstream": True,
                "messages": data.get("messages", 0),
                "bytes": data.get("bytes", 0),
                "streams": streams,
            }
    except Exception:
        pass
    try:
        with NatsJsClient.connect(timeout=0.6):
            return {"enabled": True, "connected": True, "jetstream": True, "streams": {}}
    except Exception as exc:
        return {"enabled": True, "connected": False, "error": str(exc)}
