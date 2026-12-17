import json
import socket
import threading
import time

import pytest

import api.deps as deps
import app as backend_app
import nats_bus
import pqc_engine
import rastro_auth
import worker_daemon


class _MockNatsJsServer:
    """Minimal pure-TCP NATS + JetStream server for unit/integration tests."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.addr = f"127.0.0.1:{self.port}"
        self._stop = False
        self.streams: set[str] = set()
        self.consumers: set[str] = set()
        self.seq = 0
        self.queued_msgs: list[tuple[str, bytes]] = []
        self.published: list[tuple[str, bytes]] = []
        self.ack_actions: list[tuple[str, str]] = []
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except Exception:
            pass

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _send_msg(self, conn: socket.socket, sid: int, subject: str, payload: bytes, reply: str = ""):
        if reply:
            hdr = f"MSG {subject} {sid} {reply} {len(payload)}\r\n".encode("utf-8")
        else:
            hdr = f"MSG {subject} {sid} {len(payload)}\r\n".encode("utf-8")
        conn.sendall(hdr + payload + b"\r\n")

    def _send_hmsg_status(self, conn: socket.socket, sid: int, subject: str, code: int = 404):
        hdr_bytes = f"NATS/1.0 {code}\r\n\r\n".encode("utf-8")
        line = f"HMSG {subject} {sid} {len(hdr_bytes)} {len(hdr_bytes)}\r\n".encode("utf-8")
        conn.sendall(line + hdr_bytes + b"\r\n")

    def _handle_conn(self, conn: socket.socket):
        conn.settimeout(0.5)
        subs: dict[str, int] = {}
        buf = bytearray()
        info = json.dumps(
            {
                "server_id": "MOCKNATS",
                "version": "2.10.24",
                "proto": 1,
                "headers": True,
                "jetstream": True,
                "max_payload": 1048576,
            }
        )
        try:
            conn.sendall(f"INFO {info}\r\n".encode("utf-8"))
            while not self._stop:
                idx = buf.find(b"\r\n")
                if idx == -1:
                    try:
                        chunk = conn.recv(65536)
                    except TimeoutError:
                        continue
                    if not chunk:
                        break
                    buf.extend(chunk)
                    continue

                line = bytes(buf[:idx]).decode("utf-8", errors="replace")
                del buf[: idx + 2]
                if not line:
                    continue
                parts = line.split()
                op = parts[0].upper()

                if op == "PING":
                    conn.sendall(b"PONG\r\n")
                elif op == "CONNECT":
                    continue
                elif op == "SUB" and len(parts) >= 3:
                    subj = parts[1]
                    sid = int(parts[-1])
                    subs[subj] = sid
                elif op == "UNSUB" and len(parts) >= 2:
                    sid = int(parts[1])
                    subs = {k: v for k, v in subs.items() if v != sid}
                elif op == "PUB" and len(parts) in (3, 4):
                    subj = parts[1]
                    reply = parts[2] if len(parts) == 4 else ""
                    nbytes = int(parts[-1])
                    while len(buf) < nbytes + 2:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        buf.extend(chunk)
                    payload = bytes(buf[:nbytes])
                    del buf[: nbytes + 2]
                    self._dispatch_pub(conn, subs, subj, reply, payload)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _dispatch_pub(self, conn: socket.socket, subs: dict[str, int], subj: str, reply: str, payload: bytes):
        with self._lock:
            if subj.startswith("$JS.API.STREAM.INFO."):
                name = subj.split(".")[-1]
                resp = {"config": {"name": name}} if name in self.streams else {"error": {"code": 404, "description": "stream not found"}}
                if reply in subs:
                    self._send_msg(conn, subs[reply], reply, json.dumps(resp).encode("utf-8"))
                return

            if subj.startswith("$JS.API.STREAM.CREATE."):
                name = subj.split(".")[-1]
                self.streams.add(name)
                if reply in subs:
                    self._send_msg(conn, subs[reply], reply, json.dumps({"config": {"name": name}}).encode("utf-8"))
                return

            if subj.startswith("$JS.API.CONSUMER.INFO."):
                key = subj[len("$JS.API.CONSUMER.INFO."):]
                resp = {"config": {"durable_name": key}} if key in self.consumers else {"error": {"code": 404, "description": "consumer not found"}}
                if reply in subs:
                    self._send_msg(conn, subs[reply], reply, json.dumps(resp).encode("utf-8"))
                return

            if subj.startswith("$JS.API.CONSUMER.CREATE."):
                key = subj[len("$JS.API.CONSUMER.CREATE."):]
                self.consumers.add(key)
                if reply in subs:
                    self._send_msg(conn, subs[reply], reply, json.dumps({"config": {"durable_name": key}}).encode("utf-8"))
                return

            if subj.startswith("$JS.API.CONSUMER.MSG.NEXT."):
                if reply in subs:
                    req_obj = {}
                    try:
                        req_obj = json.loads(payload.decode("utf-8"))
                    except Exception:
                        pass
                    want_batch = max(1, int(req_obj.get("batch") or 1))
                    is_jobs = ".RASTRO_JOBS." in subj
                    prefix = "rastro.jobs." if is_jobs else "rastro.telemetry."
                    matching = [m for m in self.queued_msgs if m[0].startswith(prefix)]
                    remaining = [m for m in self.queued_msgs if not m[0].startswith(prefix)]
                    to_send = matching[:want_batch]
                    self.queued_msgs = remaining + matching[want_batch:]
                    if to_send:
                        for m_subj, m_payload in to_send:
                            ack_subj = f"$JS.ACK.RASTRO_JOBS.rastro_worker.1.{self.seq}.1"
                            self._send_msg(conn, subs[reply], m_subj, m_payload, reply=ack_subj)
                    else:
                        self._send_hmsg_status(conn, subs[reply], reply, code=404)
                return

            if subj.startswith("$JS.ACK."):
                self.ack_actions.append((subj, payload.decode("utf-8", errors="replace")))
                return

            self.seq += 1
            self.published.append((subj, payload))
            if subj.startswith("rastro.jobs.") or subj.startswith("rastro.telemetry."):
                self.queued_msgs.append((subj, payload))
            if reply and reply in subs:
                ack = json.dumps({"stream": "RASTRO_MOCK", "seq": self.seq}).encode("utf-8")
                self._send_msg(conn, subs[reply], reply, ack)


def _setup_isolated_env(tmp_path, monkeypatch, nats_addr: str):
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "policy": {"safe_stop": False},
                "rbac": {"admin": {"role": "containment_approver", "tenants": ["*"]}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(deps, "CONFIG_PATH", str(cfg_path))
    monkeypatch.setattr(deps, "AUDIT_LOCK", str(tmp_path / "audit.lock"))
    monkeypatch.setattr(deps, "ch_query", lambda *_a, **_kw: {"data": []})
    monkeypatch.setattr(deps, "ch_insert", lambda *_a, **_kw: True)
    monkeypatch.setattr(deps, "append_audit", lambda *_a, **_kw: "hash123")
    monkeypatch.setattr(rastro_auth, "AUTH_DB_PATH", str(tmp_path / "auth.db"))
    monkeypatch.setenv("RASTRO_JOBS_DB", str(tmp_path / "async_jobs.db"))
    monkeypatch.setenv("RASTRO_NATS_URL", nats_addr)
    monkeypatch.setenv("RASTRO_NATS_MON_URL", "http://127.0.0.1:1")  # force TCP fallback cleanly

    deps._AUTH_INITIALIZED = False
    rastro_auth.ensure_auth_db(default_admin_pass="StrongAdmin!2026")


def test_nats_js_client_handshake_publish_fetch_and_acks(tmp_path, monkeypatch):
    srv = _MockNatsJsServer()
    monkeypatch.setenv("RASTRO_JOBS_DB", str(tmp_path / "async_jobs.db"))
    monkeypatch.setenv("RASTRO_NATS_URL", srv.addr)
    try:
        assert nats_bus.ensure_streams(addr=srv.addr) is True
        assert {"RASTRO_TELEMETRY", "RASTRO_DLQ", "RASTRO_JOBS"}.issubset(srv.streams)

        ok, cnt = nats_bus.publish_telemetry("rastro.telemetry.agent", [{"alert_id": "a1", "ts": "2026-12-17 02:00:00.000"}], addr=srv.addr)
        assert ok is True
        assert cnt == 1

        job = nats_bus.publish_job("pqc_network_scan", {"target": "10.100.31.111", "ports": [443]}, actor="admin", addr=srv.addr)
        assert job["status"] == "QUEUED"

        with nats_bus.NatsJsClient.connect(addr=srv.addr) as client:
            batch = client.fetch_batch("RASTRO_JOBS", "rastro_worker", batch=4, expires_ms=400)
            assert len(batch) >= 1
            for _subj, rep, _raw in batch:
                client.ack(rep)
            # Subsequent fetch receives HMSG NATS/1.0 404 and returns empty cleanly
            empty_batch = client.fetch_batch("RASTRO_JOBS", "rastro_worker", batch=2, expires_ms=300)
            assert empty_batch == []
            client.nak_with_delay("$JS.ACK.RASTRO_JOBS.rastro_worker.1.99.1", delay_ms=500)
            client.term("$JS.ACK.RASTRO_JOBS.rastro_worker.1.100.1")

        time.sleep(0.05)
        acts = [a[1] for a in srv.ack_actions]
        assert any(a == "+ACK" for a in acts)
        assert any(a.startswith("-NAK ") for a in acts)
        assert any(a == "+TERM" for a in acts)
    finally:
        srv.close()


def test_worker_daemon_execute_job(tmp_path, monkeypatch):
    srv = _MockNatsJsServer()
    _setup_isolated_env(tmp_path, monkeypatch, srv.addr)
    seen_ports: list = []

    def _fake_pqc_audit(target, ports=None, **_kw):
        seen_ports.append((target, ports))
        return {"ok": True, "pqc_items_audited": 1, "hybrid_pqc_ready": 1}

    monkeypatch.setattr(pqc_engine, "run_network_pqc_audit", _fake_pqc_audit)
    monkeypatch.setattr(worker_daemon, "ch_query", lambda *_a, **_kw: {"data": []})
    monkeypatch.setattr(worker_daemon, "ch_insert", lambda *_a, **_kw: True)
    monkeypatch.setattr(worker_daemon, "append_audit", lambda *_a, **_kw: "h")

    try:
        j1 = nats_bus.publish_job("pqc_network_scan", {"target": "10.100.31.111", "ports": [443, 8443]}, actor="admin")
        done1 = worker_daemon.execute_job({"job_id": j1["job_id"], "job_type": "pqc_network_scan", "actor": "admin", "payload": {"target": "10.100.31.111", "ports": [443, 8443]}}, attempt=1)
        assert done1["status"] == "COMPLETED"

        j2 = nats_bus.publish_job("pqc_network_scan", {"target": "10.100.31.111", "ports": "443"}, actor="admin")
        done2 = worker_daemon.execute_job({"job_id": j2["job_id"], "job_type": "pqc_network_scan", "actor": "admin", "payload": {"target": "10.100.31.111", "ports": "443"}}, attempt=1)
        assert done2["status"] == "COMPLETED"
        assert seen_ports == [("10.100.31.111", [443, 8443]), ("10.100.31.111", [443])]

        j_bad = nats_bus.publish_job("pqc_network_scan", {}, actor="admin")
        with pytest.raises(ValueError):
            worker_daemon.execute_job({"job_id": j_bad["job_id"], "job_type": "unknown_job", "actor": "admin", "payload": {}}, attempt=1)
        rec = nats_bus.get_job(j_bad["job_id"])
        assert rec is not None and rec["status"] == "FAILED"
    finally:
        srv.close()


def test_jobs_and_async_scan_endpoints(tmp_path, monkeypatch):
    srv = _MockNatsJsServer()
    _setup_isolated_env(tmp_path, monkeypatch, srv.addr)
    client = backend_app.app.test_client()

    try:
        r_login = client.post("/rastro-api/auth/login", json={"username": "admin", "password": "StrongAdmin!2026"})
        assert r_login.status_code == 200

        r_async = client.post("/rastro-api/pqc/scan?async=1", json={"target": "10.100.31.111", "ports": "443"})
        assert r_async.status_code == 202
        body = r_async.get_json()
        assert body["queued"] is True
        job_id = body["job_id"]

        r_detail = client.get(f"/rastro-api/jobs/{job_id}")
        assert r_detail.status_code == 200
        assert r_detail.get_json()["job"]["status"] == "QUEUED"

        r_list = client.get("/rastro-api/jobs")
        assert r_list.status_code == 200
        assert any(j["job_id"] == job_id for j in r_list.get_json()["jobs"])

        r_enq = client.post("/rastro-api/jobs/enqueue", json={"job_type": "report_snapshot", "payload": {"report_type": "unified", "days": 7}})
        assert r_enq.status_code == 202

        r_bad = client.post("/rastro-api/jobs/enqueue", json={"job_type": "nonexistent_type", "payload": {}})
        assert r_bad.status_code == 400

        # When NATS is disabled, async endpoint cleanly returns 503 instead of 500
        monkeypatch.setenv("RASTRO_NATS_URL", "disabled")
        r_down = client.post("/rastro-api/pqc/scan?async=1", json={"target": "10.100.31.111", "ports": "443"})
        assert r_down.status_code == 503
    finally:
        srv.close()


def test_nats_or_ch_insert_publishes_and_falls_back(tmp_path, monkeypatch):
    srv = _MockNatsJsServer()
    monkeypatch.setenv("RASTRO_NATS_URL", srv.addr)
    ch_calls: list = []
    monkeypatch.setattr(deps, "ch_insert", lambda tbl, rows: ch_calls.append((tbl, rows)))

    try:
        with backend_app.app.test_request_context("/"):
            mode1 = deps.nats_or_ch_insert("rastrosoc.alerts", [{"alert_id": "x1", "ts": "2026-12-17 02:00:00.000"}], subject="rastro.telemetry.agent")
            assert mode1 == "nats"
            assert len(ch_calls) == 0
            assert any(s == "rastro.telemetry.agent" for s, _p in srv.published)

            monkeypatch.setenv("RASTRO_NATS_URL", "disabled")
            mode2 = deps.nats_or_ch_insert("rastrosoc.alerts", [{"alert_id": "x2", "ts": "2026-12-17 02:00:01.000"}], subject="rastro.telemetry.agent")
            assert mode2 == "clickhouse"
            assert len(ch_calls) == 1
    finally:
        srv.close()
