#!/usr/bin/env python3
"""Idempotent numbered ClickHouse schema migration runner for RastroSOC."""
import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

import requests

DEFAULT_CH_URL = os.environ.get("RASTRO_CH_URL", "http://127.0.0.1:8123/")
DEFAULT_MIGRATIONS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "migrations")
MIGRATION_FILE_RE = re.compile(r"^(\d+)_([a-zA-Z0-9_-]+)\.sql$")


def split_sql_statements(sql_text: str) -> list[str]:
    """Split multi-statement SQL cleanly on top-level semicolons outside strings and comments."""
    statements: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(sql_text)
    in_sq = False
    in_dq = False
    in_bt = False

    while i < n:
        ch = sql_text[i]
        nxt = sql_text[i + 1] if i + 1 < n else ""

        # Line comment `-- ...` outside quotes
        if not in_sq and not in_dq and not in_bt and ch == "-" and nxt == "-":
            while i < n and sql_text[i] != "\n":
                i += 1
            continue

        # Block comment `/* ... */` outside quotes
        if not in_sq and not in_dq and not in_bt and ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (sql_text[i] == "*" and sql_text[i + 1] == "/"):
                i += 1
            i += 2
            continue

        if ch == "\\" and (in_sq or in_dq):
            buf.append(ch)
            if nxt:
                buf.append(nxt)
                i += 2
                continue

        if ch == "'" and not in_dq and not in_bt:
            in_sq = not in_sq
        elif ch == '"' and not in_sq and not in_bt:
            in_dq = not in_dq
        elif ch == "`" and not in_sq and not in_dq:
            in_bt = not in_bt
        elif ch == ";" and not in_sq and not in_dq and not in_bt:
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf = []
            i += 1
            continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


def discover_migrations(migrations_dir: str) -> list[tuple[int, str, str, str]]:
    """Return sorted list of (version, filename, checksum_sha256, sql_text)."""
    if not os.path.isdir(migrations_dir):
        raise FileNotFoundError(f"Migrations directory not found: {migrations_dir}")
    out: list[tuple[int, str, str, str]] = []
    seen_versions: dict[int, str] = {}
    for fname in sorted(os.listdir(migrations_dir)):
        m = MIGRATION_FILE_RE.fullmatch(fname)
        if not m:
            continue
        ver = int(m.group(1))
        if ver in seen_versions:
            raise ValueError(f"Duplicate migration version {ver:04d}: {seen_versions[ver]} and {fname}")
        seen_versions[ver] = fname
        fpath = os.path.join(migrations_dir, fname)
        with open(fpath, "r", encoding="utf-8") as f:
            content = f.read()
        checksum = hashlib.sha256(content.encode("utf-8")).hexdigest()
        out.append((ver, fname, checksum, content))
    out.sort(key=lambda item: item[0])
    return out


class ClickHouseClient:
    """Thin HTTP client for ClickHouse DDL/query/insert execution."""

    def __init__(self, ch_url: str = DEFAULT_CH_URL, timeout: float = 30.0):
        self.ch_url = ch_url.rstrip("/") + "/"
        self.timeout = timeout
        self.sess = requests.Session()

    def execute(self, sql: str) -> str:
        r = self.sess.post(self.ch_url, data=sql.encode("utf-8"), timeout=self.timeout)
        if r.status_code != 200:
            raise RuntimeError(f"ClickHouse error HTTP {r.status_code}: {r.text[:400]} (SQL: {sql[:120]})")
        return r.text

    def query_json(self, sql: str) -> list[dict]:
        q = f"{sql.strip()} FORMAT JSON"
        r = self.sess.post(self.ch_url, params={"query": q}, timeout=self.timeout)
        if r.status_code != 200:
            raise RuntimeError(f"ClickHouse query error HTTP {r.status_code}: {r.text[:400]}")
        return (r.json() or {}).get("data") or []

    def insert_row(self, table: str, row: dict) -> None:
        payload = json.dumps(row, ensure_ascii=False) + "\n"
        r = self.sess.post(
            self.ch_url,
            params={"query": f"INSERT INTO {table} FORMAT JSONEachRow"},
            data=payload.encode("utf-8"),
            timeout=self.timeout,
        )
        if r.status_code != 200:
            raise RuntimeError(f"ClickHouse insert error HTTP {r.status_code}: {r.text[:400]}")


def ensure_tracking_table(client: ClickHouseClient) -> None:
    client.execute("CREATE DATABASE IF NOT EXISTS rastrosoc")
    client.execute(
        """
        CREATE TABLE IF NOT EXISTS rastrosoc.schema_migrations
        (
            `version` UInt32,
            `name` String,
            `checksum` String,
            `applied_at` DateTime64(3, 'UTC') DEFAULT now64(3)
        )
        ENGINE = MergeTree
        ORDER BY (version)
        SETTINGS index_granularity = 8192
        """
    )


def get_applied_migrations(client: ClickHouseClient) -> dict[int, dict]:
    rows = client.query_json(
        "SELECT version, name, checksum, toString(applied_at) AS applied_at FROM rastrosoc.schema_migrations ORDER BY version ASC"
    )
    return {int(r["version"]): r for r in rows}


def run_migrations(
    ch_url: str = DEFAULT_CH_URL,
    migrations_dir: str = DEFAULT_MIGRATIONS_DIR,
    dry_run: bool = False,
    status_only: bool = False,
    client: ClickHouseClient | None = None,
) -> dict:
    """Apply pending numbered SQL migrations idempotently and return summary dict."""
    migrations = discover_migrations(migrations_dir)
    ch = client or ClickHouseClient(ch_url=ch_url)

    ensure_tracking_table(ch)
    applied = get_applied_migrations(ch)

    for ver, fname, checksum, _ in migrations:
        if ver in applied:
            prev_chk = str(applied[ver].get("checksum") or "")
            if prev_chk and prev_chk != checksum:
                raise RuntimeError(
                    f"Checksum mismatch for already-applied migration {fname} (expected {prev_chk}, disk {checksum})"
                )

    pending = [m for m in migrations if m[0] not in applied]
    if status_only:
        return {
            "ok": True,
            "applied_count": len(applied),
            "pending_count": len(pending),
            "applied": [{"version": v, "name": applied[v]["name"], "applied_at": applied[v]["applied_at"]} for v in sorted(applied)],
            "pending": [m[1] for m in pending],
        }

    newly_applied: list[str] = []
    for ver, fname, checksum, sql_text in pending:
        stmts = split_sql_statements(sql_text)
        if dry_run:
            newly_applied.append(f"{fname} (dry-run: {len(stmts)} statements)")
            continue
        for stmt in stmts:
            ch.execute(stmt)
        ch.insert_row(
            "rastrosoc.schema_migrations",
            {
                "version": ver,
                "name": fname,
                "checksum": checksum,
                "applied_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            },
        )
        newly_applied.append(fname)

    return {
        "ok": True,
        "dry_run": dry_run,
        "total_discovered": len(migrations),
        "already_applied": len(applied),
        "newly_applied_count": len(newly_applied),
        "newly_applied": newly_applied,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="RastroSOC ClickHouse Schema Migration Runner")
    ap.add_argument("--ch-url", default=DEFAULT_CH_URL, help="ClickHouse HTTP base URL")
    ap.add_argument("--migrations-dir", default=DEFAULT_MIGRATIONS_DIR, help="Path to numbered *.sql migrations")
    ap.add_argument("--dry-run", action="store_true", help="Report pending migrations without executing")
    ap.add_argument("--status", action="store_true", help="Print applied and pending migration status")
    args = ap.parse_args()

    res = run_migrations(
        ch_url=args.ch_url,
        migrations_dir=args.migrations_dir,
        dry_run=args.dry_run,
        status_only=args.status,
    )
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
