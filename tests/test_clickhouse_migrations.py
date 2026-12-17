import importlib.util
import os

import pytest

MIGRATE_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "clickhouse", "migrate.py"))
MIGRATIONS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "clickhouse", "migrations"))

_spec = importlib.util.spec_from_file_location("ch_migrate", MIGRATE_PATH)
ch_migrate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ch_migrate)


class _FakeClickHouse:
    def __init__(self):
        self.executed: list[str] = []
        self.applied: list[dict] = []

    def execute(self, sql: str) -> str:
        self.executed.append(sql)
        return ""

    def query_json(self, _sql: str) -> list[dict]:
        return list(self.applied)

    def insert_row(self, _table: str, row: dict) -> None:
        self.applied.append(row)


def test_split_sql_statements_ignores_comments_and_quoted_semicolons():
    sql = """
    -- Comment with semicolon; inside
    CREATE TABLE IF NOT EXISTS rastrosoc.t (x String DEFAULT 'a;b') ENGINE = MergeTree ORDER BY x;
    /* Block comment ; ignored */
    ALTER TABLE rastrosoc.t ADD COLUMN IF NOT EXISTS y UInt8 DEFAULT 1;
    """
    stmts = ch_migrate.split_sql_statements(sql)
    assert len(stmts) == 2
    assert "'a;b'" in stmts[0]
    assert stmts[1].startswith("ALTER TABLE")


def test_discover_and_idempotent_migration_runner():
    migrations = ch_migrate.discover_migrations(MIGRATIONS_DIR)
    assert [m[0] for m in migrations] == [1, 2, 3, 4]
    for _, _, _, text in migrations:
        assert len(ch_migrate.split_sql_statements(text)) >= 1

    fake = _FakeClickHouse()

    dry = ch_migrate.run_migrations(migrations_dir=MIGRATIONS_DIR, dry_run=True, client=fake)
    assert dry["newly_applied_count"] == 4
    assert len(fake.applied) == 0

    first = ch_migrate.run_migrations(migrations_dir=MIGRATIONS_DIR, client=fake)
    assert first["newly_applied_count"] == 4
    assert len(fake.applied) == 4
    exec_count_after_first = len(fake.executed)

    # Re-running must be idempotent (0 newly applied, only tracking table ensure executes)
    second = ch_migrate.run_migrations(migrations_dir=MIGRATIONS_DIR, client=fake)
    assert second["newly_applied_count"] == 0
    assert second["already_applied"] == 4
    assert len(fake.executed) == exec_count_after_first + 2

    # Checksum tamper detection
    fake.applied[0]["checksum"] = "deadbeef"
    with pytest.raises(RuntimeError, match="Checksum mismatch"):
        ch_migrate.run_migrations(migrations_dir=MIGRATIONS_DIR, client=fake)
