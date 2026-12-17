CREATE TABLE IF NOT EXISTS rastrosoc.exposure_assets
(
    `asset_id` String,
    `sensor_id` String,
    `hostname` String,
    `ip` String,
    `os_name` String,
    `platform` LowCardinality(String),
    `arch` LowCardinality(String),
    `source` LowCardinality(String),
    `packages_count` UInt32,
    `open_ports_count` UInt16,
    `cve_critical` UInt16,
    `cve_high` UInt16,
    `cve_medium` UInt16,
    `cve_low` UInt16,
    `kev_count` UInt16,
    `posture_pass` UInt16,
    `posture_fail` UInt16,
    `posture_score` UInt8,
    `exposure_score` UInt8,
    `inventory_hash` String,
    `open_ports_json` String CODEC(ZSTD(3)),
    `packages_sample_json` String CODEC(ZSTD(6)),
    `scanned_at` DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(scanned_at)
ORDER BY (asset_id)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.exposure_findings
(
    `finding_id` String,
    `asset_id` String,
    `sensor_id` String,
    `hostname` String,
    `ip` String,
    `category` LowCardinality(String),
    `cve_id` String,
    `title` String CODEC(ZSTD(3)),
    `package_name` String,
    `installed_version` String,
    `fixed_version` String,
    `severity` LowCardinality(String),
    `cvss_score` Float32,
    `epss_score` Float32,
    `is_kev` UInt8,
    `runtime_exposed` UInt8,
    `priority_score` UInt8,
    `port` UInt16,
    `protocol` LowCardinality(String),
    `evidence` String CODEC(ZSTD(6)),
    `remediation_cmd` String CODEC(ZSTD(3)),
    `status` LowCardinality(String),
    `first_seen` DateTime64(3, 'UTC'),
    `last_seen` DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(last_seen)
ORDER BY (asset_id, finding_id)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.exposure_scans
(
    `scan_id` String,
    `scan_type` LowCardinality(String),
    `target` String,
    `triggered_by` String,
    `status` LowCardinality(String),
    `assets_scanned` UInt32,
    `findings_total` UInt32,
    `critical_high` UInt32,
    `duration_ms` UInt32,
    `summary_json` String CODEC(ZSTD(3)),
    `started_at` DateTime64(3, 'UTC')
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(started_at)
ORDER BY (started_at, scan_id)
TTL toDateTime(started_at) + toIntervalDay(90) DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS rastrosoc.exposure_drifts
(
    `drift_id` String,
    `ts` DateTime64(3, 'UTC'),
    `asset_id` String,
    `hostname` String,
    `ip` String,
    `drift_type` LowCardinality(String),
    `severity` LowCardinality(String),
    `title` String CODEC(ZSTD(3)),
    `details_json` String CODEC(ZSTD(3)),
    `notified` UInt8
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (ts, drift_id)
TTL toDateTime(ts) + toIntervalDay(90) DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS rastrosoc.playbook_runs
(
    `run_id` String,
    `ts` DateTime64(3, 'UTC'),
    `playbook_id` LowCardinality(String),
    `playbook_name` String,
    `trigger_source` LowCardinality(String),
    `trigger_ref` String,
    `status` LowCardinality(String),
    `actions_executed` UInt16,
    `results_json` String CODEC(ZSTD(3)),
    `duration_ms` UInt32,
    `actor` String
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (ts, run_id)
TTL toDateTime(ts) + toIntervalDay(90) DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS rastrosoc.exposure_pqc_audit
(
    `asset_id` String,
    `target_key` String,
    `sensor_id` String,
    `hostname` String,
    `ip` String,
    `audit_kind` LowCardinality(String),
    `port` UInt16,
    `protocol` String,
    `pqc_kex_supported` UInt8,
    `kex_algorithm` String,
    `cipher_suite` String,
    `symmetric_bits` UInt16,
    `public_key_algo` String,
    `public_key_bits` UInt16,
    `signature_algo` String,
    `quantum_grade` LowCardinality(String),
    `hndl_risk` LowCardinality(String),
    `readiness_score` UInt8,
    `nist_reference` String,
    `evidence` String CODEC(ZSTD(6)),
    `remediation` String CODEC(ZSTD(3)),
    `scanned_at` DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(scanned_at)
ORDER BY (asset_id, target_key)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.cwpp_workloads
(
    `asset_id` String,
    `container_id` String,
    `sensor_id` String,
    `hostname` String,
    `ip` String,
    `runtime` LowCardinality(String),
    `pod_name` String,
    `namespace` String,
    `container_name` String,
    `image` String,
    `state` LowCardinality(String),
    `privileged` UInt8,
    `host_network` UInt8,
    `host_pid` UInt8,
    `run_as_root` UInt8,
    `sock_mounted` UInt8,
    `risk_score` UInt8,
    `risk_flags_json` String CODEC(ZSTD(3)),
    `scanned_at` DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(scanned_at)
ORDER BY (asset_id, container_id)
SETTINGS index_granularity = 8192;
