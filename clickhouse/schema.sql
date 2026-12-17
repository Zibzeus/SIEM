-- NOTE: Canonical versioned DDL now lives in clickhouse/migrations/*.sql (run via clickhouse/migrate.py).
-- This file is retained as an initial reference snapshot.
CREATE DATABASE IF NOT EXISTS rastrosoc;

CREATE TABLE IF NOT EXISTS rastrosoc.ai_advisories
(
    `ts` DateTime64(3, 'UTC'),
    `alert_id` String,
    `detection_id` String,
    `rule_id` LowCardinality(String),
    `rule_level` UInt8,
    `title` String,
    `src_ip` String,
    `dst_ip` String,
    `verdict` LowCardinality(String),
    `confidence` UInt8,
    `summary` String,
    `mitre_tactic` String,
    `mitre_technique` String,
    `recommended_actions` Array(String),
    `threat_intel_json` String,
    `model_used` String,
    `latency_ms` UInt32,
    `status` LowCardinality(String)
)
ENGINE = MergeTree
ORDER BY (ts, alert_id)
TTL toDateTime(ts) + toIntervalDay(90)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.alerts
(
    `ts` DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
    `alert_id` String,
    `rule_id` LowCardinality(String),
    `rule_level` UInt8 CODEC(T64, ZSTD(3)),
    `rule_description` String CODEC(ZSTD(3)),
    `rule_groups` Array(String),
    `mitre_ids` Array(String),
    `agent_id` LowCardinality(String),
    `agent_name` LowCardinality(String),
    `decoder_name` LowCardinality(String),
    `location` String,
    `source` LowCardinality(String),
    `src_ip` String,
    `dst_ip` String,
    `src_mac` String,
    `dst_mac` String,
    `det_id` String,
    `det_title` String CODEC(ZSTD(3)),
    `det_category` String,
    `det_risk_score` UInt16 CODEC(T64, ZSTD(3)),
    `det_cef_severity` UInt8 CODEC(T64, ZSTD(3)),
    `det_url` String,
    `det_description` String CODEC(ZSTD(6)),
    `full_log` String CODEC(ZSTD(6)),
    `raw_json` String CODEC(ZSTD(6)),
    `source_ip` String DEFAULT '',
    `proc_name` String DEFAULT '',
    `proc_cmd` String DEFAULT '' CODEC(ZSTD(3)),
    `proc_parent` String DEFAULT '',
    `proc_user` String DEFAULT '',
    `proc_pid` String DEFAULT '',
    `ioa_id` LowCardinality(String) DEFAULT '',
    `ioa_name` String DEFAULT '',
    `kernel_syscall` String DEFAULT '',
    `kernel_ppid` String DEFAULT '',
    `kernel_uid` String DEFAULT '',
    `kernel_cwd` String DEFAULT '' CODEC(ZSTD(3)),
    `kernel_exe` String DEFAULT '' CODEC(ZSTD(3)),
    INDEX idx_src_ip src_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_dst_ip dst_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_title det_title TYPE tokenbf_v1(10240, 3, 0) GRANULARITY 4,
    INDEX idx_log full_log TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4,
    INDEX idx_source_ip source_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_proc_cmd proc_cmd TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4,
    INDEX idx_kernel_syscall kernel_syscall TYPE bloom_filter GRANULARITY 4,
    INDEX idx_proc_name proc_name TYPE bloom_filter GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (rule_level, rule_id, ts)
TTL toDateTime(ts) + toIntervalDay(90)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.approval_queue
(
    `id` String,
    `created_at` DateTime64(3, 'UTC'),
    `expires_at` DateTime64(3, 'UTC'),
    `alert_id` String,
    `detection_id` String,
    `title` String,
    `src_ip` String,
    `dst_ip` String,
    `action_tier` UInt8,
    `action_type` LowCardinality(String),
    `target` String,
    `proposed_params` String,
    `ai_verdict` LowCardinality(String),
    `ai_confidence` UInt8,
    `ai_summary` String,
    `cited_evidence` String,
    `status` LowCardinality(String),
    `decided_by` String,
    `decided_at` DateTime64(3, 'UTC'),
    `decision_note` String,
    `human_verdict` LowCardinality(String),
    `execution_result` String
)
ENGINE = ReplacingMergeTree(decided_at)
ORDER BY id
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.audit_ledger
(
    `ts` DateTime64(3, 'UTC'),
    `seq` UInt64,
    `event_type` LowCardinality(String),
    `actor` String,
    `agent_name` LowCardinality(String),
    `action` String,
    `target` String,
    `policy_decision` LowCardinality(String),
    `prompt_hash` String,
    `evidence_refs` String,
    `details_json` String,
    `prev_hash` String,
    `entry_hash` String
)
ENGINE = MergeTree
ORDER BY (seq, ts)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.cases
(
    `case_id` String,
    `tenant_id` LowCardinality(String) DEFAULT 'rastro-hq',
    `created_at` DateTime64(3, 'UTC') DEFAULT now64(3),
    `updated_at` DateTime64(3, 'UTC') DEFAULT now64(3),
    `title` String,
    `severity` LowCardinality(String),
    `status` LowCardinality(String) DEFAULT 'OPEN',
    `assignee` String DEFAULT 'unassigned',
    `incident_id` String DEFAULT '',
    `entity_ip` String DEFAULT '',
    `sources` String DEFAULT '[]',
    `mitre_tactics` String DEFAULT '[]',
    `mitre_techniques` String DEFAULT '[]',
    `first_alert_ts` DateTime64(3, 'UTC') DEFAULT now64(3),
    `ack_ts` Nullable(DateTime64(3, 'UTC')),
    `resolved_ts` Nullable(DateTime64(3, 'UTC')),
    `sla_minutes` UInt32 DEFAULT 60,
    `summary` String DEFAULT '',
    `ai_report_md` String DEFAULT '',
    `notes_json` String DEFAULT '[]',
    `evidence_json` String DEFAULT '[]'
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY (case_id)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.correlated_incidents
(
    `incident_id` String,
    `created_at` DateTime64(3, 'UTC') DEFAULT now64(3),
    `rule_id` String,
    `rule_name` String,
    `severity` LowCardinality(String),
    `entity_ip` String,
    `entity_host` String,
    `sources` String,
    `mitre_tactics` String,
    `mitre_techniques` String,
    `event_count` UInt32,
    `first_seen` DateTime64(3, 'UTC'),
    `last_seen` DateTime64(3, 'UTC'),
    `span_seconds` UInt32,
    `risk_score` UInt16,
    `story_summary` String,
    `timeline_json` String,
    `ai_analysis` String DEFAULT '',
    `status` LowCardinality(String) DEFAULT 'open'
)
ENGINE = ReplacingMergeTree(created_at)
ORDER BY (incident_id)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.eval_shadow
(
    `ts` DateTime64(3, 'UTC'),
    `alert_id` String,
    `approval_id` String,
    `title` String,
    `ai_verdict` LowCardinality(String),
    `ai_confidence` UInt8,
    `human_verdict` LowCardinality(String),
    `agreed` UInt8,
    `agent_stage` LowCardinality(String),
    `model_used` LowCardinality(String),
    `notes` String
)
ENGINE = MergeTree
ORDER BY (ts, alert_id)
TTL toDateTime(ts) + toIntervalDay(180)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.ioc_sweeps
(
    `ts` DateTime64(3, 'UTC') DEFAULT now64(3),
    `sweep_id` String,
    `tenant_id` LowCardinality(String) DEFAULT 'rastro-hq',
    `range_used` LowCardinality(String),
    `iocs_checked` UInt32,
    `total_hits` UInt32,
    `matched_json` String
)
ENGINE = MergeTree
ORDER BY (ts, sweep_id)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.ioc_watchlist
(
    `ioc_id` String,
    `tenant_id` LowCardinality(String) DEFAULT 'rastro-hq',
    `added_at` DateTime64(3, 'UTC') DEFAULT now64(3),
    `ioc_type` LowCardinality(String),
    `ioc_value` String,
    `feed_source` String DEFAULT 'manual',
    `severity` LowCardinality(String) DEFAULT 'high',
    `confidence` UInt8 DEFAULT 80,
    `tags` String DEFAULT '[]',
    `notes` String DEFAULT '',
    `last_swept_at` Nullable(DateTime64(3, 'UTC')),
    `hit_count` UInt32 DEFAULT 0
)
ENGINE = ReplacingMergeTree(added_at)
ORDER BY (ioc_value)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.sensor_heartbeats
(
    `checked_at` DateTime64(3, 'UTC') DEFAULT now64(3),
    `source_ip` String,
    `source_type` LowCardinality(String),
    `last_event_ts` DateTime64(3, 'UTC'),
    `events_1h` UInt32,
    `events_24h` UInt32,
    `silence_minutes` UInt32,
    `status` LowCardinality(String)
)
ENGINE = ReplacingMergeTree(checked_at)
ORDER BY (source_ip)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.ti_cache
(
    `ts` DateTime,
    `indicator` String,
    `indicator_type` LowCardinality(String),
    `provider` LowCardinality(String),
    `malicious` UInt8,
    `score` Int16,
    `summary` String,
    `raw_json` String
)
ENGINE = ReplacingMergeTree(ts)
ORDER BY (indicator, provider)
TTL ts + toIntervalDay(1)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.token_usage
(
    `ts` DateTime64(3, 'UTC'),
    `request_id` String,
    `agent_name` LowCardinality(String),
    `tier` LowCardinality(String),
    `model` LowCardinality(String),
    `prompt_tokens` UInt32,
    `cached_tokens` UInt32,
    `completion_tokens` UInt32,
    `total_tokens` UInt32,
    `estimated_cost_usd` Float64,
    `latency_ms` UInt32,
    `cache_hit` UInt8,
    `alert_id` String,
    `user` LowCardinality(String)
)
ENGINE = MergeTree
ORDER BY (ts, agent_name)
TTL toDateTime(ts) + toIntervalDay(180)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.rtr_sessions
(
    `session_id` String,
    `sensor_id` String,
    `sensor_name` String,
    `sensor_ip` String,
    `platform` LowCardinality(String),
    `operator` String,
    `started_at` DateTime64(3, 'UTC'),
    `last_active_at` DateTime64(3, 'UTC'),
    `cwd` String,
    `status` LowCardinality(String)
)
ENGINE = MergeTree
ORDER BY (started_at, session_id)
TTL toDateTime(started_at) + toIntervalDay(90)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.rtr_commands
(
    `cmd_id` String,
    `session_id` String,
    `sensor_id` String,
    `sensor_name` String,
    `ts` DateTime64(3, 'UTC'),
    `operator` String,
    `command` String,
    `tier` LowCardinality(String),
    `transport` LowCardinality(String),
    `exit_code` Int32,
    `duration_ms` UInt32,
    `stdout` String,
    `stderr` String,
    `policy_decision` LowCardinality(String)
)
ENGINE = MergeTree
ORDER BY (ts, cmd_id)
TTL toDateTime(ts) + toIntervalDay(90)
SETTINGS index_granularity = 8192;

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
ORDER BY (started_at, scan_id)
TTL toDateTime(started_at) + toIntervalDay(90)
SETTINGS index_granularity = 8192;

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
ORDER BY (ts, drift_id)
TTL toDateTime(ts) + toIntervalDay(90)
SETTINGS index_granularity = 8192;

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
ORDER BY (ts, run_id)
TTL toDateTime(ts) + toIntervalDay(90)
SETTINGS index_granularity = 8192;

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

ALTER TABLE rastrosoc.cases ADD COLUMN IF NOT EXISTS `brief_json` String DEFAULT '';

CREATE TABLE IF NOT EXISTS rastrosoc.triage_state
(
    `entity_key` String,
    `bucket` LowCardinality(String),
    `snooze_until` Nullable(DateTime64(3, 'UTC')),
    `case_id` String DEFAULT '',
    `updated_by` String DEFAULT 'admin',
    `note` String DEFAULT '',
    `updated_at` DateTime64(3, 'UTC') DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY (entity_key)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.deep_hunts
(
    `hunt_id` String,
    `created_at` DateTime64(3, 'UTC') DEFAULT now64(3),
    `updated_at` DateTime64(3, 'UTC') DEFAULT now64(3),
    `title` String,
    `request_text` String,
    `time_range` LowCardinality(String) DEFAULT '7d',
    `max_rounds` UInt8 DEFAULT 3,
    `rounds_completed` UInt8 DEFAULT 0,
    `budget_usd` Float64 DEFAULT 1.0,
    `cost_usd` Float64 DEFAULT 0.0,
    `status` LowCardinality(String) DEFAULT 'completed',
    `queries_run` UInt16 DEFAULT 0,
    `queries_failed` UInt16 DEFAULT 0,
    `indicators_count` UInt16 DEFAULT 0,
    `payload_json` String CODEC(ZSTD(3)),
    `actor` String DEFAULT 'admin'
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY (hunt_id)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.report_snapshots
(
    `report_id` String,
    `created_at` DateTime64(3, 'UTC') DEFAULT now64(3),
    `title` String,
    `report_type` LowCardinality(String),
    `case_id` String DEFAULT '',
    `tenant_id` LowCardinality(String) DEFAULT 'rastro-hq',
    `days` UInt16 DEFAULT 7,
    `status` LowCardinality(String) DEFAULT 'ready',
    `source_checksum` String,
    `document_checksum` String,
    `author` String DEFAULT 'admin',
    `summary_json` String CODEC(ZSTD(3)),
    `html_content` String CODEC(ZSTD(6))
)
ENGINE = ReplacingMergeTree(created_at)
ORDER BY (report_id)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.slide_decks
(
    `deck_id` String,
    `created_at` DateTime64(3, 'UTC') DEFAULT now64(3),
    `title` String,
    `audience` String DEFAULT 'Board & Executive Leadership',
    `case_ids_json` String DEFAULT '[]',
    `source_checksum` String,
    `slides_json` String CODEC(ZSTD(3)),
    `author` String DEFAULT 'admin'
)
ENGINE = ReplacingMergeTree(created_at)
ORDER BY (deck_id)
SETTINGS index_granularity = 8192;
