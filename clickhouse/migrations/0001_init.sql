CREATE DATABASE IF NOT EXISTS rastrosoc;

CREATE TABLE IF NOT EXISTS rastrosoc.schema_migrations
(
    `version` UInt32,
    `name` String,
    `checksum` String,
    `applied_at` DateTime64(3, 'UTC') DEFAULT now64(3)
)
ENGINE = MergeTree
ORDER BY (version)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.ai_advisories
(
    `ts` DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
    `alert_id` String,
    `detection_id` String,
    `rule_id` LowCardinality(String),
    `rule_level` UInt8,
    `title` String CODEC(ZSTD(3)),
    `src_ip` String,
    `dst_ip` String,
    `verdict` LowCardinality(String),
    `confidence` UInt8,
    `summary` String CODEC(ZSTD(3)),
    `mitre_tactic` String,
    `mitre_technique` String,
    `recommended_actions` Array(String),
    `threat_intel_json` String CODEC(ZSTD(6)),
    `model_used` String,
    `latency_ms` UInt32,
    `status` LowCardinality(String)
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (ts, alert_id)
TTL toDateTime(ts) + toIntervalDay(90) DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS rastrosoc.alerts
(
    `ts` DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
    `alert_id` String CODEC(ZSTD(3)),
    `rule_id` LowCardinality(String),
    `rule_level` UInt8 CODEC(T64, ZSTD(3)),
    `rule_description` String CODEC(ZSTD(3)),
    `rule_groups` Array(String),
    `mitre_ids` Array(String),
    `agent_id` LowCardinality(String),
    `agent_name` LowCardinality(String),
    `decoder_name` LowCardinality(String),
    `location` String CODEC(ZSTD(3)),
    `source` LowCardinality(String),
    `src_ip` String CODEC(ZSTD(3)),
    `dst_ip` String CODEC(ZSTD(3)),
    `src_mac` String,
    `dst_mac` String,
    `det_id` String,
    `det_title` String CODEC(ZSTD(3)),
    `det_category` String,
    `det_risk_score` UInt16 CODEC(T64, ZSTD(3)),
    `det_cef_severity` UInt8 CODEC(T64, ZSTD(3)),
    `det_url` String CODEC(ZSTD(3)),
    `det_description` String CODEC(ZSTD(6)),
    `full_log` String CODEC(ZSTD(6)),
    `raw_json` String CODEC(ZSTD(6)),
    `source_ip` String DEFAULT '',
    `proc_name` String DEFAULT '' CODEC(ZSTD(3)),
    `proc_cmd` String DEFAULT '' CODEC(ZSTD(3)),
    `proc_parent` String DEFAULT '' CODEC(ZSTD(3)),
    `proc_user` String DEFAULT '' CODEC(ZSTD(3)),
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
    INDEX idx_proc_name proc_name TYPE bloom_filter GRANULARITY 4,
    INDEX idx_ioa_id ioa_id TYPE bloom_filter GRANULARITY 4,
    INDEX idx_agent_name agent_name TYPE bloom_filter GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (rule_level, rule_id, ts)
TTL toDateTime(ts) + toIntervalDay(90) DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;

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
    `proposed_params` String CODEC(ZSTD(3)),
    `ai_verdict` LowCardinality(String),
    `ai_confidence` UInt8,
    `ai_summary` String CODEC(ZSTD(3)),
    `cited_evidence` String CODEC(ZSTD(3)),
    `status` LowCardinality(String),
    `decided_by` String,
    `decided_at` DateTime64(3, 'UTC'),
    `decision_note` String,
    `human_verdict` LowCardinality(String),
    `execution_result` String CODEC(ZSTD(3))
)
ENGINE = ReplacingMergeTree(decided_at)
ORDER BY id
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.audit_ledger
(
    `ts` DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
    `seq` UInt64,
    `event_type` LowCardinality(String),
    `actor` String,
    `agent_name` LowCardinality(String),
    `action` String,
    `target` String,
    `policy_decision` LowCardinality(String),
    `prompt_hash` String,
    `evidence_refs` String,
    `details_json` String CODEC(ZSTD(3)),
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
    `summary` String DEFAULT '' CODEC(ZSTD(3)),
    `ai_report_md` String DEFAULT '' CODEC(ZSTD(6)),
    `notes_json` String DEFAULT '[]' CODEC(ZSTD(3)),
    `evidence_json` String DEFAULT '[]' CODEC(ZSTD(6))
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
    `story_summary` String CODEC(ZSTD(3)),
    `timeline_json` String CODEC(ZSTD(6)),
    `ai_analysis` String DEFAULT '' CODEC(ZSTD(3)),
    `status` LowCardinality(String) DEFAULT 'open'
)
ENGINE = ReplacingMergeTree(created_at)
ORDER BY (incident_id)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.eval_shadow
(
    `ts` DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
    `alert_id` String,
    `approval_id` String,
    `title` String,
    `ai_verdict` LowCardinality(String),
    `ai_confidence` UInt8,
    `human_verdict` LowCardinality(String),
    `agreed` UInt8,
    `agent_stage` LowCardinality(String),
    `model_used` LowCardinality(String),
    `notes` String CODEC(ZSTD(3))
)
ENGINE = MergeTree
ORDER BY (ts, alert_id)
TTL toDateTime(ts) + toIntervalDay(180) DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS rastrosoc.ioc_sweeps
(
    `ts` DateTime64(3, 'UTC') DEFAULT now64(3),
    `sweep_id` String,
    `tenant_id` LowCardinality(String) DEFAULT 'rastro-hq',
    `range_used` LowCardinality(String),
    `iocs_checked` UInt32,
    `total_hits` UInt32,
    `matched_json` String CODEC(ZSTD(3))
)
ENGINE = MergeTree
ORDER BY (ts, sweep_id)
TTL toDateTime(ts) + toIntervalDay(90) DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;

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
    `summary` String CODEC(ZSTD(3)),
    `raw_json` String CODEC(ZSTD(6))
)
ENGINE = ReplacingMergeTree(ts)
ORDER BY (indicator, provider)
TTL ts + toIntervalDay(1) DELETE
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.token_usage
(
    `ts` DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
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
TTL toDateTime(ts) + toIntervalDay(180) DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;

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
TTL toDateTime(started_at) + toIntervalDay(90) DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS rastrosoc.rtr_commands
(
    `cmd_id` String,
    `session_id` String,
    `sensor_id` String,
    `sensor_name` String,
    `ts` DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
    `operator` String,
    `command` String CODEC(ZSTD(3)),
    `tier` LowCardinality(String),
    `transport` LowCardinality(String),
    `exit_code` Int32,
    `duration_ms` UInt32,
    `stdout` String CODEC(ZSTD(6)),
    `stderr` String CODEC(ZSTD(3)),
    `policy_decision` LowCardinality(String)
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (ts, cmd_id)
TTL toDateTime(ts) + toIntervalDay(90) DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;
