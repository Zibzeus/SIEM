CREATE TABLE IF NOT EXISTS rastrosoc.async_jobs
(
    `job_id` String,
    `job_type` LowCardinality(String),
    `status` LowCardinality(String),
    `actor` String,
    `payload_json` String CODEC(ZSTD(3)),
    `result_json` String CODEC(ZSTD(3)),
    `error` String CODEC(ZSTD(3)),
    `attempts` UInt8,
    `duration_ms` UInt32,
    `created_at` DateTime64(3, 'UTC'),
    `updated_at` DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY (job_id)
TTL toDateTime(created_at) + toIntervalDay(30) DELETE
SETTINGS index_granularity = 8192;

-- Online non-destructive codec, skip-index, and TTL optimizations on existing tables
ALTER TABLE rastrosoc.alerts
    MODIFY COLUMN `alert_id` String CODEC(ZSTD(3)),
    MODIFY COLUMN `location` String CODEC(ZSTD(3)),
    MODIFY COLUMN `src_ip` String CODEC(ZSTD(3)),
    MODIFY COLUMN `dst_ip` String CODEC(ZSTD(3)),
    MODIFY COLUMN `det_url` String CODEC(ZSTD(3)),
    MODIFY COLUMN `proc_name` String DEFAULT '' CODEC(ZSTD(3)),
    MODIFY COLUMN `proc_parent` String DEFAULT '' CODEC(ZSTD(3)),
    MODIFY COLUMN `proc_user` String DEFAULT '' CODEC(ZSTD(3)),
    ADD INDEX IF NOT EXISTS idx_ioa_id ioa_id TYPE bloom_filter GRANULARITY 4,
    ADD INDEX IF NOT EXISTS idx_agent_name agent_name TYPE bloom_filter GRANULARITY 4,
    MODIFY SETTING ttl_only_drop_parts = 1;

ALTER TABLE rastrosoc.rtr_commands
    MODIFY COLUMN `ts` DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
    MODIFY COLUMN `stdout` String CODEC(ZSTD(6)),
    MODIFY COLUMN `stderr` String CODEC(ZSTD(3)),
    MODIFY SETTING ttl_only_drop_parts = 1;

ALTER TABLE rastrosoc.audit_ledger
    MODIFY COLUMN `ts` DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
    MODIFY COLUMN `details_json` String CODEC(ZSTD(3));

ALTER TABLE rastrosoc.ai_advisories
    MODIFY COLUMN `summary` String CODEC(ZSTD(3)),
    MODIFY COLUMN `threat_intel_json` String CODEC(ZSTD(6)),
    MODIFY SETTING ttl_only_drop_parts = 1;

ALTER TABLE rastrosoc.token_usage
    MODIFY COLUMN `ts` DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
    MODIFY SETTING ttl_only_drop_parts = 1;
