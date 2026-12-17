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

CREATE TABLE IF NOT EXISTS rastrosoc.rag_documents
(
    `doc_id` String,
    `tenant_id` String,
    `title` String,
    `filename` String,
    `category` LowCardinality(String),
    `domain_tags` Array(String),
    `source_type` LowCardinality(String),
    `chunk_count` UInt16,
    `char_count` UInt32,
    `content_preview` String CODEC(ZSTD(3)),
    `uploaded_by` String,
    `created_at` DateTime64(3, 'UTC'),
    `updated_at` DateTime64(3, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY doc_id
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS rastrosoc.rag_chunks
(
    `chunk_id` String,
    `doc_id` String,
    `tenant_id` String,
    `doc_title` String,
    `category` LowCardinality(String),
    `domain_tags` Array(String),
    `chunk_idx` UInt16,
    `chunk_text` String CODEC(ZSTD(6)),
    `keywords` Array(String),
    `created_at` DateTime64(3, 'UTC')
)
ENGINE = MergeTree
ORDER BY (doc_id, chunk_idx)
SETTINGS index_granularity = 8192;
