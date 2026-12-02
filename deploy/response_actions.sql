CREATE TABLE IF NOT EXISTS observability.response_actions
(
    recorded_at      DateTime64(3, 'UTC'),
    execution_id     String,
    policy_id        String,
    policy_type      LowCardinality(String),
    risk_level       LowCardinality(String),
    trigger_rule     LowCardinality(String),
    anomaly_id       String,
    episode_id       String,
    target           String,
    target_namespace String,
    approved_by      String,
    mode             LowCardinality(String),
    heal_status      LowCardinality(String),
    policy_status    LowCardinality(String),
    verified         Nullable(UInt8),
    reason           String,
    rollback         LowCardinality(String),
    started_at       DateTime64(3, 'UTC'),
    completed_at     Nullable(DateTime64(3, 'UTC')),
    duration_ms      UInt32,
    targets          String,
    result           String
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(recorded_at)
ORDER BY (policy_type, recorded_at, policy_id);
