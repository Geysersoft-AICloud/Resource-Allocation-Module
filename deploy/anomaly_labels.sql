CREATE TABLE IF NOT EXISTS observability.anomaly_labels
(
    labeled_at   DateTime64(3, 'UTC'),
    anomaly_id   String,
    policy_id    String,
    label        LowCardinality(String),
    actor        String,
    action       LowCardinality(String),
    rule_id      LowCardinality(String),
    anomaly_type LowCardinality(String),
    node_id      String,
    note         String
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(labeled_at)
ORDER BY (anomaly_id, labeled_at);
