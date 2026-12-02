import os

K8S_API_URL: str = os.environ.get("K8S_API_URL", "https://172.31.37.0:6443")
_DEFAULT_K8S_TOKEN = ""
K8S_TOKEN: str = os.environ.get("K8S_TOKEN", _DEFAULT_K8S_TOKEN)
K8S_VERIFY_SSL: bool = os.environ.get("K8S_VERIFY_SSL", "false").lower() == "true"
K8S_TIMEOUT_SECONDS: int = int(os.environ.get("K8S_TIMEOUT_SECONDS", "10"))
K8S_DEFAULT_NAMESPACE: str = os.environ.get("K8S_DEFAULT_NAMESPACE", "default")
K8S_LIST_LIMIT: int = int(os.environ.get("K8S_LIST_LIMIT", "500"))

DPE_GPU_SCALEOUT_THRESHOLD_PCT: float = float(os.environ.get("DPE_GPU_SCALEOUT_THRESHOLD_PCT", "85.0"))
DPE_GPU_SCALEIN_THRESHOLD_PCT: float = float(os.environ.get("DPE_GPU_SCALEIN_THRESHOLD_PCT", "20.0"))
DPE_POLICY_CONSECUTIVE_SAMPLES: int = int(os.environ.get("DPE_POLICY_CONSECUTIVE_SAMPLES", "3"))
DPE_POLICY_RECREATE_COOLDOWN_SECONDS: int = int(
    os.environ.get("DPE_POLICY_RECREATE_COOLDOWN_SECONDS", "1800")
)
DPE_MAX_PENDING_POLICIES: int = int(os.environ.get("DPE_MAX_PENDING_POLICIES", "50"))

DPE_CONTROLLER_MODE: str = os.environ.get("DPE_CONTROLLER_MODE", "rule").strip().lower()
RGS_SUPPRESS_EVENT_NODE_SCALING: bool = os.environ.get("RGS_SUPPRESS_EVENT_NODE_SCALING", "false").lower() == "true"
DPE_TARGET_DRY_RUN: bool = os.environ.get("DPE_TARGET_DRY_RUN", "false").lower() == "true"
RGS_TARGET_TG: float = float(os.environ.get("RGS_TARGET_TG", "81.15"))
RGS_TARGET_GUARD_RPS: float = float(os.environ.get("RGS_TARGET_GUARD_RPS", "4.0"))
RGS_TARGET_NMAX: int = int(os.environ.get("RGS_TARGET_NMAX", "4"))
RGS_TARGET_COOLDOWN_SECONDS: int = int(os.environ.get("RGS_TARGET_COOLDOWN_SECONDS", "300"))
RGS_TARGET_HYST_K: int = int(os.environ.get("RGS_TARGET_HYST_K", "3"))
RGS_PROMETHEUS_URL: str = os.environ.get("RGS_PROMETHEUS_URL", "http://127.0.0.1:9090")
RGS_LAMBDA_QUERY: str = os.environ.get(
    "RGS_LAMBDA_QUERY", 'sum(rate(vllm:e2e_request_latency_seconds_count{job="vllm"}[1m]))')
RGS_TARGET_LOG_PATH: str = os.environ.get(
    "RGS_TARGET_LOG_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "target-controller.jsonl"),
)

GATEWAY_APPROVAL_TIMEOUT_SECONDS: int = int(os.environ.get("GATEWAY_APPROVAL_TIMEOUT_SECONDS", "300"))
GATEWAY_AUTO_APPROVE_NODES: frozenset = frozenset(
    s.strip() for s in os.environ.get("GATEWAY_AUTO_APPROVE_NODES", "").split(",") if s.strip())
GATEWAY_AUTO_APPROVE_RULES: frozenset = frozenset(
    s.strip() for s in os.environ.get("GATEWAY_AUTO_APPROVE_RULES", "").split(",") if s.strip())
GATEWAY_AUTO_APPROVE_BY: str = os.environ.get("GATEWAY_AUTO_APPROVE_BY", "experiment:auto")
GATEWAY_STATE_PATH: str = os.environ.get(
    "GATEWAY_STATE_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "gateway-state.jsonl"),
)
STATE_COLLECTOR_STATE_PATH: str = os.environ.get(
    "STATE_COLLECTOR_STATE_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "state-collector.json"),
)

GATEWAY_API_HOST: str = os.environ.get("GATEWAY_API_HOST", "0.0.0.0")
GATEWAY_API_PORT: int = int(os.environ.get("GATEWAY_API_PORT", "18082"))
GATEWAY_API_MAX_BODY_BYTES: int = int(os.environ.get("GATEWAY_API_MAX_BODY_BYTES", "1048576"))
GATEWAY_EXECUTE_ON_APPROVE: bool = os.environ.get("GATEWAY_EXECUTE_ON_APPROVE", "true").lower() == "true"
GATEWAY_API_TOKEN: str = os.environ.get("GATEWAY_API_TOKEN", "")

LABEL_FEEDBACK_ENABLED: bool = os.environ.get("LABEL_FEEDBACK_ENABLED", "true").lower() == "true"
LABELS_PATH: str = os.environ.get(
    "LABELS_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "operator-labels.jsonl"),
)

HEAL_VERIFY_POLL_SECONDS: int = int(os.environ.get("HEAL_VERIFY_POLL_SECONDS", "10"))
HEAL_VERIFY_TIMEOUT_SECONDS: int = int(os.environ.get("HEAL_VERIFY_TIMEOUT_SECONDS", "120"))
HEAL_ROLLBACK_ON_VERIFY_FAILURE: bool = os.environ.get("HEAL_ROLLBACK_ON_VERIFY_FAILURE", "true").lower() == "true"
HEAL_FAILED_ACTIONS_PATH: str = os.environ.get(
    "HEAL_FAILED_ACTIONS_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "failed-actions.jsonl"),
)
HEAL_SHUTDOWN_GRACE_SECONDS: int = int(os.environ.get("HEAL_SHUTDOWN_GRACE_SECONDS", "80"))

NOTIFY_SEND_ENABLED: bool = os.environ.get("NOTIFY_SEND_ENABLED", "false").lower() == "true"
NOTIFY_OUTBOX_PATH: str = os.environ.get(
    "NOTIFY_OUTBOX_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "notifications.jsonl"),
)
NOTIFY_OUTBOX_MAX: int = int(os.environ.get("NOTIFY_OUTBOX_MAX", "1000"))
NOTIFY_WEBHOOK_URL: str = os.environ.get("NOTIFY_WEBHOOK_URL", "")
NOTIFY_TIMEOUT_SECONDS: float = float(os.environ.get("NOTIFY_TIMEOUT_SECONDS", "5.0"))
NOTIFY_SMTP_HOST: str = os.environ.get("NOTIFY_SMTP_HOST", "")
NOTIFY_SMTP_PORT: int = int(os.environ.get("NOTIFY_SMTP_PORT", "587"))
NOTIFY_SMTP_USER: str = os.environ.get("NOTIFY_SMTP_USER", "")
NOTIFY_SMTP_PASSWORD: str = os.environ.get("NOTIFY_SMTP_PASSWORD", "")
NOTIFY_SMTP_FROM: str = os.environ.get("NOTIFY_SMTP_FROM", "")
NOTIFY_SMTP_TO: str = os.environ.get("NOTIFY_SMTP_TO", "")
NOTIFY_SMTP_STARTTLS: bool = os.environ.get("NOTIFY_SMTP_STARTTLS", "true").lower() == "true"

ORCHESTRATOR_PROXY_URL: str = os.environ.get("ORCHESTRATOR_PROXY_URL", "http://127.0.0.1:18086/actions")
ORCHESTRATOR_CALLBACK_URL: str = os.environ.get("ORCHESTRATOR_CALLBACK_URL", "http://127.0.0.1:18082/feedback/orchestrator")
ORCHESTRATOR_FEEDBACK_TIMEOUT_SECONDS: int = int(os.environ.get("ORCHESTRATOR_FEEDBACK_TIMEOUT_SECONDS", "600"))
ORCHESTRATOR_PROXY_HOST: str = os.environ.get("ORCHESTRATOR_PROXY_HOST", "127.0.0.1")
ORCHESTRATOR_PROXY_PORT: int = int(os.environ.get("ORCHESTRATOR_PROXY_PORT", "18086"))
ORCHESTRATOR_PROXY_WORKERS: int = int(os.environ.get("ORCHESTRATOR_PROXY_WORKERS", "4"))
ORCHESTRATOR_PROXY_LOG_PATH: str = os.environ.get(
    "ORCHESTRATOR_PROXY_LOG_PATH", os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "orchestrator-proxy.jsonl"))
NODE_EXEC_NAMESPACE: str = os.environ.get("NODE_EXEC_NAMESPACE", "aae-node-exec")
NODE_EXEC_IMAGE: str = os.environ.get("NODE_EXEC_IMAGE", "busybox:1.36.1")
NODE_EXEC_START_TIMEOUT_SECONDS: int = int(os.environ.get("NODE_EXEC_START_TIMEOUT_SECONDS", "120"))
NODE_EXEC_POLL_SECONDS: float = float(os.environ.get("NODE_EXEC_POLL_SECONDS", "2"))
NODE_EXEC_LOG_BYTES: int = int(os.environ.get("NODE_EXEC_LOG_BYTES", "65536"))
NODE_EXEC_SERVICE_ACCOUNT: str = os.environ.get("NODE_EXEC_SERVICE_ACCOUNT", "aae-node-exec-writer")
NODE_EXEC_API_URL: str = os.environ.get("NODE_EXEC_API_URL", K8S_API_URL)
NODE_SCALE_POOL_LABEL: str = os.environ.get("NODE_SCALE_POOL_LABEL", "aae.io/node-pool")
NODE_SCALE_POOL_VALUE: str = os.environ.get("NODE_SCALE_POOL_VALUE", "scalable")
NODE_SCALE_POWER: bool = os.environ.get("NODE_SCALE_POWER", "false").lower() == "true"
AWS_REGION: str = os.environ.get("AWS_REGION", "ap-northeast-2")
AWS_IMDS_URL: str = os.environ.get("AWS_IMDS_URL", "http://169.254.169.254")
EC2_ENDPOINT_URL: str = os.environ.get("EC2_ENDPOINT_URL", "")
NODE_SCALE_WAIT_SECONDS: int = int(os.environ.get("NODE_SCALE_WAIT_SECONDS", "420"))
NODE_SCALE_POLL_SECONDS: float = float(os.environ.get("NODE_SCALE_POLL_SECONDS", "5"))
NODE_SCALE_FEEDBACK_TIMEOUT_SECONDS: int = int(os.environ.get("NODE_SCALE_FEEDBACK_TIMEOUT_SECONDS", "2400"))
IMAGE_PREPULL_NAMESPACE: str = os.environ.get("IMAGE_PREPULL_NAMESPACE", "aae-image-prepull")

KETI_ORCHESTRATOR_URL: str = os.environ.get("KETI_ORCHESTRATOR_URL", "")
KETI_API_TOKEN: str = os.environ.get("KETI_API_TOKEN", "")
KETI_TIMEOUT_SECONDS: float = float(os.environ.get("KETI_TIMEOUT_SECONDS", "10.0"))
KETI_FEEDBACK_TIMEOUT_SECONDS: int = int(os.environ.get("KETI_FEEDBACK_TIMEOUT_SECONDS", "3600"))

CLICKHOUSE_HTTP_URL: str = os.environ.get("CLICKHOUSE_HTTP_URL", "http://127.0.0.1:8123/")
CLICKHOUSE_GPU_TABLE: str = os.environ.get("CLICKHOUSE_GPU_TABLE", "observability.gpu_metrics")
CLICKHOUSE_LABEL_TABLE: str = os.environ.get("CLICKHOUSE_LABEL_TABLE", "observability.anomaly_labels")
CLICKHOUSE_ANOMALY_TABLE: str = os.environ.get("CLICKHOUSE_ANOMALY_TABLE", "observability.anomaly_events")
RESPONSE_RECORD_TO_CLICKHOUSE: bool = os.environ.get("RESPONSE_RECORD_TO_CLICKHOUSE", "true").lower() == "true"
CLICKHOUSE_RESPONSE_TABLE: str = os.environ.get("CLICKHOUSE_RESPONSE_TABLE", "observability.response_actions")

STATE_COLLECTOR_ENABLED: bool = os.environ.get("STATE_COLLECTOR_ENABLED", "true").lower() == "true"
STATE_RECORD_TO_CLICKHOUSE: bool = os.environ.get("STATE_RECORD_TO_CLICKHOUSE", "true").lower() == "true"
STATE_NOTIFY_CRITICAL: bool = os.environ.get("STATE_NOTIFY_CRITICAL", "true").lower() == "true"
STATE_FLAP_WINDOW_SECONDS: int = int(os.environ.get("STATE_FLAP_WINDOW_SECONDS", "900"))
STATE_POD_CAPACITY_PCT: float = float(os.environ.get("STATE_POD_CAPACITY_PCT", "90"))
STATE_QUOTA_ALMOST_FULL_RATIO: float = float(os.environ.get("STATE_QUOTA_ALMOST_FULL_RATIO", "0.9"))
STATE_JOB_START_GRACE_SECONDS: int = int(os.environ.get("STATE_JOB_START_GRACE_SECONDS", "600"))
STATE_EVICTION_WINDOW_SECONDS: int = int(os.environ.get("STATE_EVICTION_WINDOW_SECONDS", "900"))
STATE_BASELINE_SIGMA: float = float(os.environ.get("STATE_BASELINE_SIGMA", "3"))
STATE_POD_START_FOR_SECONDS: int = int(os.environ.get("STATE_POD_START_FOR_SECONDS", "900"))
STATE_POD_START_MIN_SAMPLES: int = int(os.environ.get("STATE_POD_START_MIN_SAMPLES", "10"))
STATE_POD_START_DEFAULT_UPPER_SECONDS: float = float(os.environ.get("STATE_POD_START_DEFAULT_UPPER_SECONDS", "120"))
STATE_POD_START_SAMPLES: int = int(os.environ.get("STATE_POD_START_SAMPLES", "200"))
STATE_CRONJOB_MIN_SAMPLES: int = int(os.environ.get("STATE_CRONJOB_MIN_SAMPLES", "10"))
STATE_CRONJOB_SAMPLES: int = int(os.environ.get("STATE_CRONJOB_SAMPLES", "100"))
VIRTUAL_STATE_PREFIX: str = "verify-"
VIRTUAL_STATE_MAX_MINUTES: int = int(os.environ.get("VIRTUAL_STATE_MAX_MINUTES", "60"))
VIRTUAL_STATE_TEST_LABEL: tuple = ("test", "aae-verify")
ACTION_LIVE_NAMESPACES: frozenset = frozenset(
    n.strip() for n in os.environ.get("ACTION_LIVE_NAMESPACES", "*").split(",") if n.strip()
)
ACTION_DCGM_EXPORTER_SELECTOR: str = os.environ.get(
    "ACTION_DCGM_EXPORTER_SELECTOR", "kube-system/app.kubernetes.io/name=dcgm-exporter")
ACTION_CNI_AGENT_SELECTOR: str = os.environ.get(
    "ACTION_CNI_AGENT_SELECTOR", "kube-system/k8s-app=cilium")
ACTION_MEMORY_LIMIT_FACTOR: float = float(os.environ.get("ACTION_MEMORY_LIMIT_FACTOR", "1.5"))
ACTION_REPLICA_INCREMENT: int = int(os.environ.get("ACTION_REPLICA_INCREMENT", "1"))
ACTION_HPA_MAX_FACTOR: float = float(os.environ.get("ACTION_HPA_MAX_FACTOR", "1.5"))
ACTION_QUOTA_USED_FACTOR: float = float(os.environ.get("ACTION_QUOTA_USED_FACTOR", "1.2"))
ACTION_PVC_FACTOR: float = float(os.environ.get("ACTION_PVC_FACTOR", "1.5"))
ACTION_CPU_LIMIT_FACTOR: float = float(os.environ.get("ACTION_CPU_LIMIT_FACTOR", "1.5"))
ACTION_CLEANUP_MAX_TARGETS: int = int(os.environ.get("ACTION_CLEANUP_MAX_TARGETS", "50"))
ACTION_QUOTA_RECLAIM_TARGET_FACTOR: float = float(os.environ.get("ACTION_QUOTA_RECLAIM_TARGET_FACTOR", "1.2"))
ACTION_QUOTA_RECLAIM_FLOOR_FACTOR: float = float(os.environ.get("ACTION_QUOTA_RECLAIM_FLOOR_FACTOR", "1.2"))
ACTION_REQUESTS_LOWER_FACTOR: float = float(os.environ.get("ACTION_REQUESTS_LOWER_FACTOR", "0.75"))
ACTION_ROLLOUT_VERIFY_SECONDS: int = int(os.environ.get("ACTION_ROLLOUT_VERIFY_SECONDS", "300"))
ACTION_RECREATE_WAIT_SECONDS: int = int(os.environ.get("ACTION_RECREATE_WAIT_SECONDS", "120"))
ACTION_RECREATE_BACKUP_DIR: str = os.environ.get(
    "ACTION_RECREATE_BACKUP_DIR", os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "statefulset-recreate"))
ACTION_IMAGE_PREPULL_SECONDS: int = int(os.environ.get("ACTION_IMAGE_PREPULL_SECONDS", "1800"))
ACTION_IMAGE_PREPULL_TTL_SECONDS: int = int(os.environ.get("ACTION_IMAGE_PREPULL_TTL_SECONDS", "300"))
DIAG_MAX_LINES: int = int(os.environ.get("DIAG_MAX_LINES", "12"))
DIAG_LINE_CHARS: int = int(os.environ.get("DIAG_LINE_CHARS", "200"))
DIAG_LOG_TAIL_LINES: int = int(os.environ.get("DIAG_LOG_TAIL_LINES", "500"))
CLICKHOUSE_TIMEOUT_SECONDS: float = float(os.environ.get("CLICKHOUSE_TIMEOUT_SECONDS", "5.0"))

LOG_LEVEL: str = os.environ.get("LOG_LEVEL", "INFO")
LOG_FORMAT: str = "%(asctime)s %(levelname)-8s [%(name)s] %(message)s"
