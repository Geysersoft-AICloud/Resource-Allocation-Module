"""할당 모듈 전역 설정. 전부 환경변수로 오버라이드 가능."""
import os

# K8s API
K8S_API_URL: str = os.environ.get("K8S_API_URL", "https://172.31.37.0:6443")
# dataplane-admin ServiceAccount 토큰. 비어 있으면 K8s 호출이 401로 실패하므로 K8S_TOKEN 환경변수 필수.
_DEFAULT_K8S_TOKEN = ""  # 저장소에는 토큰을 두지 않는다. /etc/default/aae-allocation에서 K8S_TOKEN 주입
K8S_TOKEN: str = os.environ.get("K8S_TOKEN", _DEFAULT_K8S_TOKEN)
K8S_VERIFY_SSL: bool = os.environ.get("K8S_VERIFY_SSL", "false").lower() == "true"
K8S_TIMEOUT_SECONDS: int = int(os.environ.get("K8S_TIMEOUT_SECONDS", "10"))
K8S_DEFAULT_NAMESPACE: str = os.environ.get("K8S_DEFAULT_NAMESPACE", "default")

# DPE 임계치 (1차년도 rule/threshold baseline)
DPE_GPU_SCALEOUT_THRESHOLD_PCT: float = float(os.environ.get("DPE_GPU_SCALEOUT_THRESHOLD_PCT", "85.0"))
DPE_GPU_SCALEIN_THRESHOLD_PCT: float = float(os.environ.get("DPE_GPU_SCALEIN_THRESHOLD_PCT", "20.0"))
DPE_POLICY_CONSECUTIVE_SAMPLES: int = int(os.environ.get("DPE_POLICY_CONSECUTIVE_SAMPLES", "3"))
# 미결 정책 큐 상한. 넘으면 submit 자체를 거부한다.
DPE_MAX_PENDING_POLICIES: int = int(os.environ.get("DPE_MAX_PENDING_POLICIES", "50"))

# Gateway
# 승인 대기 타임아웃. 넘으면 ESCALATED
GATEWAY_APPROVAL_TIMEOUT_SECONDS: int = int(os.environ.get("GATEWAY_APPROVAL_TIMEOUT_SECONDS", "300"))
GATEWAY_STATE_PATH: str = os.environ.get(
    "GATEWAY_STATE_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "gateway-state.jsonl"),
)

# Gateway API (관리자 승인/반려 + 탐지 모듈 이벤트 수신)
GATEWAY_API_HOST: str = os.environ.get("GATEWAY_API_HOST", "0.0.0.0")
GATEWAY_API_PORT: int = int(os.environ.get("GATEWAY_API_PORT", "18082"))
GATEWAY_API_MAX_BODY_BYTES: int = int(os.environ.get("GATEWAY_API_MAX_BODY_BYTES", "1048576"))  # 1 MB
# false면 승인해도 다음 폴링 사이클까지 기다린다
GATEWAY_EXECUTE_ON_APPROVE: bool = os.environ.get("GATEWAY_EXECUTE_ON_APPROVE", "true").lower() == "true"

# HEAL
HEAL_VERIFY_POLL_SECONDS: int = int(os.environ.get("HEAL_VERIFY_POLL_SECONDS", "10"))
HEAL_VERIFY_TIMEOUT_SECONDS: int = int(os.environ.get("HEAL_VERIFY_TIMEOUT_SECONDS", "120"))
HEAL_ROLLBACK_ON_VERIFY_FAILURE: bool = os.environ.get("HEAL_ROLLBACK_ON_VERIFY_FAILURE", "true").lower() == "true"
HEAL_FAILED_ACTIONS_PATH: str = os.environ.get(
    "HEAL_FAILED_ACTIONS_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "failed-actions.jsonl"),
)

# ClickHouse (GPU 메트릭 조회)
CLICKHOUSE_HTTP_URL: str = os.environ.get("CLICKHOUSE_HTTP_URL", "http://127.0.0.1:8123/")
CLICKHOUSE_GPU_TABLE: str = os.environ.get("CLICKHOUSE_GPU_TABLE", "observability.gpu_metrics")

LOG_LEVEL: str = os.environ.get("LOG_LEVEL", "INFO")
LOG_FORMAT: str = "%(asctime)s %(levelname)-8s [%(name)s] %(message)s"
