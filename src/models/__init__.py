"""공통 데이터 모델. 표준 라이브러리 dataclass만 사용."""
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum


def utc_now_str() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class NodeResource:
    name: str
    ready: bool
    cpu_allocatable: str           # e.g. "32"
    memory_allocatable: str        # e.g. "128Gi"
    gpu_allocatable: int           # nvidia.com/gpu allocatable
    gpu_requested: int = 0         # Running Pod들이 요청한 GPU 합
    pod_count: int = 0
    unschedulable: bool = False    # cordon 여부 (spec.unschedulable)

    @property
    def gpu_free(self) -> int:
        return max(0, self.gpu_allocatable - self.gpu_requested)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PodInfo:
    name: str
    namespace: str
    node_name: str
    phase: str              # Pending / Running / Succeeded / Failed / Unknown
    gpu_requested: int = 0
    labels: dict = field(default_factory=dict)
    created_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class PolicyType(str, Enum):
    SCALE_OUT = "scale_out"           # GPU 자원 추가 할당 (1차년도는 KETI 요청 기록만)
    SCALE_IN = "scale_in"             # 유휴 GPU 자원 회수
    REBALANCE = "rebalance"           # 워크로드 재배치
    POD_RESTART = "pod_restart"
    NODE_CORDON = "node_cordon"       # 신규 스케줄링 차단. 고위험
    MONITOR_ONLY = "monitor_only"     # 모니터링 강화만
    NO_ACTION = "no_action"


class RiskLevel(str, Enum):
    LOW = "low"        # 자동 실행
    MEDIUM = "medium"  # 관리자 승인
    HIGH = "high"      # 관리자 승인 (cordon, 대규모 재배치)


class PolicyStatus(str, Enum):
    PENDING = "pending"
    AUTO_APPROVED = "auto_approved"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    ESCALATED = "escalated"       # 승인 타임아웃
    EXECUTING = "executing"
    EXECUTED = "executed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


@dataclass
class PolicyCandidate:
    """DPE가 만든 정책 후보 1건. Gateway를 거쳐 HEAL로 간다."""
    policy_id: str
    policy_type: PolicyType
    risk_level: RiskLevel
    trigger_rule: str
    description: str
    target_node: str | None = None
    target_pod: str | None = None
    target_namespace: str = "default"
    priority: int = 5              # 1(높음) ~ 10(낮음)
    estimated_impact: str = ""
    rollback_possible: bool = True
    status: PolicyStatus = PolicyStatus.PENDING
    created_at: str = field(default_factory=utc_now_str)
    approved_at: str | None = None
    approved_by: str | None = None  # "system:auto" 또는 관리자 ID
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["policy_type"] = self.policy_type.value
        d["risk_level"] = self.risk_level.value
        d["status"] = self.status.value
        return d

    @staticmethod
    def from_dict(data: dict) -> "PolicyCandidate":
        # JSONL 레코드(to_dict 출력) 복원용. 옛 레코드에 없는 필드는 기본값으로.
        return PolicyCandidate(
            policy_id=data["policy_id"],
            policy_type=PolicyType(data["policy_type"]),
            risk_level=RiskLevel(data["risk_level"]),
            trigger_rule=data.get("trigger_rule", ""),
            description=data.get("description", ""),
            target_node=data.get("target_node"),
            target_pod=data.get("target_pod"),
            target_namespace=data.get("target_namespace", "default"),
            priority=int(data.get("priority", 5)),
            estimated_impact=data.get("estimated_impact", ""),
            rollback_possible=bool(data.get("rollback_possible", True)),
            status=PolicyStatus(data.get("status", PolicyStatus.PENDING.value)),
            created_at=data.get("created_at", utc_now_str()),
            approved_at=data.get("approved_at"),
            approved_by=data.get("approved_by"),
            evidence=data.get("evidence", {}) or {},
        )


class HealStatus(str, Enum):
    PENDING = "pending"
    EXECUTING = "executing"
    SUCCESS = "success"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    VERIFIED = "verified"


@dataclass
class ExecutionResult:
    execution_id: str
    policy: PolicyCandidate
    status: HealStatus = HealStatus.PENDING
    result: dict = field(default_factory=dict)
    error: str | None = None
    started_at: str = field(default_factory=utc_now_str)
    completed_at: str | None = None
    verified_at: str | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        d["policy"] = self.policy.to_dict()
        return d
