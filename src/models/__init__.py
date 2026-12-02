from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum


def utc_now_str() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class NodeResource:
    name: str
    ready: bool
    cpu_allocatable: str
    memory_allocatable: str
    gpu_allocatable: int
    gpu_requested: int = 0
    pod_count: int = 0
    unschedulable: bool = False
    scale_state: str = ""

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
    phase: str
    gpu_requested: int = 0
    labels: dict = field(default_factory=dict)
    created_at: str = ""
    uid: str = ""
    owner_kind: str = ""
    owner_name: str = ""
    ready: bool = False
    deleting: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


class PolicyType(str, Enum):
    SCALE_OUT = "scale_out"
    SCALE_IN = "scale_in"
    REBALANCE = "rebalance"
    POD_RESTART = "pod_restart"
    NODE_CORDON = "node_cordon"
    MONITOR_ONLY = "monitor_only"
    NO_ACTION = "no_action"
    POD_FORCE_DELETE = "pod_force_delete"
    POD_CLEANUP = "pod_cleanup"
    DAEMON_POD_RESTART = "daemon_pod_restart"
    MEMORY_LIMIT_RAISE = "memory_limit_raise"
    REPLICA_SCALE_OUT = "replica_scale_out"
    WORKLOAD_ROLLBACK = "workload_rollback"
    ROLLOUT_RESTART = "rollout_restart"
    HPA_MAX_RAISE = "hpa_max_raise"
    QUOTA_RAISE = "quota_raise"
    PVC_EXPAND = "pvc_expand"
    NODE_DRAIN = "node_drain"
    IDLE_POD_EVICT = "idle_pod_evict"
    NODE_SCALE_OUT = "node_scale_out"
    NODE_SCALE_IN = "node_scale_in"
    NODE_UNCORDON = "node_uncordon"
    MISSCHEDULED_POD_DELETE = "misscheduled_pod_delete"
    JOB_POD_KILL = "job_pod_kill"
    CRONJOB_RUN_ONCE = "cronjob_run_once"
    JOB_RERUN = "job_rerun"
    CRONJOB_FORBID = "cronjob_forbid"
    CPU_LIMIT_RAISE = "cpu_limit_raise"
    JOB_CLEANUP = "job_cleanup"
    QUOTA_RECLAIM = "quota_reclaim"
    LOW_PRIORITY_EVICT = "low_priority_evict"
    REQUESTS_ADJUST = "requests_adjust"
    DELEGATE_NOTICE = "delegate_notice"
    STATEFULSET_RECREATE = "statefulset_recreate"
    IMAGE_PREPULL = "image_prepull"
    DIAGNOSE = "diagnose"
    GUIDE_NOTICE = "guide_notice"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class PolicyStatus(str, Enum):
    PENDING = "pending"
    AUTO_APPROVED = "auto_approved"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    CANCELLED = "cancelled"
    ESCALATED = "escalated"
    EXECUTING = "executing"
    EXECUTED = "executed"
    VERIFIED = "verified"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


@dataclass
class PolicyCandidate:
    policy_id: str
    policy_type: PolicyType
    risk_level: RiskLevel
    trigger_rule: str
    description: str
    target_node: str | None = None
    target_pod: str | None = None
    target_namespace: str = "default"
    priority: int = 5
    estimated_impact: str = ""
    rollback_possible: bool = True
    status: PolicyStatus = PolicyStatus.PENDING
    created_at: str = field(default_factory=utc_now_str)
    approved_at: str | None = None
    approved_by: str | None = None
    status_reason: str | None = None
    approval_deadline: str | None = None
    feedback_deadline: str | None = None
    evidence: dict = field(default_factory=dict)
    episode_id: str | None = None
    action_params: dict = field(default_factory=dict)
    execution: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["policy_type"] = self.policy_type.value
        d["risk_level"] = self.risk_level.value
        d["status"] = self.status.value
        return d

    @staticmethod
    def from_dict(data: dict) -> "PolicyCandidate":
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
            status_reason=data.get("status_reason"),
            approval_deadline=data.get("approval_deadline"),
            feedback_deadline=data.get("feedback_deadline"),
            evidence=data.get("evidence", {}) or {},
            episode_id=data.get("episode_id"),
            action_params=data.get("action_params", {}) or {},
            execution=data.get("execution", {}) or {},
        )


class HealStatus(str, Enum):
    PENDING = "pending"
    EXECUTING = "executing"
    SUCCESS = "success"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    VERIFIED = "verified"
    CANCELLED = "cancelled"
    SKIPPED = "skipped"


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
