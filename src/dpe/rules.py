import logging
import uuid
from dataclasses import dataclass
from typing import Callable

from src import config
from src.k8s.client import POWERED_OFF_STATES
from src.models import NodeResource, PolicyCandidate, PolicyType, RiskLevel

log = logging.getLogger(__name__)

_KETI_TYPES = {PolicyType.SCALE_OUT, PolicyType.REBALANCE}
_KETI_UNLINKED = " (실행 기관(KETI 오케스트레이터) 미연결 — 승인 요청 없이 기록만 남깁니다)"


@dataclass(frozen=True)
class ResourceRule:
    rule_id: str
    policy_type: PolicyType
    risk_level: RiskLevel
    priority: int
    description_template: str
    check: Callable[[NodeResource, float | None], bool]
    build_description: Callable[[NodeResource, float | None], str] | None = None
    consecutive_samples: int | None = None

    def required_samples(self) -> int:
        n = self.consecutive_samples if self.consecutive_samples is not None \
            else config.DPE_POLICY_CONSECUTIVE_SAMPLES
        return max(1, int(n))


def _build_desc(template: str, node: NodeResource, util: float | None) -> str:
    util_str = f"{util:.1f}%" if util is not None else "N/A"
    return template.format(node=node.name, util=util_str,
                           gpu_free=node.gpu_free, gpu_total=node.gpu_allocatable)


def _is_usable(node) -> bool:
    return node.ready and not node.unschedulable


def _gpu_high_util(node, util):
    return (
        _is_usable(node)
        and util is not None
        and util >= config.DPE_GPU_SCALEOUT_THRESHOLD_PCT
        and node.gpu_free == 0
    )


def _gpu_low_util(node, util):
    return (
        _is_usable(node)
        and util is not None
        and util <= config.DPE_GPU_SCALEIN_THRESHOLD_PCT
        and node.gpu_requested > 0
    )


def _gpu_imbalance(node, util):
    return (
        _is_usable(node)
        and util is not None
        and node.gpu_requested > 0
        and util < config.DPE_GPU_SCALEIN_THRESHOLD_PCT
        and node.gpu_free == 0
    )


def _node_not_ready(node, util):
    return (not node.ready and not node.unschedulable and node.gpu_allocatable > 0
            and node.scale_state not in POWERED_OFF_STATES)


RULE_REGISTRY: list[ResourceRule] = [
    ResourceRule(
        rule_id="RULE-RES-GPU-SCALEOUT",
        policy_type=PolicyType.SCALE_OUT,
        risk_level=RiskLevel.MEDIUM,
        priority=2,
        description_template="노드 {node}의 GPU 사용률({util})이 임계치 이상이며 여유 GPU가 없습니다. 자원 확장이 필요합니다.",
        check=_gpu_high_util,
    ),
    ResourceRule(
        rule_id="RULE-RES-GPU-SCALEIN",
        policy_type=PolicyType.SCALE_IN,
        risk_level=RiskLevel.MEDIUM,
        priority=5,
        description_template="노드 {node}의 GPU 사용률({util})이 낮습니다. 유휴 자원 축소 및 회수를 검토합니다.",
        check=_gpu_low_util,
    ),
    ResourceRule(
        rule_id="RULE-RES-GPU-REBALANCE",
        policy_type=PolicyType.REBALANCE,
        risk_level=RiskLevel.MEDIUM,
        priority=3,
        description_template="노드 {node}의 GPU가 전부 예약({gpu_total}개)되었으나 실제 사용률({util})이 낮습니다. 워크로드 재배치를 권장합니다.",
        check=_gpu_imbalance,
    ),
    ResourceRule(
        rule_id="RULE-RES-NODE-NOTREADY",
        policy_type=PolicyType.MONITOR_ONLY,
        risk_level=RiskLevel.LOW,
        priority=1,
        description_template="GPU 노드 {node}가 NotReady 상태입니다. (cordon은 K8s 상태 수집기 경로가 판단)",
        check=_node_not_ready,
        consecutive_samples=1,
    ),
]


def evaluate_node(node: NodeResource, gpu_util: float | None) -> list[PolicyCandidate]:
    candidates: list[PolicyCandidate] = []

    for rule in RULE_REGISTRY:
        try:
            if rule.check(node, gpu_util):
                description = _build_desc(rule.description_template, node, gpu_util)
                risk = rule.risk_level
                if rule.policy_type in _KETI_TYPES and not config.KETI_ORCHESTRATOR_URL:
                    risk, description = RiskLevel.LOW, description + _KETI_UNLINKED
                candidate = PolicyCandidate(
                    policy_id=f"{rule.rule_id}-{uuid.uuid4().hex[:8]}",
                    policy_type=rule.policy_type,
                    risk_level=risk,
                    trigger_rule=rule.rule_id,
                    description=description,
                    target_node=node.name,
                    priority=rule.priority,
                    rollback_possible=rule.policy_type not in {PolicyType.SCALE_OUT},
                    estimated_impact=_estimate_impact(rule.policy_type),
                    evidence={
                        "node": node.name,
                        "gpu_utilization_pct": gpu_util,
                        "gpu_allocatable": node.gpu_allocatable,
                        "gpu_requested": node.gpu_requested,
                        "gpu_free": node.gpu_free,
                        "node_ready": node.ready,
                    },
                )
                candidates.append(candidate)
                log.info(
                    "dpe_policy_generated rule=%s node=%s type=%s risk=%s",
                    rule.rule_id, node.name, rule.policy_type.value, risk.value,
                )
        except Exception as exc:
            log.error("dpe_rule_check_error rule=%s node=%s err=%s", rule.rule_id, node.name, exc)

    return sorted(candidates, key=lambda c: c.priority)


def _estimate_impact(policy_type: PolicyType) -> str:
    return {
        PolicyType.SCALE_OUT: "신규 자원 배포: 비용 증가, 성능 개선 기대",
        PolicyType.SCALE_IN: "자원 회수: 비용 절감, 일부 처리량 감소 가능",
        PolicyType.REBALANCE: "워크로드 재배치: 일시적 지연 발생 가능",
        PolicyType.POD_RESTART: "Pod 재시작: 짧은 서비스 중단",
        PolicyType.NODE_CORDON: "노드 격리: 신규 Pod 스케줄링 차단, 기존 워크로드는 유지",
        PolicyType.MONITOR_ONLY: "모니터링 강화: 서비스 영향 없음",
        PolicyType.NO_ACTION: "조치 없음",
    }.get(policy_type, "")
