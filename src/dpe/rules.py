"""DPE 폴링 규칙. NodeResource + GPU util → PolicyCandidate."""
import logging
import uuid
from dataclasses import dataclass
from typing import Callable

from src import config
from src.models import NodeResource, PolicyCandidate, PolicyType, RiskLevel

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class ResourceRule:
    rule_id: str
    policy_type: PolicyType
    risk_level: RiskLevel
    priority: int
    description_template: str
    check: Callable[[NodeResource, float | None], bool]
    build_description: Callable[[NodeResource, float | None], str] | None = None


def _build_desc(template: str, node: NodeResource, util: float | None) -> str:
    util_str = f"{util:.1f}%" if util is not None else "N/A"
    return template.format(node=node.name, util=util_str,
                           gpu_free=node.gpu_free, gpu_total=node.gpu_allocatable)


def _gpu_high_util(node, util):
    # util 높고 남는 GPU도 없을 때만. 여유 GPU 있으면 스케줄러가 알아서 채운다
    return (
        node.ready
        and util is not None
        and util >= config.DPE_GPU_SCALEOUT_THRESHOLD_PCT
        and node.gpu_free == 0
    )


def _gpu_low_util(node, util):
    return (
        node.ready
        and util is not None
        and util <= config.DPE_GPU_SCALEIN_THRESHOLD_PCT
        and node.gpu_allocatable > 0
    )


def _gpu_imbalance(node, util):
    # GPU는 전부 예약됐는데 실제로는 놀고 있는 상태 → 재배치 후보
    return (
        node.ready
        and util is not None
        and node.gpu_requested > 0
        and util < config.DPE_GPU_SCALEIN_THRESHOLD_PCT
        and node.gpu_free == 0
    )


def _node_not_ready(node, util):
    return not node.ready and node.gpu_allocatable > 0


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
        description_template="GPU 노드 {node}가 NotReady 상태입니다. 즉각적인 모니터링 강화가 필요합니다.",
        check=_node_not_ready,
    ),
]


def evaluate_node(node: NodeResource, gpu_util: float | None) -> list[PolicyCandidate]:
    """노드 1건에 전체 규칙 적용. priority 오름차순으로 반환."""
    candidates: list[PolicyCandidate] = []

    for rule in RULE_REGISTRY:
        try:
            if rule.check(node, gpu_util):
                description = _build_desc(rule.description_template, node, gpu_util)
                candidate = PolicyCandidate(
                    policy_id=f"{rule.rule_id}-{uuid.uuid4().hex[:8]}",
                    policy_type=rule.policy_type,
                    risk_level=rule.risk_level,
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
                    rule.rule_id, node.name, rule.policy_type.value, rule.risk_level.value,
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
        PolicyType.MONITOR_ONLY: "모니터링 강화: 서비스 영향 없음",
        PolicyType.NO_ACTION: "조치 없음",
    }.get(policy_type, "")
