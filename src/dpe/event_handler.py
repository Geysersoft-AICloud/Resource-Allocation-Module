"""
탐지 모듈 AnomalyContext 이벤트 → PolicyCandidate 변환 후 Gateway 제출.

anomaly_type 매핑:
  RULE-GPU-TEMP-HIGH (critical)  → NODE_CORDON (HIGH) + MONITOR_ONLY (LOW)
  RULE-GPU-STALL / MEM-LEAK / POD-OOM → POD_RESTART (MEDIUM)
  그 외 (ALERT-FIRING 등)          → MONITOR_ONLY (LOW)
"""
import logging
import uuid

from src.gateway import gateway
from src.models import PolicyCandidate, PolicyType, RiskLevel

logger = logging.getLogger(__name__)

_REQUIRED_FIELDS = ("anomaly_id", "anomaly_type", "severity", "node_id")


def _new_policy_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def validate_event(event: object) -> dict:
    """페이로드 검증. 문제 있으면 ValueError."""
    if not isinstance(event, dict):
        raise ValueError("event must be a JSON object")
    missing = [f for f in _REQUIRED_FIELDS if not event.get(f)]
    if missing:
        raise ValueError(f"missing required field(s): {', '.join(missing)}")
    if not isinstance(event.get("evidence", {}), dict):
        raise ValueError("evidence must be an object")
    return event


def build_policies(event: dict) -> list[PolicyCandidate]:
    anomaly_type = str(event["anomaly_type"])
    severity = str(event["severity"]).lower()
    node_id = str(event["node_id"])
    anomaly_id = str(event["anomaly_id"])
    rule_id = str(event.get("rule_id", anomaly_type))
    description = str(event.get("description", ""))
    evidence: dict = dict(event.get("evidence", {}))
    evidence["source_anomaly_id"] = anomaly_id
    evidence["source_module"] = "anomaly-detection"

    target_pod = str(evidence.get("pod") or "") or None
    namespace = str(evidence.get("namespace") or "default")

    policies: list[PolicyCandidate] = []

    if anomaly_type == "RULE-GPU-TEMP-HIGH" and severity == "critical":
        # 과열 노드 격리는 승인 필수. 모니터링 강화는 바로 나간다
        policies.append(PolicyCandidate(
            policy_id=_new_policy_id("POL-CORDON"),
            policy_type=PolicyType.NODE_CORDON,
            risk_level=RiskLevel.HIGH,
            trigger_rule=rule_id,
            description=(
                f"[이상 탐지 연계] 노드 {node_id}의 GPU 과열({description[:60]}...) - "
                "신규 워크로드 스케줄링 차단(Cordon)을 요청합니다. 승인 필요."
            ),
            target_node=node_id,
            priority=1,
            estimated_impact="노드 격리: 신규 Pod 스케줄링 차단, 기존 워크로드는 유지",
            rollback_possible=True,  # uncordon
            evidence=evidence,
        ))
        policies.append(PolicyCandidate(
            policy_id=_new_policy_id("POL-MON"),
            policy_type=PolicyType.MONITOR_ONLY,
            risk_level=RiskLevel.LOW,
            trigger_rule=rule_id,
            description=f"[이상 탐지 연계] 노드 {node_id} GPU 과열 감지 - 모니터링을 강화합니다.",
            target_node=node_id,
            priority=1,
            estimated_impact="모니터링 강화: 서비스 영향 없음",
            evidence=evidence,
        ))

    elif anomaly_type in {"RULE-GPU-STALL", "RULE-GPU-MEM-LEAK", "RULE-POD-OOM"}:
        priority = 2 if anomaly_type in {"RULE-GPU-STALL", "RULE-POD-OOM"} else 3
        policies.append(PolicyCandidate(
            policy_id=_new_policy_id("POL-RESTART"),
            policy_type=PolicyType.POD_RESTART,
            risk_level=RiskLevel.MEDIUM,
            trigger_rule=rule_id,
            description=f"[이상 탐지 연계] {description[:100]} - 대상 워크로드 재시작을 요청합니다.",
            target_node=node_id,
            target_pod=target_pod,
            target_namespace=namespace,
            priority=priority,
            estimated_impact="Pod 재시작: 짧은 서비스 중단",
            rollback_possible=False,  # 재시작은 되돌릴 게 없음
            evidence=evidence,
        ))

    else:
        policies.append(PolicyCandidate(
            policy_id=_new_policy_id("POL-MON"),
            policy_type=PolicyType.MONITOR_ONLY,
            risk_level=RiskLevel.LOW,
            trigger_rule=rule_id,
            description=f"[이상 탐지 연계] {description[:100] or anomaly_type} - 모니터링을 강화합니다.",
            target_node=node_id,
            priority=5,
            estimated_impact="모니터링 강화: 서비스 영향 없음",
            evidence=evidence,
        ))

    return policies


def handle_event(event: dict) -> list[PolicyCandidate]:
    """검증 → 변환 → 중복 억제 → submit. 중복으로 건너뛴 정책은 반환값에 없다."""
    validate_event(event)
    submitted: list[PolicyCandidate] = []

    for policy in build_policies(event):
        if gateway.has_active_policy(policy.target_node, policy.policy_type):
            logger.info(
                "dpe_event_policy_skipped_duplicate node=%s type=%s anomaly=%s",
                policy.target_node, policy.policy_type.value, event["anomaly_id"],
            )
            continue
        gateway.submit(policy)
        submitted.append(policy)
        logger.info(
            "dpe_event_policy_submitted policy_id=%s type=%s risk=%s status=%s anomaly=%s",
            policy.policy_id, policy.policy_type.value,
            policy.risk_level.value, policy.status.value, event["anomaly_id"],
        )

    return submitted
