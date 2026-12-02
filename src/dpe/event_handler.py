import logging
import uuid

from src import config
from src.dpe import action_policies, active_anomalies, delegation, diagnosis, guidance, node_scaling, policy_map, step_policies
from src.gateway import gateway
from src.models import PolicyCandidate, PolicyStatus, PolicyType, RiskLevel

logger = logging.getLogger(__name__)

_REQUIRED_FIELDS = ("anomaly_id", "anomaly_type", "severity", "node_id")


def _new_policy_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def validate_event(event: object) -> dict:
    if not isinstance(event, dict):
        raise ValueError("event must be a JSON object")
    missing = [f for f in _REQUIRED_FIELDS if not event.get(f)]
    if missing:
        raise ValueError(f"missing required field(s): {', '.join(missing)}")
    if not isinstance(event.get("evidence", {}), dict):
        raise ValueError("evidence must be an object")
    status = event.get("status", "firing")
    if status not in {"firing", "resolved"}:
        raise ValueError(f"status must be firing or resolved, got {status!r}")
    return event


def is_actionable(event: dict) -> bool:
    return str(event.get("status", "firing")) == "firing"


def build_policies(event: dict) -> list[PolicyCandidate]:
    anomaly_type = str(event["anomaly_type"])
    severity = str(event["severity"]).lower()
    node_id = str(event["node_id"])
    anomaly_id = str(event["anomaly_id"])
    rule_id = str(event.get("rule_id", anomaly_type))
    description = str(event.get("description", ""))
    evidence: dict = dict(event.get("evidence", {}))
    evidence["source_anomaly_id"] = anomaly_id
    evidence["source_anomaly_type"] = anomaly_type
    evidence["source_module"] = "anomaly-detection"

    target_pod = str(evidence.get("pod") or "") or None
    namespace = str(evidence.get("namespace") or "default")
    episode_id = str(event.get("episode_id") or "") or None

    handling = policy_map.lookup(anomaly_type, severity, node_scaling.items_of(evidence))
    action = handling.action
    note = ""
    if action in action_policies.ACTIONS and not action_policies.applicable(action, evidence):
        note = action_policies.NOT_APPLICABLE_NOTES.get(action, "")
        action = policy_map.MONITOR
    own = namespace == config.IMAGE_PREPULL_NAMESPACE
    if own:
        action = policy_map.MONITOR
    policies: list[PolicyCandidate] = []

    if action in (policy_map.CORDON, policy_map.CORDON_AND_DRAIN):
        policies.append(PolicyCandidate(
            policy_id=_new_policy_id("POL-CORDON"),
            policy_type=PolicyType.NODE_CORDON,
            risk_level=RiskLevel.HIGH,
            trigger_rule=rule_id,
            description=(
                f"[이상 탐지 연계] 노드 {node_id}의 {anomaly_type}({description[:60]}...) - "
                "신규 워크로드 스케줄링 차단(Cordon)을 요청합니다. 승인 필요."
            ),
            target_node=node_id,
            priority=handling.priority,
            estimated_impact="노드 격리: 신규 Pod 스케줄링 차단, 기존 워크로드는 유지",
            rollback_possible=True,
            evidence=evidence,
            episode_id=episode_id,
        ))
        policies.append(PolicyCandidate(
            policy_id=_new_policy_id("POL-MON"),
            policy_type=PolicyType.MONITOR_ONLY,
            risk_level=RiskLevel.LOW,
            trigger_rule=rule_id,
            description=f"[이상 탐지 연계] 노드 {node_id} {anomaly_type} 감지 - 모니터링을 강화합니다.",
            target_node=node_id,
            priority=handling.priority,
            estimated_impact="모니터링 강화: 서비스 영향 없음",
            evidence=evidence,
            episode_id=episode_id,
        ))
        if action == policy_map.CORDON_AND_DRAIN:
            policies.append(action_policies.build_drain(
                node_id=node_id, description=description,
                common={"trigger_rule": rule_id, "priority": handling.priority,
                        "evidence": evidence, "episode_id": episode_id},
            ))

    elif action == policy_map.POD_RESTART:
        if not target_pod:
            logger.info(
                "dpe_event_restart_downgraded_no_target anomaly=%s type=%s node=%s",
                anomaly_id, anomaly_type, node_id,
            )
            policies.append(PolicyCandidate(
                policy_id=_new_policy_id("POL-MON"),
                policy_type=PolicyType.MONITOR_ONLY,
                risk_level=RiskLevel.LOW,
                trigger_rule=rule_id,
                description=(
                    f"[이상 탐지 연계] {description[:100]} - 대상 Pod를 특정할 수 없어 "
                    "재시작 대신 모니터링을 강화합니다."
                ),
                target_node=node_id,
                priority=2,
                estimated_impact="모니터링 강화: 서비스 영향 없음",
                evidence=evidence,
                episode_id=episode_id,
            ))
        else:
            policies.append(PolicyCandidate(
                policy_id=_new_policy_id("POL-RESTART"),
                policy_type=PolicyType.POD_RESTART,
                risk_level=RiskLevel.MEDIUM,
                trigger_rule=rule_id,
                description=f"[이상 탐지 연계] {description[:100]} - 대상 워크로드 재시작을 요청합니다.",
                target_node=node_id,
                target_pod=target_pod,
                target_namespace=namespace,
                priority=handling.priority,
                estimated_impact="Pod 재시작: 짧은 서비스 중단",
                rollback_possible=False,
                evidence=evidence,
                episode_id=episode_id,
            ))

    elif action in action_policies.ACTIONS:
        policies.append(action_policies.build(
            action, node_id=node_id, description=description, pod=target_pod, namespace=namespace,
            common={"trigger_rule": rule_id, "priority": handling.priority,
                    "evidence": evidence, "episode_id": episode_id},
        ))

    else:
        policies.append(PolicyCandidate(
            policy_id=_new_policy_id("POL-MON"),
            policy_type=PolicyType.MONITOR_ONLY,
            risk_level=RiskLevel.LOW,
            trigger_rule=rule_id,
            description=f"[이상 탐지 연계] {description[:100] or anomaly_type} - {note + '. ' if note else ''}모니터링을 강화합니다.",
            target_node=node_id,
            priority=handling.priority,
            estimated_impact="모니터링 강화: 서비스 영향 없음",
            evidence=evidence,
            episode_id=episode_id,
        ))

    if not evidence.get("virtual") and not own:
        common = {"trigger_rule": rule_id, "priority": handling.priority, "evidence": evidence, "episode_id": episode_id}
        policies.extend(step_policies.for_event(node_id, description, evidence, common))
        policies.extend(node_scaling.for_event(node_id, description, evidence, common))
        policies.extend(diagnosis.for_event(node_id, description, evidence, common))
        policies.extend(delegation.for_event(node_id, description, evidence, common))
        policies.extend(guidance.for_event(node_id, description, evidence, common))
    return policies


def recovery_policies(event: dict) -> list[PolicyCandidate]:
    evidence = dict(event.get("evidence") or {})
    episode_id = str(event.get("episode_id") or "")
    handling = policy_map.lookup(str(event["anomaly_type"]), str(event["severity"]).lower())
    if not handling.uncordon_on_resolve or not episode_id or evidence.get("virtual"):
        return []
    node_id = str(event["node_id"])
    policies = gateway.list_all()
    if any(p.policy_type == PolicyType.NODE_UNCORDON and (p.evidence or {}).get("recovered_episode_id") == episode_id for p in policies):
        return []
    cordons = [p.policy_id for p in policies
               if p.episode_id == episode_id and p.policy_type == PolicyType.NODE_CORDON and p.target_node == node_id
               and p.status in (PolicyStatus.VERIFIED, PolicyStatus.EXECUTED)]
    cordons += [pid for node, pid in gateway.loaded_cordons(episode_id) if node == node_id]
    if not cordons:
        return []
    evidence.update(source_anomaly_id=str(event["anomaly_id"]), source_anomaly_type=str(event["anomaly_type"]),
                    source_module="anomaly-detection", recovered_episode_id=episode_id, cordon_policy_id=cordons[-1])
    return [action_policies.build_uncordon(node_id=node_id, anomaly_type=str(event["anomaly_type"]),
                                           rule_id=str(event.get("rule_id", event["anomaly_type"])), evidence=evidence)]


def _submit(policies: list[PolicyCandidate], anomaly_id: str) -> list[PolicyCandidate]:
    submitted = []
    for policy in policies:
        if policy.policy_type not in (PolicyType.DIAGNOSE, PolicyType.DELEGATE_NOTICE, PolicyType.GUIDE_NOTICE) \
                and gateway.has_active_policy(policy.target_node, policy.policy_type):
            logger.info(
                "dpe_event_policy_skipped_duplicate node=%s type=%s anomaly=%s",
                policy.target_node, policy.policy_type.value, anomaly_id,
            )
            continue
        gateway.submit(policy)
        submitted.append(policy)
        logger.info(
            "dpe_event_policy_submitted policy_id=%s type=%s risk=%s status=%s anomaly=%s",
            policy.policy_id, policy.policy_type.value,
            policy.risk_level.value, policy.status.value, anomaly_id,
        )
    return submitted


def handle_event(event: dict) -> list[PolicyCandidate]:
    validate_event(event)

    transition = active_anomalies.observe(event)
    episode_id = str(event.get("episode_id") or "")

    if transition == active_anomalies.STALE_FIRING:
        logger.info(
            "dpe_event_ignored_stale_firing episode=%s anomaly=%s type=%s node=%s",
            episode_id, event["anomaly_id"], event["anomaly_type"], event.get("node_id"),
        )
        return []

    if not is_actionable(event):
        cancelled = gateway.cancel_for_episode(episode_id, reason="이상 해제됨 (탐지 모듈 resolved)")
        logger.info(
            "dpe_event_ignored_not_firing anomaly=%s type=%s node=%s status=%s cancelled=%d",
            event["anomaly_id"], event["anomaly_type"],
            event.get("node_id"), event.get("status"), len(cancelled),
        )
        return _submit(recovery_policies(event), str(event["anomaly_id"]))

    if episode_id and active_anomalies.has_policies(episode_id):
        resumable = active_anomalies.take_resumable(episode_id)
        again = [p for p in build_policies(event) if p.policy_type.value in resumable] if resumable else []
        if not again:
            logger.info(
                "dpe_event_policy_skipped_same_episode episode=%s anomaly=%s type=%s node=%s",
                episode_id, event["anomaly_id"], event["anomaly_type"], event.get("node_id"),
            )
            return []
        for policy in again:
            replaced = resumable[policy.policy_type.value]
            policy.evidence = {**policy.evidence, "replaces_policy_ids": replaced}
            policy.description += f" (재시작으로 이어받지 못한 {', '.join(replaced)} 대신 다시 요청)"
        logger.info(
            "dpe_event_policy_resumed_after_restart episode=%s types=%s anomaly=%s",
            episode_id, ",".join(sorted({p.policy_type.value for p in again})), event["anomaly_id"],
        )
        return _submit(again, str(event["anomaly_id"]))

    submitted = _submit(build_policies(event), str(event["anomaly_id"]))

    if submitted:
        active_anomalies.mark_policies_created(episode_id)

    return submitted
