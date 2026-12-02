import logging
import threading
import uuid

from src import config
from src.dpe import active_anomalies
from src.gateway import gateway
from src.heal import orchestrated, reasons
from src.heal.executor import execute, rollback
from src.heal.validator import verify
from src.integration import notifier, response_store
from src.models import ExecutionResult, HealStatus, PolicyCandidate, PolicyType, utc_now_str

logger = logging.getLogger(__name__)

_request_recorded: dict[str, threading.Event] = {}
_recorded_lock = threading.Lock()
REQUEST_RECORD_WAIT_SECONDS = 30


def _recorded(policy_id: str) -> threading.Event:
    with _recorded_lock:
        return _request_recorded.setdefault(policy_id, threading.Event())


def _cancel_if_resolved(policy: PolicyCandidate) -> ExecutionResult | None:
    if not policy.episode_id or not active_anomalies.is_resolved(policy.episode_id):
        return None

    reason = reasons.format_reason(reasons.ANOMALY_RESOLVED, "실행 직전 확인에서 해제된 이상")
    gateway.cancel(policy.policy_id, reason=reason)
    logger.info(
        "policy_execution_skipped_resolved policy_id=%s type=%s episode=%s",
        policy.policy_id, policy.policy_type.value, policy.episode_id,
    )
    return ExecutionResult(
        execution_id=f"EXEC-{uuid.uuid4().hex[:8]}",
        policy=policy,
        status=HealStatus.CANCELLED,
        result={"skipped": "anomaly_resolved"},
        error=reason,
        completed_at=utc_now_str(),
    )


def _skip_virtual(policy: PolicyCandidate) -> ExecutionResult | None:
    if policy.policy_type == PolicyType.MONITOR_ONLY or not (policy.evidence or {}).get("virtual"):
        return None
    reason = reasons.format_reason(reasons.VIRTUAL_TARGET, "가상 K8s 상태 주입 — 클러스터를 바꾸지 않음")
    gateway.cancel(policy.policy_id, reason=reason)
    logger.info("policy_execution_skipped_virtual policy_id=%s type=%s", policy.policy_id, policy.policy_type.value)
    return ExecutionResult(
        execution_id=f"EXEC-{uuid.uuid4().hex[:8]}",
        policy=policy,
        status=HealStatus.CANCELLED,
        result={"skipped": "virtual_target"},
        error=reason,
        completed_at=utc_now_str(),
    )


def run_policy_flow(policy: PolicyCandidate) -> ExecutionResult:
    result = _run(policy)
    current = gateway.get(policy.policy_id)
    response_store.record(result, current.status.value if current else "")
    if result.result.get("awaiting_feedback"):
        _recorded(policy.policy_id).set()
    return result


def _run(policy: PolicyCandidate) -> ExecutionResult:
    skipped = _cancel_if_resolved(policy) or _skip_virtual(policy)
    if skipped is not None:
        return skipped

    result = execute(policy)
    if result.status != HealStatus.SUCCESS:
        return result

    result = verify(result)
    verified = result.result.get("verified")

    if (
        config.HEAL_ROLLBACK_ON_VERIFY_FAILURE
        and verified is False
        and policy.rollback_possible
    ):
        logger.warning(
            "policy_verify_failed_rollback policy_id=%s exec_id=%s",
            policy.policy_id, result.execution_id,
        )
        result = rollback(result)

    if result.status == HealStatus.ROLLED_BACK:
        return result

    if verified is True:
        gateway.mark_verified(policy.policy_id, True, reason=str(result.result.get("reason", "")),
                              execution=result.result)
    elif "verified" in result.result:
        reason = str(result.result.get("verify_warning") or "verification failed")
        gateway.mark_verified(policy.policy_id, False, reason=reason, execution=result.result)
        notifier.notify_async(
            f"정책 검증 실패 {policy.policy_id}",
            f"{policy.policy_type.value} on {policy.target_node}: {reason}",
            level="critical",
            fields={"exec_id": result.execution_id, "rule": policy.trigger_rule},
        )
    else:
        timeout = config.ORCHESTRATOR_FEEDBACK_TIMEOUT_SECONDS if policy.policy_type in orchestrated.TYPES else None
        if policy.policy_type in orchestrated.NODE_SCALE_TYPES:
            timeout = config.NODE_SCALE_FEEDBACK_TIMEOUT_SECONDS
        gateway.mark_awaiting_feedback(policy.policy_id, timeout)
        logger.info("policy_flow_awaiting_feedback policy_id=%s exec_id=%s", policy.policy_id, result.execution_id)

    return result


def complete_orchestrated(policy_id: str, feedback: dict) -> ExecutionResult | None:
    policy = gateway.get(policy_id)
    if policy is not None and policy.policy_type in orchestrated.TYPES and policy.status.value in ("executing", "executed"):
        _recorded(policy_id).wait(REQUEST_RECORD_WAIT_SECONDS)
        policy = gateway.get(policy_id)
    if policy is None or policy.policy_type not in orchestrated.TYPES or policy.status.value != "executed" \
            or (policy.execution or {}).get("request_id") != feedback.get("request_id"):
        logger.warning("orchestrator_feedback_ignored policy_id=%s request_id=%s", policy_id, feedback.get("request_id"))
        return None
    with _recorded_lock:
        _request_recorded.pop(policy_id, None)
    if policy.policy_type == PolicyType.IMAGE_PREPULL:
        gateway.mark_awaiting_feedback(policy_id, config.ACTION_IMAGE_PREPULL_SECONDS + config.ORCHESTRATOR_FEEDBACK_TIMEOUT_SECONDS)
    result = orchestrated.complete(policy, feedback)
    if result.result.get("next_stage") and result.status != HealStatus.FAILED:
        gateway.mark_awaiting_feedback(policy_id, config.ACTION_RECREATE_WAIT_SECONDS + config.ORCHESTRATOR_FEEDBACK_TIMEOUT_SECONDS)
        result = orchestrated.advance(policy, result)
        if result.status == HealStatus.SUCCESS:
            gateway.mark_done(policy_id, True, execution=result.result)
            gateway.mark_awaiting_feedback(policy_id, config.ORCHESTRATOR_FEEDBACK_TIMEOUT_SECONDS)
            current = gateway.get(policy_id)
            response_store.record(result, current.status.value if current else "")
            _recorded(policy_id).set()
            return result
    verified = result.result.get("verified")
    if result.status == HealStatus.FAILED:
        reason = result.error or "orchestrator failed"
    elif verified is True:
        reason = ""
    else:
        reason = str(result.result.get("verify_warning") or "verification failed")
    gateway.mark_verified(policy_id, verified is True and result.status != HealStatus.FAILED, reason=reason,
                          execution=result.result)
    if reason:
        notifier.notify_async(
            f"정책 검증 실패 {policy_id}" if result.status != HealStatus.FAILED else f"정책 실행 실패 {policy_id}",
            f"{policy.policy_type.value} on {policy.target_node}: {reason}",
            level="critical", fields={"exec_id": result.execution_id, "rule": policy.trigger_rule},
        )
    elif result.result.get("mode") == "none" and policy.policy_type in orchestrated.DELEGATE_TYPES and policy.action_params.get("alert", True):
        notifier.notify_async(f"미실행 통지 {policy_id}", policy.description, level="warning",
                              fields={"exec_id": result.execution_id, "rule": policy.trigger_rule})
    current = gateway.get(policy_id)
    response_store.record(result, current.status.value if current else "")
    logger.info("orchestrator_feedback_applied policy_id=%s status=%s", policy_id, current.status.value if current else "-")
    return result
