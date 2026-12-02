import logging
import threading
import time
from datetime import datetime, timezone

from src import config
from src.gateway.store import (_persist, _store, _store_lock, clear_store, load_state, loaded_cordons, loaded_episodes,
                               read_audit_log)
from src.heal import reasons
from src.integration import labels, notifier, response_store
from src.models import PolicyCandidate, PolicyStatus, PolicyType, RiskLevel, utc_now_str

logger = logging.getLogger(__name__)


class InvalidTransition(Exception):

    def __init__(self, policy_id: str, status: PolicyStatus, action: str):
        super().__init__(f"policy {policy_id} is {status.value}; cannot {action}")
        self.policy_id = policy_id
        self.status = status
        self.action = action


def _parse_iso(value: str | None) -> float | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except Exception:
        return None


def _epoch_to_iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def _policy_fields(policy: PolicyCandidate) -> dict:
    return {
        "type": policy.policy_type.value,
        "risk": policy.risk_level.value,
        "node": policy.target_node or "",
        "pod": f"{policy.target_namespace}/{policy.target_pod}" if policy.target_pod else "",
        "rule": policy.trigger_rule,
    }


_NODE_SCALE_TYPES = {PolicyType.NODE_SCALE_OUT, PolicyType.NODE_SCALE_IN}


def _experiment_auto_approve(policy: PolicyCandidate) -> bool:
    return (policy.policy_type in _NODE_SCALE_TYPES
            and bool(config.GATEWAY_AUTO_APPROVE_NODES) and bool(config.GATEWAY_AUTO_APPROVE_RULES)
            and policy.target_node in config.GATEWAY_AUTO_APPROVE_NODES
            and policy.trigger_rule in config.GATEWAY_AUTO_APPROVE_RULES)


def submit(policy: PolicyCandidate) -> PolicyCandidate:
    with _store_lock:
        pending_count = sum(
            1 for p in _store.values()
            if p.status in {PolicyStatus.AWAITING_APPROVAL, PolicyStatus.AUTO_APPROVED, PolicyStatus.APPROVED}
        )
    if pending_count >= config.DPE_MAX_PENDING_POLICIES:
        policy.status = PolicyStatus.REJECTED
        logger.error(
            "gateway_queue_full policy_id=%s pending=%d max=%d → REJECTED",
            policy.policy_id, pending_count, config.DPE_MAX_PENDING_POLICIES,
        )
        _persist(policy)
        response_store.record_closed(policy, decided_by="system:queue_full")
        return policy

    experiment_auto = _experiment_auto_approve(policy)
    awaiting = policy.risk_level != RiskLevel.LOW and not experiment_auto
    if not awaiting:
        policy.status = PolicyStatus.AUTO_APPROVED
        policy.approved_at = utc_now_str()
        policy.approved_by = config.GATEWAY_AUTO_APPROVE_BY if experiment_auto else "system:auto"
        logger.info(
            "gateway_auto_approved policy_id=%s type=%s rule=%s",
            policy.policy_id, policy.policy_type.value, policy.trigger_rule,
        )
    else:
        policy.status = PolicyStatus.AWAITING_APPROVAL
        base = _parse_iso(policy.created_at) or time.time()
        policy.approval_deadline = _epoch_to_iso(base + config.GATEWAY_APPROVAL_TIMEOUT_SECONDS)
        logger.warning(
            "gateway_awaiting_approval policy_id=%s type=%s risk=%s desc=%s",
            policy.policy_id, policy.policy_type.value,
            policy.risk_level.value, policy.description[:80],
        )

    with _store_lock:
        _store[policy.policy_id] = policy

    _persist(policy)
    if awaiting:
        notifier.notify_async(
            f"승인 대기 정책 {policy.policy_id}", policy.description,
            level="warning", fields=_policy_fields(policy),
        )
    return policy


_DECIDABLE_STATUSES = {PolicyStatus.AWAITING_APPROVAL, PolicyStatus.ESCALATED}


def approve(policy_id: str, approved_by: str = "admin", label: str | None = None) -> PolicyCandidate | None:
    labels.label_for_action("approve", label)
    with _store_lock:
        policy = _store.get(policy_id)
        if not policy:
            logger.warning("gateway_approve_not_found policy_id=%s", policy_id)
            return None
        if policy.status not in _DECIDABLE_STATUSES:
            logger.warning(
                "gateway_approve_invalid_status policy_id=%s status=%s",
                policy_id, policy.status.value,
            )
            raise InvalidTransition(policy_id, policy.status, "approve")
        policy.status = PolicyStatus.APPROVED
        policy.approved_at = utc_now_str()
        policy.approved_by = approved_by
    _persist(policy)
    _label(policy, "approve", approved_by, "", label)
    logger.info("gateway_approved policy_id=%s by=%s", policy_id, approved_by)
    return policy


def reject(policy_id: str, reason: str = "", rejected_by: str = "admin",
           label: str | None = None) -> PolicyCandidate | None:
    labels.label_for_action("reject", label)
    with _store_lock:
        policy = _store.get(policy_id)
        if not policy:
            return None
        if policy.status not in _DECIDABLE_STATUSES:
            raise InvalidTransition(policy_id, policy.status, "reject")
        policy.status = PolicyStatus.REJECTED
        policy.status_reason = reason or None
    _persist(policy)
    response_store.record_closed(policy, decided_by=rejected_by)
    _label(policy, "reject", rejected_by, reason, label)
    logger.info("gateway_rejected policy_id=%s by=%s reason=%s", policy_id, rejected_by, reason or "-")
    return policy


def hold(policy_id: str, extend_seconds: int, held_by: str = "admin",
         note: str = "", label: str | None = None) -> PolicyCandidate | None:
    labels.label_for_action("hold", label)
    extend_seconds = max(1, int(extend_seconds))
    with _store_lock:
        policy = _store.get(policy_id)
        if not policy:
            return None
        if policy.status not in _DECIDABLE_STATUSES:
            raise InvalidTransition(policy_id, policy.status, "hold")
        now = time.time()
        current = _parse_iso(policy.approval_deadline) or now
        policy.approval_deadline = _epoch_to_iso(max(now, current) + extend_seconds)
        policy.status = PolicyStatus.AWAITING_APPROVAL
    _persist(policy)
    _label(policy, "hold", held_by, note, label)
    logger.info(
        "gateway_held policy_id=%s by=%s extend=%ds deadline=%s note=%s",
        policy_id, held_by, extend_seconds, policy.approval_deadline, note or "-",
    )
    return policy


def _label(policy: PolicyCandidate, action: str, actor: str, note: str, label: str | None):
    try:
        labels.record(policy, action, actor, note, label)
    except Exception as exc:
        logger.error("gateway_label_failed policy_id=%s action=%s err=%s", policy.policy_id, action, exc)


_CANCELLABLE_STATUSES = {
    PolicyStatus.PENDING,
    PolicyStatus.AUTO_APPROVED,
    PolicyStatus.AWAITING_APPROVAL,
    PolicyStatus.APPROVED,
    PolicyStatus.ESCALATED,
}


def cancel(policy_id: str, reason: str) -> PolicyCandidate | None:
    with _store_lock:
        policy = _store.get(policy_id)
        if not policy or policy.status not in _CANCELLABLE_STATUSES:
            return None
        policy.status = PolicyStatus.CANCELLED
        policy.status_reason = reason or None
    _persist(policy)
    logger.info(
        "gateway_cancelled policy_id=%s type=%s reason=%s",
        policy.policy_id, policy.policy_type.value, reason or "-",
    )
    return policy


def cancel_for_episode(episode_id: str, reason: str) -> list[PolicyCandidate]:
    if not episode_id:
        return []
    with _store_lock:
        targets = [
            p.policy_id for p in _store.values()
            if p.episode_id == episode_id and p.status in _CANCELLABLE_STATUSES
        ]
    cancelled = [p for p in (cancel(pid, reason) for pid in targets) if p is not None]
    for p in cancelled:
        response_store.record_closed(p, decided_by="system:anomaly_resolved")
    return cancelled


def get(policy_id: str) -> PolicyCandidate | None:
    with _store_lock:
        return _store.get(policy_id)


def list_all(status: PolicyStatus | None = None) -> list[PolicyCandidate]:
    with _store_lock:
        policies = list(_store.values())
    if status is not None:
        policies = [p for p in policies if p.status == status]
    return sorted(policies, key=lambda p: p.created_at)


def get_pending_approvals() -> list[PolicyCandidate]:
    with _store_lock:
        return [p for p in _store.values() if p.status in _DECIDABLE_STATUSES]


def get_approved_ready() -> list[PolicyCandidate]:
    with _store_lock:
        return [
            p for p in _store.values()
            if p.status in {PolicyStatus.AUTO_APPROVED, PolicyStatus.APPROVED}
        ]


def claim_for_execution(policy_id: str) -> PolicyCandidate | None:
    with _store_lock:
        policy = _store.get(policy_id)
        if not policy or policy.status not in {PolicyStatus.APPROVED, PolicyStatus.AUTO_APPROVED}:
            return None
        policy.status = PolicyStatus.EXECUTING
    _persist(policy)
    return policy


def mark_done(policy_id: str, success: bool, reason: str = "", execution: dict | None = None):
    with _store_lock:
        policy = _store.get(policy_id)
        if policy and success and policy.status in {PolicyStatus.VERIFIED, PolicyStatus.FAILED}:
            policy = None
        elif policy:
            policy.status = (
                PolicyStatus.EXECUTED if success else PolicyStatus.FAILED
            )
            policy.status_reason = None if success else (reason or None)
            if execution is not None:
                policy.execution = dict(execution)
    if policy:
        _persist(policy)


def mark_verified(policy_id: str, verified: bool, reason: str = "", execution: dict | None = None):
    with _store_lock:
        policy = _store.get(policy_id)
        if policy:
            policy.status = PolicyStatus.VERIFIED if verified else PolicyStatus.FAILED
            policy.status_reason = reason or None
            policy.feedback_deadline = None
            if execution is not None:
                policy.execution = dict(execution)
    if policy:
        _persist(policy)
        logger.info(
            "gateway_marked_verified policy_id=%s status=%s reason=%s",
            policy_id, policy.status.value, reason or "-",
        )


def note_request(policy_id: str, request_id: str) -> None:
    with _store_lock:
        policy = _store.get(policy_id)
        if policy:
            policy.execution = {"request_id": request_id, "awaiting_feedback": True}


def mark_awaiting_feedback(policy_id: str, timeout_seconds: int | None = None) -> PolicyCandidate | None:
    with _store_lock:
        policy = _store.get(policy_id)
        if not policy or policy.status != PolicyStatus.EXECUTED:
            return None
        seconds = config.KETI_FEEDBACK_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
        policy.feedback_deadline = _epoch_to_iso(time.time() + max(1, seconds))
    _persist(policy)
    return policy


def apply_feedback(policy_id: str, success: bool, detail: str = "") -> PolicyCandidate | None:
    with _store_lock:
        policy = _store.get(policy_id)
        if not policy:
            return None
        if policy.policy_type not in {PolicyType.SCALE_OUT, PolicyType.REBALANCE} \
                or policy.status not in {PolicyStatus.EXECUTING, PolicyStatus.EXECUTED}:
            raise InvalidTransition(policy_id, policy.status, "apply orchestrator feedback")
        policy.status = PolicyStatus.VERIFIED if success else PolicyStatus.FAILED
        policy.status_reason = None if success else reasons.format_reason(reasons.ORCHESTRATOR_FAILED, detail)
        policy.feedback_deadline = None
    _persist(policy)
    return policy


_ROLLBACKABLE_FAILED_CODES = {reasons.VERIFY_TIMEOUT, reasons.VERIFY_INCONCLUSIVE}


def begin_rollback(policy_id: str, requested_by: str = "admin") -> tuple[PolicyCandidate, PolicyStatus] | None:
    with _store_lock:
        policy = _store.get(policy_id)
        if not policy:
            return None
        rollbackable = policy.status == PolicyStatus.VERIFIED or (
            policy.status == PolicyStatus.FAILED
            and reasons.code_of(policy.status_reason) in _ROLLBACKABLE_FAILED_CODES
        )
        if policy.policy_type != PolicyType.NODE_CORDON or not rollbackable:
            raise InvalidTransition(policy_id, policy.status, "rollback")
        previous = policy.status
        policy.status = PolicyStatus.EXECUTING
    _persist(policy)
    logger.info("gateway_rollback_claimed policy_id=%s by=%s previous=%s", policy_id, requested_by, previous.value)
    return policy, previous


def restore_status(policy_id: str, status: PolicyStatus) -> PolicyCandidate | None:
    with _store_lock:
        policy = _store.get(policy_id)
        if not policy:
            return None
        policy.status = status
    _persist(policy)
    return policy


def mark_rolled_back(policy_id: str, reason: str = ""):
    with _store_lock:
        policy = _store.get(policy_id)
        if policy:
            policy.status = PolicyStatus.ROLLED_BACK
            if reason:
                policy.status_reason = reason
    if policy:
        _persist(policy)


def has_active_policy(target_node: str | None, policy_type) -> bool:
    active = {
        PolicyStatus.PENDING, PolicyStatus.AUTO_APPROVED,
        PolicyStatus.AWAITING_APPROVAL, PolicyStatus.APPROVED,
        PolicyStatus.EXECUTING,
    }
    with _store_lock:
        return any(
            p.target_node == target_node
            and p.policy_type == policy_type
            and p.status in active
            for p in _store.values()
        )


def escalate_expired(now: float | None = None) -> list[PolicyCandidate]:
    now = time.time() if now is None else now
    escalated: list[PolicyCandidate] = []
    feedback_timed_out: list[PolicyCandidate] = []
    with _store_lock:
        for policy in list(_store.values()):
            if policy.status == PolicyStatus.EXECUTED and policy.feedback_deadline:
                deadline = _parse_iso(policy.feedback_deadline)
                if deadline is not None and now > deadline:
                    policy.status = PolicyStatus.FAILED
                    policy.status_reason = reasons.format_reason(
                        reasons.FEEDBACK_TIMEOUT, "오케스트레이터 실행 결과가 기한 안에 오지 않았다")
                    policy.feedback_deadline = None
                    feedback_timed_out.append(policy)
                continue
            if policy.status != PolicyStatus.AWAITING_APPROVAL:
                continue
            deadline = _parse_iso(policy.approval_deadline)
            if deadline is None:
                created = _parse_iso(policy.created_at)
                if created is None:
                    continue
                deadline = created + config.GATEWAY_APPROVAL_TIMEOUT_SECONDS
            if now > deadline:
                policy.status = PolicyStatus.ESCALATED
                escalated.append(policy)
                logger.warning(
                    "gateway_approval_timeout_escalated policy_id=%s elapsed=%.0fs",
                    policy.policy_id, now - (_parse_iso(policy.created_at) or deadline),
                )
    for policy in escalated:
        _persist(policy)
        notifier.notify_async(
            f"승인 타임아웃 에스컬레이션 {policy.policy_id}", policy.description,
            level="critical", fields=_policy_fields(policy),
        )
    for policy in feedback_timed_out:
        _persist(policy)
        response_store.record_closed(policy, decided_by="system:feedback_timeout")
        logger.warning("gateway_feedback_timeout policy_id=%s type=%s", policy.policy_id, policy.policy_type.value)
        notifier.notify_async(
            f"오케스트레이터 피드백 타임아웃 {policy.policy_id}", policy.description,
            level="critical", fields=_policy_fields(policy),
        )
    return escalated


def run_timeout_checker():
    while True:
        time.sleep(30)
        try:
            escalate_expired()
        except Exception as exc:
            logger.error("gateway_timeout_checker_error err=%s", exc)


def start_background_checker():
    t = threading.Thread(target=run_timeout_checker, daemon=True, name="gateway-timeout-checker")
    t.start()
    logger.info("gateway_timeout_checker_started timeout=%ds", config.GATEWAY_APPROVAL_TIMEOUT_SECONDS)
