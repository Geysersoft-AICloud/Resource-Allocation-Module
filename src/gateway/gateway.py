"""
Human-in-the-Loop 승인 게이트웨이.
LOW → AUTO_APPROVED, MEDIUM/HIGH → AWAITING_APPROVAL.
상태는 인메모리 dict + JSONL append 로그. 재시작 시 load_state()로 미결 건만 복원.
"""
import json
import logging
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from src import config
from src.models import PolicyCandidate, PolicyStatus, RiskLevel, utc_now_str

logger = logging.getLogger(__name__)

_store: dict[str, PolicyCandidate] = {}     # policy_id → PolicyCandidate
_store_lock = threading.Lock()

# 재시작 시 다시 올릴 상태 (종결된 건은 로그에만 남긴다)
_RESTORABLE_STATUSES = {
    PolicyStatus.PENDING,
    PolicyStatus.AUTO_APPROVED,
    PolicyStatus.AWAITING_APPROVAL,
    PolicyStatus.APPROVED,
}


def submit(policy: PolicyCandidate) -> PolicyCandidate:
    """위험도로 분기. 미결 큐가 DPE_MAX_PENDING_POLICIES 이상이면 REJECTED."""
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
        return policy

    if policy.risk_level == RiskLevel.LOW:
        policy.status = PolicyStatus.AUTO_APPROVED
        policy.approved_at = utc_now_str()
        policy.approved_by = "system:auto"
        logger.info(
            "gateway_auto_approved policy_id=%s type=%s rule=%s",
            policy.policy_id, policy.policy_type.value, policy.trigger_rule,
        )
    else:
        policy.status = PolicyStatus.AWAITING_APPROVAL
        logger.warning(
            "gateway_awaiting_approval policy_id=%s type=%s risk=%s desc=%s",
            policy.policy_id, policy.policy_type.value,
            policy.risk_level.value, policy.description[:80],
        )

    with _store_lock:
        _store[policy.policy_id] = policy

    _persist(policy)
    return policy


def approve(policy_id: str, approved_by: str = "admin") -> PolicyCandidate | None:
    """AWAITING_APPROVAL 상태만 승인 가능. 아니면 None."""
    with _store_lock:
        policy = _store.get(policy_id)
    if not policy:
        logger.warning("gateway_approve_not_found policy_id=%s", policy_id)
        return None
    if policy.status != PolicyStatus.AWAITING_APPROVAL:
        logger.warning(
            "gateway_approve_invalid_status policy_id=%s status=%s",
            policy_id, policy.status.value,
        )
        return None

    policy.status = PolicyStatus.APPROVED
    policy.approved_at = utc_now_str()
    policy.approved_by = approved_by
    _persist(policy)
    logger.info("gateway_approved policy_id=%s by=%s", policy_id, approved_by)
    return policy


def reject(policy_id: str, reason: str = "", rejected_by: str = "admin") -> PolicyCandidate | None:
    with _store_lock:
        policy = _store.get(policy_id)
    if not policy:
        return None

    policy.status = PolicyStatus.REJECTED
    _persist(policy)
    logger.info("gateway_rejected policy_id=%s by=%s reason=%s", policy_id, rejected_by, reason)
    return policy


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
        return [
            p for p in _store.values()
            if p.status == PolicyStatus.AWAITING_APPROVAL
        ]


def get_approved_ready() -> list[PolicyCandidate]:
    """바로 실행해도 되는 것들 (AUTO_APPROVED + APPROVED)."""
    with _store_lock:
        return [
            p for p in _store.values()
            if p.status in {PolicyStatus.AUTO_APPROVED, PolicyStatus.APPROVED}
        ]


def mark_executing(policy_id: str):
    with _store_lock:
        policy = _store.get(policy_id)
        if policy:
            policy.status = PolicyStatus.EXECUTING
    if policy:
        _persist(policy)


def mark_done(policy_id: str, success: bool):
    with _store_lock:
        policy = _store.get(policy_id)
        if policy:
            policy.status = (
                PolicyStatus.EXECUTED if success else PolicyStatus.FAILED
            )
    if policy:
        _persist(policy)


def mark_rolled_back(policy_id: str):
    with _store_lock:
        policy = _store.get(policy_id)
        if policy:
            policy.status = PolicyStatus.ROLLED_BACK
    if policy:
        _persist(policy)


def has_active_policy(target_node: str | None, policy_type) -> bool:
    """같은 노드+타입의 미종결 정책이 있으면 True. 폴링/이벤트가 같은 걸 계속 만드는 것 방지."""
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


def _parse_created_at(value: str) -> float | None:
    # created_at은 UTC aware ISO 문자열. 예전에 time.mktime(strptime(...))으로 파싱했다가
    # 로컬 TZ로 해석돼서 서버 TZ에 따라 타임아웃이 몇 시간씩 어긋났음. 반드시 aware로 비교.
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except Exception:
        return None


def run_timeout_checker():
    while True:
        time.sleep(30)
        now = time.time()
        escalated: list[PolicyCandidate] = []
        with _store_lock:
            for policy in list(_store.values()):
                if policy.status != PolicyStatus.AWAITING_APPROVAL:
                    continue
                created = _parse_created_at(policy.created_at)
                if created is None:
                    continue
                elapsed = now - created
                if elapsed > config.GATEWAY_APPROVAL_TIMEOUT_SECONDS:
                    policy.status = PolicyStatus.ESCALATED
                    escalated.append(policy)
                    logger.warning(
                        "gateway_approval_timeout_escalated policy_id=%s elapsed=%.0fs",
                        policy.policy_id, elapsed,
                    )
        for policy in escalated:
            _persist(policy)


def start_background_checker():
    t = threading.Thread(target=run_timeout_checker, daemon=True, name="gateway-timeout-checker")
    t.start()
    logger.info("gateway_timeout_checker_started timeout=%ds", config.GATEWAY_APPROVAL_TIMEOUT_SECONDS)


def _persist(policy: PolicyCandidate):
    # append-only. 상태 전이마다 한 줄씩 쌓이고 load_state에서 마지막 줄이 이긴다
    try:
        path = Path(config.GATEWAY_STATE_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(policy.to_dict(), ensure_ascii=False) + "\n")
    except Exception as exc:
        logger.error("gateway_persist_failed policy_id=%s err=%s", policy.policy_id, exc)


def load_state() -> int:
    """JSONL replay. 미종결 정책만 스토어에 올리고 개수 반환. 기동 시 1회."""
    path = Path(config.GATEWAY_STATE_PATH)
    if not path.exists():
        logger.info("gateway_load_state_no_file path=%s", path)
        return 0

    latest: dict[str, PolicyCandidate] = {}
    errors = 0
    try:
        with path.open("r", encoding="utf-8") as fp:
            for line in fp:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    policy = PolicyCandidate.from_dict(data)
                    latest[policy.policy_id] = policy
                except Exception:
                    errors += 1
    except Exception as exc:
        logger.error("gateway_load_state_failed err=%s", exc)
        return 0

    restored = 0
    with _store_lock:
        for policy in latest.values():
            if policy.status in _RESTORABLE_STATUSES:
                _store[policy.policy_id] = policy
                restored += 1

    logger.info(
        "gateway_state_loaded restored=%d total_seen=%d parse_errors=%d path=%s",
        restored, len(latest), errors, path,
    )
    return restored


def clear_store():
    with _store_lock:
        _store.clear()
