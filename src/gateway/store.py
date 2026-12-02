import json
import logging
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from src import config
from src.heal import reasons
from src.integration import response_store
from src.models import PolicyCandidate, PolicyStatus, PolicyType

logger = logging.getLogger(__name__)

_store: dict[str, PolicyCandidate] = {}
_store_lock = threading.Lock()

_RESTORABLE_STATUSES = {
    PolicyStatus.PENDING,
    PolicyStatus.AUTO_APPROVED,
    PolicyStatus.AWAITING_APPROVAL,
    PolicyStatus.APPROVED,
}

_loaded_episodes: dict[str, dict[str, list[str]]] = {}
_loaded_cordons: dict[str, list[tuple[str, str]]] = {}


def _persist(policy: PolicyCandidate):
    try:
        path = Path(config.GATEWAY_STATE_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(policy.to_dict(), ensure_ascii=False) + "\n")
    except Exception as exc:
        logger.error("gateway_persist_failed policy_id=%s err=%s", policy.policy_id, exc)


def load_state(keep_escalated_episodes: frozenset | set = frozenset()) -> int:
    _loaded_episodes.clear()
    _loaded_cordons.clear()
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
    interrupted: list[PolicyCandidate] = []
    not_resumed: list[PolicyCandidate] = []
    cordons: dict[str, list[tuple[str, str]]] = {}
    recovered: set[str] = set()
    with _store_lock:
        for policy in latest.values():
            if policy.episode_id:
                _loaded_episodes.setdefault(policy.episode_id, {})
            if policy.policy_type == PolicyType.NODE_CORDON and policy.episode_id \
                    and policy.status in (PolicyStatus.VERIFIED, PolicyStatus.EXECUTED):
                cordons.setdefault(policy.episode_id, []).append((policy.target_node, policy.policy_id))
            elif policy.policy_type == PolicyType.NODE_UNCORDON and (policy.evidence or {}).get("recovered_episode_id"):
                recovered.add(policy.evidence["recovered_episode_id"])
            if policy.status == PolicyStatus.EXECUTING:
                policy.status = PolicyStatus.FAILED
                policy.status_reason = reasons.format_reason(
                    reasons.INTERRUPTED, "실행 도중 재시작돼 결과를 모른다. 클러스터 상태를 직접 확인해야 한다")
                interrupted.append(policy)
            elif policy.status in _RESTORABLE_STATUSES or (
                    policy.status == PolicyStatus.ESCALATED and policy.episode_id in keep_escalated_episodes):
                if policy.status == PolicyStatus.AWAITING_APPROVAL and not policy.approval_deadline:
                    policy.approval_deadline = _default_deadline(policy.created_at)
                _store[policy.policy_id] = policy
                restored += 1
            elif policy.status == PolicyStatus.ESCALATED:
                policy.status = PolicyStatus.CANCELLED
                policy.status_reason = reasons.format_reason(
                    reasons.RESTART_NOT_RESUMED, "승인 기한이 지난 채 재시작돼 이어받지 않았다. 이상이 계속되면 새 정책으로 다시 요청한다")
                not_resumed.append(policy)
                if policy.episode_id:
                    _loaded_episodes[policy.episode_id].setdefault(policy.policy_type.value, []).append(policy.policy_id)

    _loaded_cordons.update({ep: pairs for ep, pairs in cordons.items() if ep not in recovered})
    for policy in interrupted:
        _persist(policy)
        logger.warning(
            "gateway_interrupted_execution_marked_failed policy_id=%s type=%s node=%s",
            policy.policy_id, policy.policy_type.value, policy.target_node,
        )
    for policy in not_resumed:
        _persist(policy)
    response_store.record_closed_many(not_resumed, decided_by="system:restart")

    logger.info(
        "gateway_state_loaded restored=%d interrupted=%d not_resumed=%d total_seen=%d episodes=%d parse_errors=%d path=%s",
        restored, len(interrupted), len(not_resumed), len(latest), len(_loaded_episodes), errors, path,
    )
    return restored


def loaded_episodes() -> dict[str, dict[str, list[str]]]:
    return {ep: {t: list(ids) for t, ids in types.items()} for ep, types in _loaded_episodes.items()}


def loaded_cordons(episode_id: str) -> list[tuple[str, str]]:
    return list(_loaded_cordons.get(episode_id, ()))


def _default_deadline(created_at: str) -> str | None:
    try:
        created = datetime.fromisoformat(created_at)
    except (TypeError, ValueError):
        return None
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return datetime.fromtimestamp(
        created.timestamp() + config.GATEWAY_APPROVAL_TIMEOUT_SECONDS, tz=timezone.utc,
    ).isoformat()


def read_audit_log(limit: int = 100) -> list[dict]:
    limit = max(1, min(int(limit), 1000))
    path = Path(config.GATEWAY_STATE_PATH)
    if not path.exists():
        return []
    tail: deque = deque(maxlen=limit)
    try:
        with path.open("r", encoding="utf-8") as fp:
            for line in fp:
                line = line.strip()
                if line:
                    tail.append(line)
    except Exception as exc:
        logger.error("gateway_audit_read_failed err=%s", exc)
        return []
    records: list[dict] = []
    for line in tail:
        try:
            records.append(json.loads(line))
        except ValueError:
            continue
    return records


def clear_store():
    with _store_lock:
        _store.clear()
    _loaded_cordons.clear()
