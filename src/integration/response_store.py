import json
import logging
from datetime import datetime

from src import config
from src.integration import anomaly_store
from src.models import ExecutionResult, HealStatus, PolicyCandidate, utc_now_str

logger = logging.getLogger(__name__)


def _ch_time(iso: str | None) -> str | None:
    if not iso:
        return None
    dt = datetime.fromisoformat(iso)
    return dt.strftime("%Y-%m-%d %H:%M:%S.") + f"{dt.microsecond // 1000:03d}"


def build_row(result: ExecutionResult, policy_status: str) -> dict:
    policy, res = result.policy, result.result or {}
    started, completed = result.started_at, result.completed_at
    duration = 0
    if started and completed:
        duration = max(0, int((datetime.fromisoformat(completed) - datetime.fromisoformat(started)).total_seconds() * 1000))
    verified = res.get("verified")
    return {
        "recorded_at": _ch_time(utc_now_str()),
        "execution_id": result.execution_id,
        "policy_id": policy.policy_id,
        "policy_type": policy.policy_type.value,
        "risk_level": policy.risk_level.value,
        "trigger_rule": policy.trigger_rule,
        "anomaly_id": str(policy.evidence.get("source_anomaly_id") or ""),
        "episode_id": episode_of(policy),
        "target": policy.target_node or "",
        "target_namespace": policy.target_namespace or "",
        "approved_by": policy.approved_by or "",
        "mode": str(res.get("mode") or ""),
        "heal_status": result.status.value,
        "policy_status": policy_status,
        "verified": None if verified is None else int(bool(verified)),
        "reason": str(result.error or res.get("verify_warning") or res.get("reason") or ""),
        "rollback": str(res.get("rollback") or ""),
        "started_at": _ch_time(started),
        "completed_at": _ch_time(completed),
        "duration_ms": duration,
        "targets": json.dumps(res.get("targets", []), ensure_ascii=False, default=str),
        "result": json.dumps(res, ensure_ascii=False, default=str),
    }


def episode_of(policy: PolicyCandidate) -> str:
    return policy.episode_id or str((policy.evidence or {}).get("recovered_episode_id") or "")


def build_closed_row(policy: PolicyCandidate, decided_by: str = "") -> dict:
    now = utc_now_str()
    return {
        "recorded_at": _ch_time(now),
        "execution_id": "",
        "policy_id": policy.policy_id,
        "policy_type": policy.policy_type.value,
        "risk_level": policy.risk_level.value,
        "trigger_rule": policy.trigger_rule,
        "anomaly_id": str(policy.evidence.get("source_anomaly_id") or ""),
        "episode_id": episode_of(policy),
        "target": policy.target_node or "",
        "target_namespace": policy.target_namespace or "",
        "approved_by": policy.approved_by or "",
        "mode": "",
        "heal_status": "",
        "policy_status": policy.status.value,
        "verified": None,
        "reason": policy.status_reason or "",
        "rollback": "",
        "started_at": _ch_time(policy.created_at),
        "completed_at": _ch_time(now),
        "duration_ms": 0,
        "targets": "[]",
        "result": json.dumps({"closed_without_execution": policy.status.value, "decided_by": decided_by},
                             ensure_ascii=False),
    }


def record_closed(policy: PolicyCandidate, decided_by: str = "") -> bool:
    if not config.RESPONSE_RECORD_TO_CLICKHOUSE:
        return False
    try:
        anomaly_store.insert_rows(config.CLICKHOUSE_RESPONSE_TABLE, [build_closed_row(policy, decided_by)])
        return True
    except Exception as exc:
        logger.error("response_record_failed policy_id=%s closed=%s reason=%s", policy.policy_id, policy.status.value, exc)
        return False


def record_closed_many(policies: list[PolicyCandidate], decided_by: str = "") -> bool:
    if not config.RESPONSE_RECORD_TO_CLICKHOUSE or not policies:
        return False
    try:
        anomaly_store.insert_rows(config.CLICKHOUSE_RESPONSE_TABLE, [build_closed_row(p, decided_by) for p in policies])
        return True
    except Exception as exc:
        logger.error("response_record_failed closed_many=%d reason=%s", len(policies), exc)
        return False


def record(result: ExecutionResult, policy_status: str) -> bool:
    if not config.RESPONSE_RECORD_TO_CLICKHOUSE or result.status == HealStatus.SKIPPED:
        return False
    try:
        anomaly_store.insert_rows(config.CLICKHOUSE_RESPONSE_TABLE, [build_row(result, policy_status)])
        return True
    except Exception as exc:
        logger.error("response_record_failed policy_id=%s exec_id=%s reason=%s",
                     result.policy.policy_id, result.execution_id, exc)
        return False
