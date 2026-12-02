import json
import logging
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from src import config
from src.integration import anomaly_store
from src.models import PolicyCandidate

logger = logging.getLogger(__name__)

LABELS = ("true_positive", "false_positive", "hold")
_DEFAULT_BY_ACTION = {"approve": "true_positive", "reject": "false_positive", "hold": "hold"}
_write_lock = threading.Lock()


def label_for_action(action: str, override: str | None = None) -> str | None:
    if override:
        if override not in LABELS:
            raise ValueError(f"label must be one of {', '.join(LABELS)}")
        return override
    return _DEFAULT_BY_ACTION.get(action)


def _ch_now() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%d %H:%M:%S.") + f"{now.microsecond // 1000:03d}"


def build_row(policy: PolicyCandidate, action: str, actor: str, note: str = "", label: str | None = None) -> dict | None:
    anomaly_id = str(policy.evidence.get("source_anomaly_id") or "")
    if not anomaly_id:
        return None
    resolved = label_for_action(action, label)
    if resolved is None:
        return None
    return {
        "labeled_at": _ch_now(),
        "anomaly_id": anomaly_id,
        "policy_id": policy.policy_id,
        "label": resolved,
        "actor": str(actor or "")[:120],
        "action": action,
        "rule_id": str(policy.trigger_rule or ""),
        "anomaly_type": str(policy.evidence.get("source_anomaly_type") or policy.trigger_rule or ""),
        "node_id": str(policy.target_node or ""),
        "note": str(note or "")[:500],
    }


def _append_local(row: dict):
    path = Path(config.LABELS_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _write_lock:
        with path.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(row, ensure_ascii=False) + "\n")


def record(policy: PolicyCandidate, action: str, actor: str, note: str = "", label: str | None = None,
           sync: bool = False) -> dict | None:
    if not config.LABEL_FEEDBACK_ENABLED:
        return None
    try:
        row = build_row(policy, action, actor, note, label)
    except ValueError:
        raise
    if row is None:
        return None
    try:
        _append_local(row)
    except Exception as exc:
        logger.error("label_local_write_failed policy_id=%s err=%s", policy.policy_id, exc)
    try:
        if sync:
            anomaly_store.record_label(row)
        else:
            threading.Thread(target=anomaly_store.record_label, args=(row,), daemon=True, name="label-ch").start()
    except Exception as exc:
        logger.error("label_ch_dispatch_failed policy_id=%s err=%s", policy.policy_id, exc)
    logger.info("operator_label policy_id=%s anomaly_id=%s label=%s by=%s", policy.policy_id, row["anomaly_id"], row["label"], actor)
    return row


def read_labels(limit: int = 100) -> list[dict]:
    limit = max(1, min(int(limit), 1000))
    path = Path(config.LABELS_PATH)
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
        logger.error("label_read_failed err=%s", exc)
        return []
    out: list[dict] = []
    for line in tail:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out
