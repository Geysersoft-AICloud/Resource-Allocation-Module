import logging
import threading
from collections import OrderedDict

from src.models import utc_now_str

logger = logging.getLogger(__name__)

_RESOLVED_MEMORY = 500

ADDED = "added"
REFRESHED = "refreshed"
REMOVED = "removed"
RESOLVED_UNKNOWN = "resolved_unknown"
UNTRACKED = "untracked"
STALE_FIRING = "stale_firing"

_active: dict[str, dict] = {}
_resolved: OrderedDict[str, str] = OrderedDict()
_created_before: set[str] = set()
_resumable: dict[str, dict[str, list[str]]] = {}
_lock = threading.Lock()


def observe(event: dict) -> str:
    episode_id = str(event.get("episode_id") or "")
    anomaly_id = str(event.get("anomaly_id", ""))
    anomaly_type = str(event.get("anomaly_type", ""))
    node_id = str(event.get("node_id", ""))

    if not episode_id:
        logger.info(
            "dpe_active_anomaly_untracked anomaly=%s type=%s node=%s (episode_id 없음)",
            anomaly_id, anomaly_type, node_id,
        )
        return UNTRACKED

    now = utc_now_str()
    with _lock:
        if str(event.get("status", "firing")) == "firing":
            entry = _active.get(episode_id)
            if entry is None and episode_id in _resolved:
                transition = STALE_FIRING
            elif entry is None:
                _active[episode_id] = {
                    "episode_id": episode_id,
                    "anomaly_id": anomaly_id,
                    "anomaly_type": anomaly_type,
                    "node_id": node_id,
                    "gpu_id": event.get("gpu_id"),
                    "severity": str(event.get("severity", "")),
                    "items": _items(event.get("evidence") or {}),
                    "virtual": bool((event.get("evidence") or {}).get("virtual")),
                    "detected_at": event.get("detected_at"),
                    "first_seen": now,
                    "last_seen": now,
                    "policies_created": False,
                }
                transition = ADDED
            else:
                entry["last_seen"] = now
                transition = REFRESHED
        else:
            transition = REMOVED if _active.pop(episode_id, None) is not None else RESOLVED_UNKNOWN
            _resolved[episode_id] = now
            _resolved.move_to_end(episode_id)
            while len(_resolved) > _RESOLVED_MEMORY:
                _resolved.popitem(last=False)
        count = len(_active)

    logger.info(
        "dpe_active_anomaly_%s episode=%s anomaly=%s type=%s node=%s active=%d",
        transition, episode_id, anomaly_id, anomaly_type, node_id, count,
    )
    return transition


def _items(evidence: dict) -> list[str]:
    raw = evidence.get("manual_items") or []
    if isinstance(raw, str):
        raw = raw.split(",")
    return sorted({str(i).strip() for i in raw if str(i).strip()})


def snapshot(node_id: str | None = None) -> list[dict]:
    with _lock:
        entries = [dict(e) for e in _active.values()]
    if node_id is not None:
        entries = [e for e in entries if e["node_id"] == node_id]
    return sorted(entries, key=lambda e: e["first_seen"])


def is_resolved(episode_id: str) -> bool:
    with _lock:
        return bool(episode_id) and episode_id in _resolved


def has_policies(episode_id: str) -> bool:
    with _lock:
        entry = _active.get(episode_id)
        return bool(entry and entry["policies_created"]) or episode_id in _created_before


def restore_created(loaded: dict[str, dict[str, list[str]]]) -> None:
    with _lock:
        _created_before.update(loaded)
        _resumable.update({ep: types for ep, types in loaded.items() if types})
        resumable = len(_resumable)
    logger.info("dpe_active_anomaly_restored episodes=%d resumable=%d", len(loaded), resumable)


def take_resumable(episode_id: str) -> dict[str, list[str]]:
    with _lock:
        return _resumable.pop(episode_id, {})


def mark_policies_created(episode_id: str):
    with _lock:
        entry = _active.get(episode_id)
        if entry:
            entry["policies_created"] = True


def clear():
    with _lock:
        _active.clear()
        _resolved.clear()
        _created_before.clear()
        _resumable.clear()
