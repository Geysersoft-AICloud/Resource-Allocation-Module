import json
import logging
import threading
import time
from datetime import datetime, timezone

from src import config
from src.dpe import state_rules
from src.dpe.event_handler import handle_event
from src.dpe.state_rules import StateFinding
from src.integration import anomaly_store, notifier
from src.k8s import state as k8s_state, virtual_state

logger = logging.getLogger(__name__)

SOURCE = "aae-k8s-state"

_lock = threading.Lock()
_last: dict = {"ran_at": None, "state": None, "fired": 0, "resolved": 0, "policies": 0, "errors": {}}


def _ch_ts(epoch: float) -> str:
    dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S.") + f"{dt.microsecond // 1000:03d}"


def target_of(finding: StateFinding) -> str:
    if finding.entity_kind == "Node":
        return finding.node
    return "/".join(p for p in (finding.namespace, finding.entity_kind, finding.entity_name) if p)


def finding_to_event(finding: StateFinding, episode_id: str, status: str, now: float, virtual: bool = False) -> dict:
    evidence = dict(finding.evidence)
    evidence.update({
        "manual_items": list(finding.manual_items),
        "entity_kind": finding.entity_kind,
        "entity_name": finding.entity_name,
        "namespace": finding.namespace,
        "node": finding.node,
        "finding_key": finding.key,
        "source": SOURCE,
    })
    if finding.entity_kind == "Pod":
        evidence["pod"] = finding.entity_name
    if virtual:
        evidence["virtual"] = True
    return {
        "anomaly_id": f"{finding.rule_id}-{episode_id}",
        "episode_id": episode_id,
        "status": status,
        "detected_at": _ch_ts(now),
        "anomaly_type": finding.rule_id,
        "severity": finding.severity,
        "node_id": target_of(finding),
        "gpu_id": None,
        "confidence": 1.0,
        "rule_id": finding.rule_id,
        "description": finding.description,
        "evidence": evidence,
        "taxonomy": finding.taxonomy,
        "model_version": "rule-v1",
        "source_path": "api",
        "operator_label": None,
    }


def _record(event: dict) -> bool:
    resolved = event["status"] != "firing"
    ev = event["evidence"]
    row = {
        "event_time": event["detected_at"],
        "received_at": event["detected_at"],
        "status": event["status"],
        "alertname": event["rule_id"],
        "severity": event["severity"],
        "fingerprint": event["anomaly_id"],
        "starts_at": event["detected_at"],
        "ends_at": event["detected_at"] if resolved else None,
        "labels": {
            "source": SOURCE,
            "rule_id": event["rule_id"],
            "anomaly_type": event["anomaly_type"],
            "node": event["node_id"],
            "gpu": "",
            "episode_id": event["episode_id"],
            "taxonomy": event["taxonomy"],
            "source_path": event["source_path"],
            "model_version": event["model_version"],
            "namespace": ev.get("namespace", ""),
            "entity": f"{ev.get('entity_kind', '')}/{ev.get('entity_name', '')}",
            "manual_items": ",".join(ev.get("manual_items", [])),
            **(dict([config.VIRTUAL_STATE_TEST_LABEL]) if ev.get("virtual") else {}),
        },
        "annotations": {"summary": event["description"], "confidence": "1.0"},
        "raw_payload": json.dumps(event, separators=(",", ":"), ensure_ascii=False, default=str),
    }
    try:
        anomaly_store.insert_rows(config.CLICKHOUSE_ANOMALY_TABLE, [row])
        return True
    except Exception as exc:
        logger.error("k8s_state_record_failed anomaly=%s err=%s", event["anomaly_id"], exc)
        return False


def _emit(finding: StateFinding, episode_id: str, status: str, now: float, summary: dict) -> None:
    event = finding_to_event(finding, episode_id, status, now, virtual_state.mark(finding, status))
    if config.STATE_RECORD_TO_CLICKHOUSE and _record(event):
        summary["recorded"] += 1
    if status == "firing" and finding.severity == "critical" and config.STATE_NOTIFY_CRITICAL:
        notifier.notify_async(
            f"[K8s 상태] {finding.rule_id} {target_of(finding)}",
            finding.description,
            level="critical",
            fields={"rule": finding.rule_id, "items": ",".join(finding.manual_items), "episode": episode_id},
        )
        summary["notified"] += 1
    try:
        summary["policies"] += len(handle_event(event))
    except Exception as exc:
        logger.error("k8s_state_policy_error rule=%s status=%s err=%s", finding.rule_id, status, exc)


def run_state_cycle(now: float | None = None) -> dict:
    if not config.STATE_COLLECTOR_ENABLED:
        return {"enabled": False}
    now = time.time() if now is None else now
    summary = {"enabled": True, "fired": 0, "resolved": 0, "policies": 0, "recorded": 0, "notified": 0, "errors": {}}
    try:
        state = k8s_state.collect_state(now)
        virtual_state.apply(state, now)
        fired, resolved = state_rules.evaluate(state, now)
    except Exception as exc:
        logger.error("k8s_state_cycle_error err=%s", exc)
        summary["errors"]["cycle"] = str(exc)[:300]
        with _lock:
            _last.update(ran_at=now, errors=dict(summary["errors"]))
        return summary

    summary.update(fired=len(fired), resolved=len(resolved), errors=dict(state.errors))
    state_rules.persist(config.STATE_COLLECTOR_STATE_PATH, now)
    for finding, episode_id in fired:
        _emit(finding, episode_id, "firing", now, summary)
    for finding, episode_id in resolved:
        _emit(finding, episode_id, "resolved", now, summary)

    with _lock:
        _last.update(ran_at=now, state=state.summary(), fired=len(fired), resolved=len(resolved),
                     policies=summary["policies"], errors=dict(state.errors))
    logger.info(
        "k8s_state_cycle_done fired=%d resolved=%d active=%d policies=%d recorded=%d errors=%d",
        len(fired), len(resolved), len(state_rules.active_findings()), summary["policies"],
        summary["recorded"], len(state.errors),
    )
    return summary


def last_state_summary() -> dict:
    with _lock:
        out = dict(_last)
    out["enabled"] = config.STATE_COLLECTOR_ENABLED
    out["ran_at"] = None if out["ran_at"] is None else datetime.fromtimestamp(out["ran_at"], tz=timezone.utc).isoformat()
    out["active_findings"] = state_rules.active_findings()
    return out


def reset():
    state_rules.reset()
    virtual_state.reset()
    with _lock:
        _last.update(ran_at=None, state=None, fired=0, resolved=0, policies=0, errors={})
