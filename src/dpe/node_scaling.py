import logging
import uuid

from src.dpe import active_anomalies, policy_map
from src.gateway import gateway
from src.integration import notifier
from src.k8s import client as k8s
from src.models import PolicyCandidate, PolicyType, RiskLevel
from src import config

logger = logging.getLogger(__name__)

SCALE_OUT_ITEMS = {"#11", "#31", "#34", "#37", "#40", "#44", "#54", "#64", "#65", "#66", "#67"}
NEEDS_PENDING = {"#40", "#44", "#54"}
SCALE_IN_ITEMS = {"#8", "#16"}
FAILOVER_ITEMS = {"#1", "#2", "#27", "#33"}
SCALED_IN_STATES = {"out-of-service", "stopped", "stopping"}
CONTROL_PLANE_LABEL = "node-role.kubernetes.io/control-plane"
LOW_UTIL_ALERT = "ALERT-GPU-LOW-UTIL"
MEMCOPY_ALERT = "ALERT-GPU-MEMCOPY-HIGH"
_ALERT_ITEMS = {LOW_UTIL_ALERT: "#8", MEMCOPY_ALERT: "#9"}
NO_WORKER_TARGET = "node-pool/scale-out"


def items_of(evidence: dict) -> set[str]:
    raw = evidence.get("manual_items") or []
    if isinstance(raw, str):
        raw = raw.split(",")
    items = {str(i).strip() for i in raw if str(i).strip()}
    if not items and evidence.get("source_anomaly_type") in _ALERT_ITEMS:
        return {_ALERT_ITEMS[evidence["source_anomaly_type"]]}
    return items


def relevant(evidence: dict) -> bool:
    items = items_of(evidence)
    return len(items) == 1 and bool(items & (SCALE_OUT_ITEMS | SCALE_IN_ITEMS | FAILOVER_ITEMS))


def _pool() -> list[dict]:
    out = []
    for n in k8s.list_all("/api/v1/nodes"):
        meta, spec, status = n.get("metadata") or {}, n.get("spec") or {}, n.get("status") or {}
        labels = meta.get("labels") or {}
        try:
            gpu = int((status.get("allocatable") or {}).get("nvidia.com/gpu") or 0)
        except ValueError:
            gpu = 0
        out.append({
            "name": meta.get("name", ""),
            "scalable": labels.get(config.NODE_SCALE_POOL_LABEL) == config.NODE_SCALE_POOL_VALUE and CONTROL_PLANE_LABEL not in labels,
            "gpu": gpu,
            "ready": any(c.get("type") == "Ready" and c.get("status") == "True" for c in status.get("conditions") or []),
            "schedulable": not spec.get("unschedulable"),
            "state": (meta.get("annotations") or {}).get(k8s.SCALE_STATE_ANNOTATION, ""),
        })
    return out


def _in_service(n: dict) -> bool:
    return n["gpu"] > 0 and n["ready"] and n["schedulable"] and n["state"] not in SCALED_IN_STATES


def _has_active_anomaly(node: str) -> bool:
    return any(policy_map.lookup(e["anomaly_type"], e["severity"]).holds_polling for e in active_anomalies.snapshot(node))


def _scaled_in(pool: list[dict], exclude: str = "") -> list[str]:
    return sorted(n["name"] for n in pool
                  if n["scalable"] and n["name"] != exclude and n["state"] in SCALED_IN_STATES
                  and not _has_active_anomaly(n["name"]))


def _unschedulable_pending() -> list[str]:
    out = []
    for p in k8s.list_all("/api/v1/pods", {"fieldSelector": "status.phase=Pending"}):
        for c in (p.get("status") or {}).get("conditions") or []:
            if c.get("type") == "PodScheduled" and c.get("status") == "False" and c.get("reason") == "Unschedulable":
                out.append(f"{p['metadata'].get('namespace')}/{p['metadata'].get('name')}")
                break
    return out


def gpu_pods(node: str) -> list:
    return [p for p in k8s.list_pods(namespace=None, node_name=node)
            if p.phase == "Running" and p.gpu_requested > 0 and p.owner_kind not in ("DaemonSet", "Node") and not p.deleting]


def running_gpu_pods(node: str) -> list[str]:
    return [f"{p.namespace}/{p.name}" for p in gpu_pods(node)]


def _policy(direction: str, target: str, text: str, impact: str, common: dict, params: dict) -> PolicyCandidate | None:
    ptype = PolicyType.NODE_SCALE_OUT if direction == "out" else PolicyType.NODE_SCALE_IN
    opposite = PolicyType.NODE_SCALE_IN if direction == "out" else PolicyType.NODE_SCALE_OUT
    if gateway.has_active_policy(target, opposite):
        logger.info("node_scaling_skipped_opposite_pending node=%s direction=%s", target, direction)
        return None
    return PolicyCandidate(
        policy_id=f"POL-SCALE{direction.upper()}-{uuid.uuid4().hex[:8]}",
        policy_type=ptype,
        risk_level=RiskLevel.HIGH,
        description=f"{text} 승인 필요.",
        target_node=target,
        estimated_impact=impact,
        rollback_possible=False,
        action_params={"direction": direction, **params},
        **common,
    )


_OUT_IMPACT = "노드 확장: 서비스에서 빠져 있던 GPU 워커가 다시 작업을 받는다(전원 방식이면 EC2 시작)"
_IN_IMPACT = "노드 축소: 이 워커의 작업이 다른 워커로 옮겨지고 작업을 받지 않는다(전원 방식이면 EC2 정지)"


def for_event(node_id: str, description: str, evidence: dict, common: dict) -> list[PolicyCandidate]:
    if not relevant(evidence):
        return []
    item = next(iter(items_of(evidence)))
    if config.RGS_SUPPRESS_EVENT_NODE_SCALING:
        logger.warning("node_scaling_suppressed_rgs_experiment item=%s node=%s", item, node_id)
        return []
    summary = description[:80]
    try:
        pool = _pool()
        if item in FAILOVER_ITEMS:
            faulty = next((n for n in pool if n["name"] == node_id and n["gpu"] > 0), None)
            if faulty is None:
                return []
            targets = _scaled_in(pool, exclude=node_id)
            if not targets:
                return []
            p = _policy("out", targets[0],
                        f"[이상 탐지 연계·장애 대체] {summary} - 정의문서 {item}: 장애 워커 {node_id}의 작업을 받을 수 있게 "
                        f"빠져 있던 워커 {targets[0]}를 확장(투입)한다. {node_id}의 cordon·drain보다 먼저 승인하세요.",
                        _OUT_IMPACT, {**common, "priority": 1}, {"item": item, "reason": "failover", "source_node": node_id})
            return [p] if p else []
        if item in SCALE_OUT_ITEMS:
            pending = _unschedulable_pending() if item in NEEDS_PENDING else []
            if item in NEEDS_PENDING and not pending:
                logger.info("node_scaling_skipped_no_pending item=%s node=%s", item, node_id)
                return []
            targets = _scaled_in(pool)
            if not targets:
                return [_no_worker_record(item, summary, common)]
            why = f"스케줄 불가 Pending {len(pending)}개" if pending else "용량 부족 신호"
            p = _policy("out", targets[0],
                        f"[이상 탐지 연계·노드 확장] {summary} - 정의문서 {item} 노드 증설 단계({why}): "
                        f"빠져 있던 워커 {targets[0]}를 확장(투입)한다.",
                        _OUT_IMPACT, common, {"item": item, "reason": "scale_out", "pending": pending[:10]})
            return [p] if p else []
        node = next((n for n in pool if n["name"] == node_id), None)
        if node is None or not node["scalable"] or not _in_service(node):
            return []
        if not any(_in_service(n) for n in pool if n["name"] != node_id):
            logger.info("node_scaling_skipped_last_worker node=%s item=%s", node_id, item)
            return []
        if item == "#8" and running_gpu_pods(node_id):
            return []
        p = _policy("in", node_id,
                    f"[이상 탐지 연계·노드 축소] {summary} - 정의문서 {item} 노드 축소 단계: 워커 {node_id}의 작업을 다른 워커로 "
                    "옮기고 축소(회수)한다.",
                    _IN_IMPACT, common, {"item": item, "reason": "scale_in"})
        return [p] if p else []
    except k8s.K8sApiError as exc:
        logger.warning("node_scaling_skipped_k8s_error node=%s item=%s err=%s", node_id, item, exc)
        return []


def _no_worker_record(item: str, summary: str, common: dict) -> PolicyCandidate:
    text = (f"[이상 탐지 연계·노드 확장 미실행] {summary} - 정의문서 {item} 노드 증설 단계: 서비스에서 빠져 있는 GPU 워커가 없어 "
            "확장하지 않는다(모든 워커가 서비스 중 — 새 노드 추가는 실행 기관 몫).")
    notifier.notify_async(f"노드 확장 미실행 {item}", text, level="warning", fields={"item": item, "reason": "no_scaled_in_worker"})
    logger.info("node_scaling_no_worker item=%s", item)
    return PolicyCandidate(
        policy_id=f"POL-MON-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.MONITOR_ONLY,
        risk_level=RiskLevel.LOW,
        description=text,
        target_node=NO_WORKER_TARGET,
        estimated_impact="기록만: 클러스터 변경 없음",
        **common,
    )


def from_polling(candidate: PolicyCandidate) -> PolicyCandidate:
    if candidate.policy_type != PolicyType.SCALE_OUT:
        return candidate
    try:
        targets = _scaled_in(_pool())
    except k8s.K8sApiError as exc:
        logger.warning("node_scaling_polling_k8s_error err=%s", exc)
        return candidate
    if not targets:
        return candidate
    p = _policy("out", targets[0],
                f"[폴링 연계·노드 확장] {candidate.description[:80]} - 빠져 있던 워커 {targets[0]}를 확장(투입)한다.",
                _OUT_IMPACT,
                {"trigger_rule": candidate.trigger_rule, "priority": candidate.priority,
                 "evidence": {**candidate.evidence, "source_node": candidate.target_node}, "episode_id": candidate.episode_id},
                {"reason": "polling_scale_out", "source_node": candidate.target_node})
    return p or candidate
