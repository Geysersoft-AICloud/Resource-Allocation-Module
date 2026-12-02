import logging
import threading
import time
import uuid

from src import config
from src.k8s.state import ClusterState, NodeState, PodState, WorkloadState

logger = logging.getLogger(__name__)

PREFIX = config.VIRTUAL_STATE_PREFIX
NAMESPACE = PREFIX + "k8s"
OVERCOMMIT_RULE = "RULE-K8S-OVERCOMMIT"

SCENARIOS = {
    "node-network-unavailable": {"items": ["#28"], "rule": "RULE-K8S-NODE-NETWORK-UNAVAILABLE", "minutes": 5,
                                 "title": "가상 노드 NetworkUnavailable=True", "wait": "2분(for 2m)",
                                 "expect": "CNI 에이전트 재시작(daemon_pod_restart, MEDIUM 승인) — 승인해도 실행 안 함"},
    "node-ready-flapping": {"items": ["#33"], "rule": "RULE-K8S-NODE-READY-FLAPPING", "minutes": 25,
                            "title": "가상 노드 Ready를 폴링마다 True·False로 뒤집기",
                            "wait": "전이 3회(약 3분) 뒤 15분(for 15m)",
                            "expect": "노드 cordon(HIGH 승인) + 기록 — 승인해도 실행 안 함"},
    "node-pod-capacity": {"items": ["#34"], "rule": "RULE-K8S-NODE-POD-CAPACITY", "minutes": 5,
                          "title": "가상 노드 allocatable.pods 10에 Running Pod 10개", "wait": "2분(for 2m)",
                          "expect": "완료 Pod 정리(pod_cleanup, MEDIUM 승인) — 승인해도 실행 안 함"},
    "deployment-generation": {"items": ["#47"], "rule": "RULE-K8S-GENERATION-MISMATCH", "minutes": 15,
                              "title": "가상 Deployment generation 2 / observedGeneration 1", "wait": "10분(for 10m)",
                              "expect": "rollout restart(MEDIUM 승인) — 승인해도 실행 안 함"},
    "statefulset-generation": {"items": ["#48"], "rule": "RULE-K8S-GENERATION-MISMATCH", "minutes": 15,
                               "title": "가상 StatefulSet generation 2 / observedGeneration 1", "wait": "10분(for 10m)",
                               "expect": "이전 리비전 롤백(workload_rollback, HIGH 승인) — 승인해도 실행 안 함"},
    "cpu-overcommit": {"items": ["#66"], "rule": OVERCOMMIT_RULE, "minutes": 15,
                       "title": "가상 Pod cpu requests = 실제 노드 allocatable 합 + 1코어", "wait": "10분(for 10m)",
                       "expect": "기록(monitor_only, 자동). 노드 확장 정책은 가상이라 만들지 않음"},
    "memory-overcommit": {"items": ["#67"], "rule": OVERCOMMIT_RULE, "minutes": 15,
                          "title": "가상 Pod memory requests = 실제 노드 allocatable 합 + 1GiB", "wait": "10분(for 10m)",
                          "expect": "기록(monitor_only, 자동). 노드 확장 정책은 가상이라 만들지 않음"},
}
_OVERCOMMIT_ENTITY = {"cpu-overcommit": "cpu", "memory-overcommit": "memory"}

_lock = threading.Lock()
_injections: dict[str, dict] = {}
_virtual_keys: set[str] = set()


def inject(scenario: str, minutes: int | None = None, now: float | None = None) -> dict:
    if scenario not in SCENARIOS:
        raise ValueError(f"알 수 없는 시나리오: {scenario} (가능: {', '.join(SCENARIOS)})")
    minutes = SCENARIOS[scenario]["minutes"] if minutes in (None, "") else int(minutes)
    if not 1 <= minutes <= config.VIRTUAL_STATE_MAX_MINUTES:
        raise ValueError(f"유지 시간은 1~{config.VIRTUAL_STATE_MAX_MINUTES}분")
    now = time.time() if now is None else now
    iid = uuid.uuid4().hex[:6]
    entry = {"id": iid, "scenario": scenario, "items": SCENARIOS[scenario]["items"], "rule": SCENARIOS[scenario]["rule"],
             "started_at": now, "expires_at": now + minutes * 60, "minutes": minutes, "cycles": 0,
             "node": f"{PREFIX}k8s-{iid}", "workload": f"{PREFIX}{scenario}-{iid}"}
    with _lock:
        _injections[iid] = entry
    logger.warning("virtual_state_injected id=%s scenario=%s minutes=%d", iid, scenario, minutes)
    return dict(entry)


def clear(iid: str = "") -> list[str]:
    with _lock:
        ids = [iid] if iid else list(_injections)
        done = [i for i in ids if _injections.pop(i, None) is not None]
    if done:
        logger.warning("virtual_state_cleared ids=%s", ",".join(done))
    return done


def active(now: float | None = None) -> list[dict]:
    now = time.time() if now is None else now
    with _lock:
        return [{**e, "remaining_s": max(0, round(e["expires_at"] - now))} for e in _injections.values()]


def apply(state: ClusterState, now: float) -> int:
    real_nodes = [n for n in state.nodes if not n.name.startswith(PREFIX)]
    with _lock:
        expired = [i for i, e in _injections.items() if now >= e["expires_at"]]
        for i in expired:
            del _injections[i]
        entries = list(_injections.values())
        for e in entries:
            e["cycles"] += 1
    for i in expired:
        logger.warning("virtual_state_expired id=%s", i)
    for e in entries:
        _add(state, e, real_nodes)
    return len(entries)


def _add(state: ClusterState, e: dict, real_nodes: list[NodeState]) -> None:
    s, node, name = e["scenario"], e["node"], e["workload"]
    if s == "node-network-unavailable":
        state.nodes.append(NodeState(name=node, ready="True", conditions={"Ready": "True", "NetworkUnavailable": "True"}))
    elif s == "node-ready-flapping":
        ready = "False" if e["cycles"] % 2 else "True"
        state.nodes.append(NodeState(name=node, ready=ready, conditions={"Ready": ready}))
    elif s == "node-pod-capacity":
        state.nodes.append(NodeState(name=node, ready="True", conditions={"Ready": "True"}, allocatable_pods=10))
        state.pods.extend(PodState(name=f"{name}-{k}", namespace=NAMESPACE, node=node, phase="Running", owner_kind="ReplicaSet")
                          for k in range(10))
    elif s == "deployment-generation":
        state.workloads.append(WorkloadState(kind="Deployment", name=name, namespace=NAMESPACE, spec_replicas=1, ready_replicas=1,
                                             available_replicas=1, updated_replicas=1, generation=2, observed_generation=1))
    elif s == "statefulset-generation":
        state.workloads.append(WorkloadState(kind="StatefulSet", name=name, namespace=NAMESPACE, spec_replicas=1, ready_replicas=1,
                                             available_replicas=1, updated_replicas=1, generation=2, observed_generation=1,
                                             current_revision="r1", update_revision="r1", status_replicas=1))
    elif s in _OVERCOMMIT_ENTITY:
        cpu = sum(n.allocatable_cpu_m for n in real_nodes) + 1000.0 if s == "cpu-overcommit" else 0.0
        mem = sum(n.allocatable_mem_bytes for n in real_nodes) + 2.0 ** 30 if s == "memory-overcommit" else 0.0
        state.pods.append(PodState(name=name, namespace=NAMESPACE, node=node, phase="Running", owner_kind="ReplicaSet",
                                   cpu_request_m=cpu, mem_request_bytes=mem))


def _named(finding) -> bool:
    return any(str(v).startswith(PREFIX) for v in (finding.node, finding.namespace, finding.entity_name))


def mark(finding, status: str) -> bool:
    key = finding.key
    with _lock:
        if status == "firing":
            virtual = _named(finding) or (finding.rule_id == OVERCOMMIT_RULE and any(
                _OVERCOMMIT_ENTITY.get(e["scenario"]) == finding.entity_name for e in _injections.values()))
            if virtual:
                _virtual_keys.add(key)
            return virtual
        virtual = key in _virtual_keys or _named(finding)
        _virtual_keys.discard(key)
        return virtual


def reset():
    with _lock:
        _injections.clear()
        _virtual_keys.clear()
