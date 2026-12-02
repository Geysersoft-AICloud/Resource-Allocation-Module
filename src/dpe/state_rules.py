import json
import logging
import os
import threading
import uuid
from collections import deque
from dataclasses import dataclass, field, asdict

from src import config
from src.dpe import state_baselines
from src.k8s.client import POWERED_OFF_STATES
from src.k8s.state import ClusterState, parse_bytes, parse_cpu_millicores

logger = logging.getLogger(__name__)


@dataclass
class StateFinding:
    rule_id: str
    manual_items: tuple
    taxonomy: str
    severity: str
    entity_kind: str
    entity_name: str
    namespace: str
    node: str
    description: str
    evidence: dict = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.rule_id}|{self.namespace}|{self.entity_kind}/{self.entity_name}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["manual_items"] = list(self.manual_items)
        d["key"] = self.key
        return d


@dataclass
class _Candidate:
    finding: StateFinding
    for_seconds: float
    group: str


_GROUPS = {
    "nodes": {"nodes"},
    "node_pods": {"nodes", "pods"},
    "pods": {"pods"},
    "workloads": {"deployments", "statefulsets", "daemonsets", "replicasets"},
    "jobs": {"jobs", "cronjobs"},
    "volumes": {"persistentvolumes", "persistentvolumeclaims"},
    "quotas": {"resourcequotas"},
    "capacity": {"nodes", "pods", "resourcequotas"},
    "hpas": {"horizontalpodautoscalers"},
    "api": set(),
}

_lock = threading.Lock()
_since: dict[str, tuple[float, str]] = {}
_active: dict[str, dict] = {}
_ready_history: dict[str, deque] = {}
_last_ready: dict[str, str] = {}
_restarts: dict[str, deque] = {}
_evicted_seen: dict[str, float | None] = {}
_evicted_baseline = False


def reset():
    global _evicted_baseline
    with _lock:
        _since.clear()
        _active.clear()
        _ready_history.clear()
        _last_ready.clear()
        _restarts.clear()
        _evicted_seen.clear()
        _evicted_baseline = False
    state_baselines.reset()


def active_findings() -> list[dict]:
    with _lock:
        return [{**a["finding"].to_dict(), "episode_id": a["episode_id"], "fired_at": a["fired_at"]}
                for a in _active.values()]


def persist(path: str, now: float) -> bool:
    with _lock:
        data = {
            "saved_at": now,
            "active": {k: {**{f: v for f, v in a.items() if f != "finding"}, "finding": asdict(a["finding"])}
                       for k, a in _active.items()},
            "since": {k: list(v) for k, v in _since.items()},
            "restarts": {k: [list(s) for s in h] for k, h in _restarts.items()},
            "ready_history": {k: [list(s) for s in h] for k, h in _ready_history.items()},
            "last_ready": dict(_last_ready),
            "evicted_seen": dict(_evicted_seen),
            "evicted_baseline": _evicted_baseline,
            "baselines": state_baselines.export(),
        }
    try:
        tmp = f"{path}.tmp"
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as fp:
            json.dump(data, fp, ensure_ascii=False)
        os.replace(tmp, path)
        return True
    except Exception as exc:
        logger.error("k8s_state_persist_failed path=%s err=%s", path, exc)
        return False


def restore(path: str, now: float, max_timer_gap: float) -> set[str]:
    global _evicted_baseline
    try:
        with open(path, encoding="utf-8") as fp:
            data = json.load(fp)
    except FileNotFoundError:
        return set()
    except Exception as exc:
        logger.error("k8s_state_restore_failed path=%s err=%s", path, exc)
        return set()
    gap = now - float(data.get("saved_at", 0))
    with _lock:
        for k, a in data.get("active", {}).items():
            f = dict(a["finding"])
            f["manual_items"] = tuple(f["manual_items"])
            _active[k] = {**a, "finding": StateFinding(**f)}
        if gap <= max_timer_gap:
            _since.update({k: (v[0], v[1]) for k, v in data.get("since", {}).items()})
        _restarts.update({k: deque(tuple(s) for s in h) for k, h in data.get("restarts", {}).items()})
        _ready_history.update({k: deque((tuple(s) for s in h), maxlen=50) for k, h in data.get("ready_history", {}).items()})
        _last_ready.update(data.get("last_ready", {}))
        _evicted_seen.update(data.get("evicted_seen", {}))
        _evicted_baseline = bool(data.get("evicted_baseline", False))
        state_baselines.load(data.get("baselines", {}))
        episodes = {a["episode_id"] for a in _active.values()}
    logger.info("k8s_state_restored active=%d gap=%.0fs timers=%s", len(episodes), gap,
                "restored" if gap <= max_timer_gap else "dropped")
    return episodes


def _c(group, for_seconds, rule_id, items, taxonomy, severity, kind, name, namespace, node, description, **evidence):
    return _Candidate(
        StateFinding(rule_id, tuple(items), taxonomy, severity, kind, name, namespace, node, description, dict(evidence)),
        float(for_seconds), group,
    )


def _node_rules(state: ClusterState, now: float) -> list[_Candidate]:
    out: list[_Candidate] = []
    unknown = 0
    nodes = [n for n in state.nodes if n.scale_state not in POWERED_OFF_STATES]
    for node in nodes:
        n = node.name
        prev = _last_ready.get(n)
        if prev is not None and prev != node.ready:
            _ready_history.setdefault(n, deque(maxlen=50)).append((now, node.ready))
        _last_ready[n] = node.ready
        history = _ready_history.get(n, deque())
        while history and now - history[0][0] > config.STATE_FLAP_WINDOW_SECONDS:
            history.popleft()

        if node.ready != "True":
            out.append(_c("nodes", 600, "RULE-K8S-NODE-NOTREADY", ("#27",), "ANOM-OBS-01", "critical", "Node", n, "", n,
                          f"노드 {n}가 NotReady 상태입니다(Ready={node.ready}).", ready=node.ready, conditions=node.conditions))
        if node.ready == "Unknown":
            unknown += 1
            out.append(_c("nodes", 900, "RULE-K8S-KUBELET-DOWN", ("#30",), "ANOM-OBS-01", "critical", "Node", n, "", n,
                          f"노드 {n}의 kubelet이 응답하지 않습니다(Ready=Unknown).", ready=node.ready))
        if node.conditions.get("NetworkUnavailable") == "True":
            out.append(_c("nodes", 120, "RULE-K8S-NODE-NETWORK-UNAVAILABLE", ("#28",), "ANOM-NET-01", "critical", "Node", n, "", n,
                          f"노드 {n}의 네트워크가 사용 불가(NetworkUnavailable) 상태입니다.", conditions=node.conditions))
        if node.conditions.get("MemoryPressure") == "True":
            out.append(_c("nodes", 120, "RULE-K8S-NODE-MEMORY-PRESSURE", ("#31",), "ANOM-RES-02", "critical", "Node", n, "", n,
                          f"노드 {n}가 MemoryPressure 상태입니다. Pod eviction이 시작될 수 있습니다.", condition="MemoryPressure"))
        if node.conditions.get("DiskPressure") == "True":
            out.append(_c("nodes", 120, "RULE-K8S-NODE-DISK-PRESSURE", ("#32",), "ANOM-RES-02", "critical", "Node", n, "", n,
                          f"노드 {n}가 DiskPressure 상태입니다. 이미지·로그 정리와 eviction이 시작될 수 있습니다.", condition="DiskPressure"))
        if len(history) > 2 and not node.unschedulable:
            out.append(_c("nodes", 900, "RULE-K8S-NODE-READY-FLAPPING", ("#33",), "ANOM-OBS-01", "warning", "Node", n, "", n,
                          f"노드 {n}의 Ready 상태가 {config.STATE_FLAP_WINDOW_SECONDS // 60}분 안에 {len(history)}번 바뀌었습니다.",
                          transitions=len(history), window_s=config.STATE_FLAP_WINDOW_SECONDS))
    if nodes and unknown == len(nodes):
        out.append(_c("nodes", 900, "RULE-K8S-KUBELET-DOWN", ("#29",), "ANOM-OBS-01", "critical", "Cluster", "all-nodes", "", "",
                      f"모든 노드({unknown}대)의 kubelet이 응답하지 않습니다.", nodes=unknown))
    return out


def _node_pod_rules(state: ClusterState) -> list[_Candidate]:
    out: list[_Candidate] = []
    running: dict[str, int] = {}
    for p in state.pods:
        if p.phase == "Running" and not p.deleting:
            running[p.node] = running.get(p.node, 0) + 1
    for node in state.nodes:
        r = running.get(node.name, 0)
        if node.allocatable_pods > 0 and r * 100.0 / node.allocatable_pods > config.STATE_POD_CAPACITY_PCT:
            out.append(_c("node_pods", 120, "RULE-K8S-NODE-POD-CAPACITY", ("#34",), "ANOM-RES-01", "warning", "Node", node.name, "", node.name,
                          f"노드 {node.name}의 Running Pod {r}개가 allocatable.pods {node.allocatable_pods}의 "
                          f"{config.STATE_POD_CAPACITY_PCT:.0f}%를 넘었습니다.", running_pods=r, allocatable_pods=node.allocatable_pods))
    return out


def _pod_rules(state: ClusterState) -> list[_Candidate]:
    out: list[_Candidate] = []
    for p in state.pods:
        if not p.deleting and p.phase in ("Pending", "Unknown", "Failed"):
            out.append(_c("pods", 900, "RULE-K8S-POD-NOT-HEALTHY", ("#40",), "ANOM-SVC-01", "critical", "Pod", p.name, p.namespace, p.node,
                          f"Pod {p.namespace}/{p.name}가 {p.phase} 상태로 지속됩니다.",
                          phase=p.phase, owner_kind=p.owner_kind, pod=p.name))
    return out


def _increase(history: deque, now: float, window: float) -> int:
    base = next(count for t, count, _ in history if now - t <= window)
    return history[-1][1] - base


def _container_rules(state: ClusterState, now: float) -> list[_Candidate]:
    out: list[_Candidate] = []
    seen: set[str] = set()
    for p in state.pods:
        for c in p.containers:
            key = f"{p.uid or p.namespace + '/' + p.name}/{c.name}"
            seen.add(key)
            oom = c.last_terminated_reason == "OOMKilled"
            history = _restarts.get(key)
            if history is None:
                history = _restarts[key] = deque()
                if p.created_at is not None and p.created_at < now:
                    history.append((p.created_at, 0, oom))
            history.append((now, c.restart_count, oom))
            while now - history[0][0] > 600:
                history.popleft()
            ident = dict(pod=p.name, container=c.name, restart_count=c.restart_count)
            inc10 = _increase(history, now, 600)
            if inc10 > 0 and all(oom for _, _, oom in history):
                out.append(_c("pods", 0, "RULE-K8S-POD-OOM", ("#42",), "ANOM-RES-02", "warning", "Pod", p.name, p.namespace, p.node,
                              f"Pod {p.namespace}/{p.name}의 컨테이너 {c.name}가 OOM으로 강제 종료되어 재시작했습니다(10분 동안 +{inc10}).",
                              restarts_10m=inc10, last_terminated_reason=c.last_terminated_reason, **ident))
            inc5 = _increase(history, now, 300)
            crash = _c("pods", 120, "RULE-K8S-POD-CRASHLOOP", ("#43",), "ANOM-JOB-01", "warning", "Pod", p.name, p.namespace, p.node,
                       f"Pod {p.namespace}/{p.name}의 컨테이너 {c.name}가 5분 동안 {inc5}번 재시작했습니다.",
                       restarts_5m=inc5, waiting_reason=c.waiting_reason,
                       last_terminated_reason=c.last_terminated_reason, **ident)
            sustain = crash.finding.key in _active and inc10 > 0
            if inc5 >= 3 or sustain:
                out.append(crash)
    for key in list(_restarts):
        if key not in seen:
            _restarts.pop(key)
    return out


def _eviction_rules(state: ClusterState, now: float) -> list[_Candidate]:
    global _evicted_baseline
    out: list[_Candidate] = []
    evicted = {f"{p.namespace}/{p.name}": p for p in state.pods if p.reason == "Evicted"}
    for key in evicted:
        _evicted_seen.setdefault(key, now if _evicted_baseline else None)
    for key in list(_evicted_seen):
        if key not in evicted:
            _evicted_seen.pop(key)
    _evicted_baseline = True
    recent: dict[str, list[str]] = {}
    for key, first in _evicted_seen.items():
        if first is not None and now - first <= config.STATE_EVICTION_WINDOW_SECONDS:
            recent.setdefault(evicted[key].node, []).append(key)
    for node_name, pods in recent.items():
        out.append(_c("pods", 0, "RULE-K8S-POD-EVICTED", ("#37",), "ANOM-RES-02", "info", "Node", node_name, "", node_name,
                      f"노드 {node_name}에서 최근 {config.STATE_EVICTION_WINDOW_SECONDS // 60}분 안에 Pod {len(pods)}개가 퇴거(Evicted)되었습니다.",
                      evicted_pods=sorted(pods)))
    return out


def _workload_rules(state: ClusterState) -> list[_Candidate]:
    out: list[_Candidate] = []
    g = "workloads"
    for w in state.workloads:
        ns, name = w.namespace, w.name
        if w.kind == "StatefulSet":
            if w.spec_replicas > 0 and w.ready_replicas == 0:
                out.append(_c(g, 60, "RULE-K8S-STATEFULSET-DOWN", ("#41",), "ANOM-SVC-01", "critical", w.kind, name, ns, "",
                              f"StatefulSet {ns}/{name}의 ready replica가 0입니다(spec {w.spec_replicas}).",
                              spec_replicas=w.spec_replicas, ready_replicas=w.ready_replicas))
            if w.ready_replicas != w.status_replicas:
                out.append(_c(g, 600, "RULE-K8S-REPLICAS-MISMATCH", ("#46",), "ANOM-SVC-01", "warning", w.kind, name, ns, "",
                              f"StatefulSet {ns}/{name}의 ready {w.ready_replicas}가 현재 replica {w.status_replicas}와 다릅니다.",
                              status_replicas=w.status_replicas, ready_replicas=w.ready_replicas))
            if w.generation != w.observed_generation:
                out.append(_c(g, 600, "RULE-K8S-GENERATION-MISMATCH", ("#48",), "ANOM-SVC-01", "critical", w.kind, name, ns, "",
                              f"StatefulSet {ns}/{name}의 generation {w.generation}이 observedGeneration {w.observed_generation}과 다릅니다.",
                              generation=w.generation, observed_generation=w.observed_generation))
            if w.update_revision and w.current_revision != w.update_revision and w.updated_replicas < w.spec_replicas:
                out.append(_c(g, 600, "RULE-K8S-ROLLOUT-STUCK", ("#50",), "ANOM-JOB-01", "warning", w.kind, name, ns, "",
                              f"StatefulSet {ns}/{name}의 업데이트가 끝나지 않았습니다(updated {w.updated_replicas}/{w.spec_replicas}).",
                              current_revision=w.current_revision, update_revision=w.update_revision,
                              updated_replicas=w.updated_replicas))
        elif w.kind == "Deployment":
            if w.spec_replicas != w.available_replicas:
                out.append(_c(g, 600, "RULE-K8S-REPLICAS-MISMATCH", ("#45",), "ANOM-SVC-01", "warning", w.kind, name, ns, "",
                              f"Deployment {ns}/{name}의 가용 replica {w.available_replicas}가 목표 {w.spec_replicas}와 다릅니다.",
                              spec_replicas=w.spec_replicas, available_replicas=w.available_replicas))
            if w.generation != w.observed_generation:
                out.append(_c(g, 600, "RULE-K8S-GENERATION-MISMATCH", ("#47",), "ANOM-SVC-01", "critical", w.kind, name, ns, "",
                              f"Deployment {ns}/{name}의 generation {w.generation}이 observedGeneration {w.observed_generation}과 다릅니다.",
                              generation=w.generation, observed_generation=w.observed_generation))
        elif w.kind == "ReplicaSet":
            if w.spec_replicas != w.ready_replicas:
                out.append(_c(g, 600, "RULE-K8S-REPLICAS-MISMATCH", ("#44",), "ANOM-SVC-01", "warning", w.kind, name, ns, "",
                              f"ReplicaSet {ns}/{name}의 ready replica {w.ready_replicas}가 목표 {w.spec_replicas}와 다릅니다.",
                              spec_replicas=w.spec_replicas, ready_replicas=w.ready_replicas))
        elif w.kind == "DaemonSet":
            if w.misscheduled > 0:
                out.append(_c(g, 60, "RULE-K8S-DAEMONSET-MISSCHEDULED", ("#49",), "ANOM-SVC-01", "critical", w.kind, name, ns, "",
                              f"DaemonSet {ns}/{name}의 Pod {w.misscheduled}개가 잘못 스케줄되었습니다.", misscheduled=w.misscheduled))
            if (w.desired_scheduled > 0 and w.number_ready < w.desired_scheduled) or w.desired_scheduled - w.current_scheduled > 0:
                out.append(_c(g, 600, "RULE-K8S-ROLLOUT-STUCK", ("#51",), "ANOM-JOB-01", "warning", w.kind, name, ns, "",
                              f"DaemonSet {ns}/{name}의 ready {w.number_ready}·scheduled {w.current_scheduled}가 목표 {w.desired_scheduled}보다 적습니다.",
                              desired=w.desired_scheduled, ready=w.number_ready, current=w.current_scheduled))
    return out


def _job_rules(state: ClusterState, now: float) -> list[_Candidate]:
    out: list[_Candidate] = []
    for j in state.jobs:
        if j.failed > 0:
            out.append(_c("jobs", 0, "RULE-K8S-JOB-FAILED", ("#53",), "ANOM-JOB-01", "warning", "Job", j.name, j.namespace, "",
                          f"Job {j.namespace}/{j.name}의 Pod가 실패했습니다(failed={j.failed}).",
                          failed=j.failed, succeeded=j.succeeded, owner_cronjob=j.owner_cronjob))
        started = j.start_time or j.created_at
        if j.active == 0 and j.failed == 0 and j.succeeded == 0 and started is not None \
                and now - started > config.STATE_JOB_START_GRACE_SECONDS:
            out.append(_c("jobs", 0, "RULE-K8S-JOB-NOT-STARTING", ("#54",), "ANOM-QUEUE-01", "warning", "Job", j.name, j.namespace, "",
                          f"Job {j.namespace}/{j.name}가 시작 후 {round(now - started)}초 동안 Pod를 하나도 실행하지 못했습니다.",
                          age_s=round(now - started)))
    for cron in state.cronjobs:
        if cron.last_schedule is not None and not cron.suspend and cron.active == 0 \
                and cron.last_schedule > (cron.last_successful or 0.0):
            out.append(_c("jobs", 0, "RULE-K8S-CRONJOB-FAILING", ("#52",), "ANOM-JOB-01", "critical", "CronJob", cron.name, cron.namespace, "",
                          f"CronJob {cron.namespace}/{cron.name}의 최근 실행이 성공하지 못했습니다.",
                          last_schedule=cron.last_schedule, last_successful=cron.last_successful))
    return out


def _pod_start_rules(state: ClusterState, now: float) -> list[_Candidate]:
    return [_c("pods", config.STATE_POD_START_FOR_SECONDS, "RULE-K8S-POD-START-SLOW", ("#39",), "ANOM-JOB-02", "warning",
               "Pod", name, ns, node, description, **evidence)
            for name, ns, node, description, evidence in state_baselines.slow_pod_starts(state, now)]


def _cron_duration_rules(state: ClusterState, now: float) -> list[_Candidate]:
    return [_c("jobs", 0, "RULE-K8S-CRONJOB-TOO-LONG", ("#56",), "ANOM-JOB-01", "warning", "CronJob", name, ns, "",
               description, **evidence)
            for name, ns, description, evidence in state_baselines.long_cron_runs(state, now)]


def _volume_rules(state: ClusterState) -> list[_Candidate]:
    out: list[_Candidate] = []
    for v in state.volumes:
        if v.kind == "PersistentVolume" and v.phase in ("Failed", "Pending"):
            out.append(_c("volumes", 0, "RULE-K8S-PV-ERROR", ("#57",), "ANOM-DATA-02", "critical", v.kind, v.name, "", "",
                          f"PersistentVolume {v.name}가 {v.phase} 상태입니다.", phase=v.phase))
        if v.kind == "PersistentVolumeClaim" and v.phase == "Pending":
            out.append(_c("volumes", 120, "RULE-K8S-PVC-PENDING", ("#58",), "ANOM-DATA-02", "warning", v.kind, v.name, v.namespace, "",
                          f"PersistentVolumeClaim {v.namespace}/{v.name}가 Pending 상태입니다.", phase=v.phase))
    return out


def _quota_ratio(hard: str, used: str, resource: str) -> tuple[float, float] | None:
    if resource.endswith("cpu"):
        h, u = parse_cpu_millicores(hard), parse_cpu_millicores(used)
    elif resource.endswith("memory") or "storage" in resource:
        h, u = parse_bytes(hard), parse_bytes(used)
    else:
        try:
            h, u = float(hard), float(used)
        except (TypeError, ValueError):
            return None
    if h <= 0:
        return None
    return h, u / h


def _quota_rules(state: ClusterState) -> list[_Candidate]:
    out: list[_Candidate] = []
    for q in state.quotas:
        over, full, almost = [], [], []
        for resource, hard in q.hard.items():
            used = q.used.get(resource)
            ratio = None if used is None else _quota_ratio(hard, used, resource)
            if ratio is None:
                continue
            r = ratio[1]
            if r > 1.0:
                over.append(resource)
            elif r == 1.0:
                full.append(resource)
            elif r > config.STATE_QUOTA_ALMOST_FULL_RATIO:
                almost.append(resource)
        ident = (q.name, q.namespace)
        if over:
            out.append(_c("quotas", 900, "RULE-K8S-QUOTA-EXCEEDED", ("#61",), "ANOM-RES-01", "warning", "ResourceQuota", *ident, "",
                          f"ResourceQuota {q.namespace}/{q.name}의 {', '.join(over)} 사용량이 한도를 넘었습니다.",
                          resources=over, hard=q.hard, used=q.used))
        if full:
            out.append(_c("quotas", 900, "RULE-K8S-QUOTA-FULL", ("#68",), "ANOM-RES-01", "info", "ResourceQuota", *ident, "",
                          f"ResourceQuota {q.namespace}/{q.name}의 {', '.join(full)} 사용량이 한도와 같습니다.",
                          resources=full, hard=q.hard, used=q.used))
        if almost:
            out.append(_c("quotas", 900, "RULE-K8S-QUOTA-ALMOST-FULL", ("#69",), "ANOM-RES-01", "info", "ResourceQuota", *ident, "",
                          f"ResourceQuota {q.namespace}/{q.name}의 {', '.join(almost)} 사용률이 "
                          f"{config.STATE_QUOTA_ALMOST_FULL_RATIO:.0%}를 넘었습니다.", resources=almost, hard=q.hard, used=q.used))
    return out


def _capacity_rules(state: ClusterState) -> list[_Candidate]:
    out: list[_Candidate] = []
    if not state.nodes:
        return out
    g = "capacity"
    cpu = [n.allocatable_cpu_m for n in state.nodes]
    mem = [n.allocatable_mem_bytes for n in state.nodes]
    hard_cpu = sum(parse_cpu_millicores(q.hard[r]) for q in state.quotas for r in ("cpu", "requests.cpu") if r in q.hard)
    hard_mem = sum(parse_bytes(q.hard[r]) for q in state.quotas for r in ("memory", "requests.memory") if r in q.hard)
    if hard_cpu > sum(cpu) * 1.5:
        out.append(_c(g, 300, "RULE-K8S-QUOTA-OVERCOMMIT", ("#64",), "ANOM-RES-01", "warning", "Cluster", "cpu", "", "",
                      f"ResourceQuota hard cpu 합 {hard_cpu / 1000:.1f}코어가 클러스터 allocatable {sum(cpu) / 1000:.1f}코어의 150%를 넘습니다.",
                      quota_hard_m=hard_cpu, allocatable_m=sum(cpu)))
    if hard_mem > sum(mem) * 1.5:
        out.append(_c(g, 300, "RULE-K8S-QUOTA-OVERCOMMIT", ("#65",), "ANOM-RES-02", "warning", "Cluster", "memory", "", "",
                      f"ResourceQuota hard memory 합 {hard_mem / 2**30:.1f}GiB가 클러스터 allocatable {sum(mem) / 2**30:.1f}GiB의 150%를 넘습니다.",
                      quota_hard_bytes=hard_mem, allocatable_bytes=sum(mem)))
    live = [p for p in state.pods if p.phase not in ("Succeeded", "Failed") and not p.deleting]
    req_cpu = sum(p.cpu_request_m for p in live)
    req_mem = sum(p.mem_request_bytes for p in live)
    if req_cpu > sum(cpu) - max(cpu):
        out.append(_c(g, 600, "RULE-K8S-OVERCOMMIT", ("#66",), "ANOM-RES-01", "warning", "Cluster", "cpu", "", "",
                      f"Pod cpu requests 합 {req_cpu / 1000:.1f}코어가 노드 한 대 장애 시 용량 {(sum(cpu) - max(cpu)) / 1000:.1f}코어를 넘습니다.",
                      requests_m=req_cpu, n_minus_1_m=sum(cpu) - max(cpu)))
    if req_mem > sum(mem) - max(mem):
        out.append(_c(g, 600, "RULE-K8S-OVERCOMMIT", ("#67",), "ANOM-RES-02", "warning", "Cluster", "memory", "", "",
                      f"Pod memory requests 합 {req_mem / 2**30:.1f}GiB가 노드 한 대 장애 시 용량 {(sum(mem) - max(mem)) / 2**30:.1f}GiB를 넘습니다.",
                      requests_bytes=req_mem, n_minus_1_bytes=sum(mem) - max(mem)))
    return out


def _hpa_rules(state: ClusterState) -> list[_Candidate]:
    out: list[_Candidate] = []
    for h in state.hpas:
        if h.scaling_limited is True and h.max_replicas > 0 and h.desired_replicas == h.max_replicas:
            out.append(_c("hpas", 120, "RULE-K8S-HPA-SCALE-INABILITY", ("#62",), "ANOM-RES-01", "warning", "HorizontalPodAutoscaler",
                          h.name, h.namespace, "", f"HPA {h.namespace}/{h.name}가 maxReplicas {h.max_replicas}에 도달해 더 확장할 수 없습니다.",
                          max_replicas=h.max_replicas, desired_replicas=h.desired_replicas, reason=h.reason))
        if h.scaling_active is False:
            out.append(_c("hpas", 0, "RULE-K8S-HPA-METRICS-UNAVAILABLE", ("#63",), "ANOM-OBS-01", "warning", "HorizontalPodAutoscaler",
                          h.name, h.namespace, "", f"HPA {h.namespace}/{h.name}가 메트릭을 얻지 못해 스케일링이 중단되었습니다({h.reason}).",
                          reason=h.reason))
    return out


def _api_rules(state: ClusterState) -> list[_Candidate]:
    out: list[_Candidate] = []
    outcomes = list(state.outcomes.values())
    if not outcomes:
        return out
    failed = [o for o in outcomes if o != "ok"]
    if len(failed) == len(outcomes):
        out.append(_c("api", 600, "RULE-K8S-API-ABSENT", ("#71", "#72"), "ANOM-OBS-01", "critical", "APIServer", "kube-apiserver", "", "",
                      f"kube-apiserver 목록 조회 {len(outcomes)}건이 모두 실패했습니다.", outcomes=dict(state.outcomes)))
    elif len(failed) * 100.0 / len(outcomes) > 1.0:
        out.append(_c("api", 120, "RULE-K8S-API-CLIENT-ERRORS", ("#74", "#73"), "ANOM-SVC-01", "critical", "APIServer", "kube-apiserver", "", "",
                      f"kube-apiserver 목록 조회 {len(outcomes)}건 중 {len(failed)}건이 실패했습니다.",
                      outcomes={k: v for k, v in state.outcomes.items() if v != "ok"}))
    return out


def evaluate(state: ClusterState, now: float) -> tuple[list[tuple[StateFinding, str]], list[tuple[StateFinding, str]]]:
    skipped = {g for g, kinds in _GROUPS.items() if kinds & set(state.errors)}
    state_baselines.observe(state)
    with _lock:
        candidates: list[_Candidate] = []
        if "nodes" not in skipped:
            candidates += _node_rules(state, now)
        if "node_pods" not in skipped:
            candidates += _node_pod_rules(state)
        if "pods" not in skipped:
            candidates += _pod_rules(state)
            candidates += _container_rules(state, now)
            candidates += _eviction_rules(state, now)
            candidates += _pod_start_rules(state, now)
        if "workloads" not in skipped:
            candidates += _workload_rules(state)
        if "jobs" not in skipped:
            candidates += _job_rules(state, now)
            candidates += _cron_duration_rules(state, now)
        if "volumes" not in skipped:
            candidates += _volume_rules(state)
        if "quotas" not in skipped:
            candidates += _quota_rules(state)
        if "capacity" not in skipped:
            candidates += _capacity_rules(state)
        if "hpas" not in skipped:
            candidates += _hpa_rules(state)
        candidates += _api_rules(state)

        current = {c.finding.key: c for c in candidates}
        fired: list[tuple[StateFinding, str]] = []
        resolved: list[tuple[StateFinding, str]] = []
        for key, c in current.items():
            since = _since.setdefault(key, (now, c.group))[0]
            if key not in _active and now - since >= c.for_seconds:
                episode_id = uuid.uuid4().hex[:12]
                _active[key] = {"finding": c.finding, "episode_id": episode_id, "group": c.group, "fired_at": now}
                fired.append((c.finding, episode_id))
        for key in list(_active):
            if key not in current and _active[key]["group"] not in skipped:
                entry = _active.pop(key)
                _since.pop(key, None)
                resolved.append((entry["finding"], entry["episode_id"]))
        for key, (_, group) in list(_since.items()):
            if key not in current and key not in _active and group not in skipped:
                _since.pop(key)
    for f, ep in fired:
        logger.warning("k8s_state_firing rule=%s entity=%s/%s severity=%s episode=%s",
                       f.rule_id, f.namespace, f.entity_name, f.severity, ep)
    for f, ep in resolved:
        logger.info("k8s_state_resolved rule=%s entity=%s/%s episode=%s", f.rule_id, f.namespace, f.entity_name, ep)
    return fired, resolved
