import logging
import re
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

from src import config
from src.k8s import client as k8s

logger = logging.getLogger(__name__)

_QTY_RE = re.compile(r"^\s*([0-9]*\.?[0-9]+)\s*([a-zA-Z]*)\s*$")
_BIN = {"Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4, "Pi": 1024 ** 5, "Ei": 1024 ** 6}
_DEC = {"n": 1e-9, "u": 1e-6, "m": 1e-3, "": 1.0, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18}


def parse_cpu_millicores(quantity) -> float:
    if quantity is None:
        return 0.0
    m = _QTY_RE.match(str(quantity))
    if not m:
        return 0.0
    number, unit = float(m.group(1)), m.group(2)
    if unit == "m":
        return number
    if unit in _DEC:
        return number * _DEC[unit] * 1000.0
    if unit in _BIN:
        return number * _BIN[unit] * 1000.0
    return 0.0


def parse_bytes(quantity) -> float:
    if quantity is None:
        return 0.0
    m = _QTY_RE.match(str(quantity))
    if not m:
        return 0.0
    number, unit = float(m.group(1)), m.group(2)
    if unit in _BIN:
        return number * _BIN[unit]
    if unit in _DEC:
        return number * _DEC[unit]
    return 0.0


def parse_k8s_time(value) -> float | None:
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


@dataclass
class NodeState:
    name: str
    ready: str
    conditions: dict = field(default_factory=dict)
    last_heartbeat: float | None = None
    allocatable_pods: int = 0
    allocatable_cpu_m: float = 0.0
    allocatable_mem_bytes: float = 0.0
    gpu_allocatable: int = 0
    unschedulable: bool = False
    scale_state: str = ""


@dataclass
class PodState:
    name: str
    namespace: str
    node: str
    phase: str
    owner_kind: str
    cpu_request_m: float = 0.0
    mem_request_bytes: float = 0.0
    created_at: float | None = None
    deleting: bool = False
    reason: str = ""
    containers: list = field(default_factory=list)
    scheduled_at: float | None = None
    uid: str = ""


@dataclass
class ContainerState:
    name: str
    restart_count: int = 0
    last_terminated_reason: str = ""
    waiting_reason: str = ""
    started_at: float | None = None


@dataclass
class WorkloadState:
    kind: str
    name: str
    namespace: str
    spec_replicas: int = 0
    ready_replicas: int = 0
    available_replicas: int = 0
    updated_replicas: int = 0
    generation: int = 0
    observed_generation: int = 0
    current_revision: str = ""
    update_revision: str = ""
    desired_scheduled: int = 0
    current_scheduled: int = 0
    number_ready: int = 0
    misscheduled: int = 0
    owner_kind: str = ""
    paused: bool = False
    status_replicas: int = 0


@dataclass
class JobState:
    name: str
    namespace: str
    active: int = 0
    succeeded: int = 0
    failed: int = 0
    start_time: float | None = None
    completion_time: float | None = None
    created_at: float | None = None
    owner_cronjob: str = ""
    failed_condition: bool = False
    suspend: bool = False


@dataclass
class CronJobState:
    name: str
    namespace: str
    active: int = 0
    last_schedule: float | None = None
    last_successful: float | None = None
    suspend: bool = False


@dataclass
class VolumeState:
    kind: str
    name: str
    namespace: str
    phase: str
    created_at: float | None = None


@dataclass
class QuotaState:
    name: str
    namespace: str
    hard: dict = field(default_factory=dict)
    used: dict = field(default_factory=dict)


@dataclass
class HpaState:
    name: str
    namespace: str
    max_replicas: int = 0
    desired_replicas: int = 0
    current_replicas: int = 0
    scaling_active: bool | None = None
    scaling_limited: bool | None = None
    reason: str = ""


@dataclass
class ClusterState:
    collected_at: float
    nodes: list[NodeState] = field(default_factory=list)
    pods: list[PodState] = field(default_factory=list)
    workloads: list[WorkloadState] = field(default_factory=list)
    jobs: list[JobState] = field(default_factory=list)
    cronjobs: list[CronJobState] = field(default_factory=list)
    volumes: list[VolumeState] = field(default_factory=list)
    quotas: list[QuotaState] = field(default_factory=list)
    hpas: list[HpaState] = field(default_factory=list)
    errors: dict = field(default_factory=dict)
    outcomes: dict = field(default_factory=dict)

    def summary(self) -> dict:
        return {
            "collected_at": datetime.fromtimestamp(self.collected_at, tz=timezone.utc).isoformat(),
            "nodes": len(self.nodes),
            "nodes_not_ready": sum(1 for n in self.nodes if n.ready != "True"),
            "pods": len(self.pods),
            "pods_running": sum(1 for p in self.pods if p.phase == "Running"),
            "workloads": len(self.workloads),
            "jobs": len(self.jobs),
            "cronjobs": len(self.cronjobs),
            "volumes": len(self.volumes),
            "quotas": len(self.quotas),
            "hpas": len(self.hpas),
            "errors": dict(self.errors),
        }


def _int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def node_from_item(item: dict) -> NodeState:
    meta = item.get("metadata", {})
    status = item.get("status", {})
    alloc = status.get("allocatable", {}) or {}
    conditions = {c.get("type"): c.get("status") for c in status.get("conditions", []) if c.get("type")}
    heartbeat = None
    for c in status.get("conditions", []):
        if c.get("type") == "Ready":
            heartbeat = parse_k8s_time(c.get("lastHeartbeatTime"))
    return NodeState(
        name=meta.get("name", ""),
        ready=str(conditions.get("Ready", "Unknown")),
        conditions=conditions,
        last_heartbeat=heartbeat,
        allocatable_pods=_int(alloc.get("pods", 0)),
        allocatable_cpu_m=parse_cpu_millicores(alloc.get("cpu")),
        allocatable_mem_bytes=parse_bytes(alloc.get("memory")),
        gpu_allocatable=_int(alloc.get("nvidia.com/gpu", 0)),
        unschedulable=bool(item.get("spec", {}).get("unschedulable", False)),
        scale_state=(meta.get("annotations") or {}).get("aae.io/scale-state", ""),
    )


def pod_from_item(item: dict) -> PodState:
    meta = item.get("metadata", {})
    spec = item.get("spec", {})
    cpu = mem = 0.0
    for c in spec.get("containers", []) or []:
        req = (c.get("resources") or {}).get("requests") or {}
        cpu += parse_cpu_millicores(req.get("cpu"))
        mem += parse_bytes(req.get("memory"))
    owners = meta.get("ownerReferences") or []
    return PodState(
        name=meta.get("name", ""),
        namespace=meta.get("namespace", ""),
        node=spec.get("nodeName", ""),
        phase=item.get("status", {}).get("phase", "Unknown"),
        owner_kind=str(owners[0].get("kind", "")) if owners else "",
        cpu_request_m=cpu,
        mem_request_bytes=mem,
        created_at=parse_k8s_time(meta.get("creationTimestamp")),
        deleting=bool(meta.get("deletionTimestamp")),
        reason=str(item.get("status", {}).get("reason", "") or ""),
        containers=[_container_from_status(c) for c in item.get("status", {}).get("containerStatuses", []) or []],
        uid=str(meta.get("uid", "")),
        scheduled_at=next((parse_k8s_time(c.get("lastTransitionTime")) for c in item.get("status", {}).get("conditions", []) or []
                           if c.get("type") == "PodScheduled" and c.get("status") == "True"), None),
    )


def _container_from_status(c: dict) -> ContainerState:
    last = ((c.get("lastState") or {}).get("terminated") or {})
    waiting = ((c.get("state") or {}).get("waiting") or {})
    return ContainerState(
        name=str(c.get("name", "")),
        restart_count=_int(c.get("restartCount", 0)),
        last_terminated_reason=str(last.get("reason", "") or ""),
        waiting_reason=str(waiting.get("reason", "") or ""),
        started_at=parse_k8s_time(((c.get("state") or {}).get("running") or {}).get("startedAt")),
    )


def workload_from_item(kind: str, item: dict) -> WorkloadState:
    meta = item.get("metadata", {})
    spec = item.get("spec", {}) or {}
    status = item.get("status", {}) or {}
    owners = meta.get("ownerReferences") or []
    return WorkloadState(
        kind=kind,
        name=meta.get("name", ""),
        namespace=meta.get("namespace", ""),
        spec_replicas=_int(spec.get("replicas", 1 if kind != "DaemonSet" else 0)),
        ready_replicas=_int(status.get("readyReplicas", 0)),
        available_replicas=_int(status.get("availableReplicas", status.get("readyReplicas", 0))),
        updated_replicas=_int(status.get("updatedReplicas", 0)),
        generation=_int(meta.get("generation", 0)),
        observed_generation=_int(status.get("observedGeneration", 0)),
        current_revision=str(status.get("currentRevision", "")),
        update_revision=str(status.get("updateRevision", "")),
        desired_scheduled=_int(status.get("desiredNumberScheduled", 0)),
        current_scheduled=_int(status.get("currentNumberScheduled", 0)),
        number_ready=_int(status.get("numberReady", 0)),
        misscheduled=_int(status.get("numberMisscheduled", 0)),
        owner_kind=str(owners[0].get("kind", "")) if owners else "",
        paused=bool(spec.get("paused", False)),
        status_replicas=_int(status.get("replicas", 0)),
    )


def job_from_item(item: dict) -> JobState:
    meta = item.get("metadata", {})
    spec = item.get("spec", {}) or {}
    status = item.get("status", {}) or {}
    owners = meta.get("ownerReferences") or []
    cron = next((o.get("name", "") for o in owners if o.get("kind") == "CronJob"), "")
    failed_condition = any(
        c.get("type") == "Failed" and c.get("status") == "True" for c in status.get("conditions", []) or []
    )
    return JobState(
        name=meta.get("name", ""),
        namespace=meta.get("namespace", ""),
        active=_int(status.get("active", 0)),
        succeeded=_int(status.get("succeeded", 0)),
        failed=_int(status.get("failed", 0)),
        start_time=parse_k8s_time(status.get("startTime")),
        completion_time=parse_k8s_time(status.get("completionTime")),
        created_at=parse_k8s_time(meta.get("creationTimestamp")),
        owner_cronjob=cron,
        failed_condition=failed_condition,
        suspend=bool(spec.get("suspend", False)),
    )


def cronjob_from_item(item: dict) -> CronJobState:
    meta = item.get("metadata", {})
    spec = item.get("spec", {}) or {}
    status = item.get("status", {}) or {}
    return CronJobState(
        name=meta.get("name", ""),
        namespace=meta.get("namespace", ""),
        active=len(status.get("active", []) or []),
        last_schedule=parse_k8s_time(status.get("lastScheduleTime")),
        last_successful=parse_k8s_time(status.get("lastSuccessfulTime")),
        suspend=bool(spec.get("suspend", False)),
    )


def volume_from_item(kind: str, item: dict) -> VolumeState:
    meta = item.get("metadata", {})
    return VolumeState(
        kind=kind,
        name=meta.get("name", ""),
        namespace=meta.get("namespace", ""),
        phase=str((item.get("status") or {}).get("phase", "")),
        created_at=parse_k8s_time(meta.get("creationTimestamp")),
    )


def quota_from_item(item: dict) -> QuotaState:
    meta = item.get("metadata", {})
    status = item.get("status", {}) or {}
    return QuotaState(
        name=meta.get("name", ""),
        namespace=meta.get("namespace", ""),
        hard=dict(status.get("hard") or (item.get("spec") or {}).get("hard") or {}),
        used=dict(status.get("used") or {}),
    )


def hpa_from_item(item: dict) -> HpaState:
    meta = item.get("metadata", {})
    spec = item.get("spec", {}) or {}
    status = item.get("status", {}) or {}
    active = limited = None
    reason = ""
    for c in status.get("conditions", []) or []:
        if c.get("type") == "ScalingActive":
            active = c.get("status") == "True"
            if not active:
                reason = str(c.get("reason", ""))
        elif c.get("type") == "ScalingLimited":
            limited = c.get("status") == "True"
            if limited and not reason:
                reason = str(c.get("reason", ""))
    return HpaState(
        name=meta.get("name", ""),
        namespace=meta.get("namespace", ""),
        max_replicas=_int(spec.get("maxReplicas", 0)),
        desired_replicas=_int(status.get("desiredReplicas", 0)),
        current_replicas=_int(status.get("currentReplicas", 0)),
        scaling_active=active,
        scaling_limited=limited,
        reason=reason,
    )


_RESOURCES = (
    ("nodes", "/api/v1/nodes", node_from_item),
    ("pods", "/api/v1/pods", pod_from_item),
    ("deployments", "/apis/apps/v1/deployments", lambda i: workload_from_item("Deployment", i)),
    ("statefulsets", "/apis/apps/v1/statefulsets", lambda i: workload_from_item("StatefulSet", i)),
    ("daemonsets", "/apis/apps/v1/daemonsets", lambda i: workload_from_item("DaemonSet", i)),
    ("replicasets", "/apis/apps/v1/replicasets", lambda i: workload_from_item("ReplicaSet", i)),
    ("jobs", "/apis/batch/v1/jobs", job_from_item),
    ("cronjobs", "/apis/batch/v1/cronjobs", cronjob_from_item),
    ("persistentvolumes", "/api/v1/persistentvolumes", lambda i: volume_from_item("PersistentVolume", i)),
    ("persistentvolumeclaims", "/api/v1/persistentvolumeclaims", lambda i: volume_from_item("PersistentVolumeClaim", i)),
    ("resourcequotas", "/api/v1/resourcequotas", quota_from_item),
    ("horizontalpodautoscalers", "/apis/autoscaling/v2/horizontalpodautoscalers", hpa_from_item),
)

_TARGET = {
    "nodes": "nodes", "pods": "pods",
    "deployments": "workloads", "statefulsets": "workloads", "daemonsets": "workloads", "replicasets": "workloads",
    "jobs": "jobs", "cronjobs": "cronjobs",
    "persistentvolumes": "volumes", "persistentvolumeclaims": "volumes",
    "resourcequotas": "quotas", "horizontalpodautoscalers": "hpas",
}


def collect_state(now: float | None = None) -> ClusterState:
    state = ClusterState(collected_at=time.time() if now is None else now)
    for key, path, parser in _RESOURCES:
        try:
            items = k8s.list_all(path)
        except Exception as exc:
            state.errors[key] = str(exc)[:300]
            status = getattr(exc, "status", None)
            state.outcomes[key] = status if isinstance(status, int) else "conn"
            logger.warning("k8s_state_collect_failed resource=%s err=%s", key, exc)
            continue
        state.outcomes[key] = "ok"
        parsed = []
        for item in items:
            try:
                parsed.append(parser(item))
            except Exception as exc:
                logger.debug("k8s_state_parse_error resource=%s err=%s", key, exc)
        getattr(state, _TARGET[key]).extend(parsed)
    logger.info(
        "k8s_state_collected nodes=%d pods=%d workloads=%d jobs=%d volumes=%d quotas=%d hpas=%d errors=%d",
        len(state.nodes), len(state.pods), len(state.workloads), len(state.jobs), len(state.volumes),
        len(state.quotas), len(state.hpas), len(state.errors),
    )
    return state


def state_to_dict(state: ClusterState) -> dict:
    return asdict(state)
