import calendar
import logging
import time

from src import config
from src.k8s import client as k8s, workloads
from src.models import utc_now_str
from src.proxy import ec2

logger = logging.getLogger("orchestrator-proxy")

STATE_ANNOTATION = "aae.io/scale-state"
CONTROL_PLANE_LABEL = "node-role.kubernetes.io/control-plane"


class ScaleError(RuntimeError):
    pass


def _node(name: str) -> dict:
    obj = workloads.get("Node", "", name)
    if obj is None:
        raise ScaleError(f"노드 없음: {name}")
    return obj


def scalable(obj: dict) -> bool:
    labels = (obj.get("metadata") or {}).get("labels") or {}
    return labels.get(config.NODE_SCALE_POOL_LABEL) == config.NODE_SCALE_POOL_VALUE and CONTROL_PLANE_LABEL not in labels


def _internal_ip(obj: dict) -> str:
    for a in (obj.get("status") or {}).get("addresses") or []:
        if a.get("type") == "InternalIP":
            return a["address"]
    raise ScaleError("노드 내부 IP 없음")


def _ready_since(obj: dict, since: float) -> bool:
    for c in (obj.get("status") or {}).get("conditions") or []:
        if c.get("type") == "Ready" and c.get("status") == "True":
            hb = c.get("lastHeartbeatTime") or ""
            try:
                return calendar.timegm(time.strptime(hb, "%Y-%m-%dT%H:%M:%SZ")) >= since - 1
            except ValueError:
                return False
    return False


def _ready(obj: dict) -> bool:
    return any(c.get("type") == "Ready" and c.get("status") == "True" for c in (obj.get("status") or {}).get("conditions") or [])


def _annotate(name: str, value: str) -> None:
    try:
        workloads.patch("Node", "", name, {"metadata": {"annotations": {STATE_ANNOTATION: value, "aae.io/scale-at": utc_now_str()}}})
    except k8s.K8sApiError as exc:
        logger.error("node_scale_annotate_failed node=%s err=%s", name, exc)


def _until(check, what: str, timeout: float | None = None):
    deadline = time.monotonic() + (timeout if timeout is not None else config.NODE_SCALE_WAIT_SECONDS)
    while True:
        try:
            value = check()
        except (k8s.K8sApiError, ec2.Ec2Error):
            value = None
        if value:
            return value
        if time.monotonic() > deadline:
            raise ScaleError(f"시간 초과: {what}")
        time.sleep(config.NODE_SCALE_POLL_SECONDS)


def _device_plugin_ready(name: str) -> bool:
    pods = k8s.list_pods(namespace="kube-system", node_name=name)
    return any(p.name.startswith("nvidia-device-plugin") and p.phase == "Running" and p.ready and not p.deleting for p in pods)


def _other_gpu_worker_ready(name: str) -> bool:
    for n in k8s.list_all("/api/v1/nodes"):
        meta, spec = n.get("metadata") or {}, n.get("spec") or {}
        if meta.get("name") == name or CONTROL_PLANE_LABEL in (meta.get("labels") or {}) or spec.get("unschedulable"):
            continue
        gpu = ((n.get("status") or {}).get("allocatable") or {}).get("nvidia.com/gpu")
        if _ready(n) and gpu and int(gpu) > 0:
            return True
    return False


def _drain_targets(name: str) -> tuple[list, list[str]]:
    pods = [p for p in k8s.list_pods(namespace=None, node_name=name)
            if not p.deleting and p.phase not in ("Succeeded", "Failed") and p.owner_kind not in ("DaemonSet", "Node")]
    return [p for p in pods if p.owner_kind], [f"{p.namespace}/{p.name}" for p in pods if not p.owner_kind]


def _mode() -> str:
    return "power" if config.NODE_SCALE_POWER else "logical"


def _check_scalable(name: str) -> dict:
    obj = _node(name)
    if not scalable(obj):
        raise ScaleError(f"{name}는 확장·축소 대상 노드가 아님({config.NODE_SCALE_POOL_LABEL}={config.NODE_SCALE_POOL_VALUE} 라벨 없음)")
    return obj


def scale_out(name: str, steps: list) -> dict:
    out = {"direction": "out", "node": name, "mode": _mode()}
    obj = _check_scalable(name)
    schedulable = not (obj.get("spec") or {}).get("unschedulable")
    if not config.NODE_SCALE_POWER:
        if schedulable and _ready(obj):
            _annotate(name, "in-service")
            return {**out, "status": "no_target", "reason": "이미 서비스 중(배치 가능)"}
        _until(lambda: _ready(_node(name)), "Node Ready")
        _until(lambda: _device_plugin_ready(name), "GPU 장치 플러그인 Ready")
        steps.append(f"{utc_now_str()} Node Ready·GPU 장치 플러그인 Ready")
        if not schedulable:
            k8s.uncordon_node(name)
            steps.append(f"{utc_now_str()} uncordon — 서비스 투입")
        _annotate(name, "in-service")
        return {**out, "status": "applied"}
    inst = ec2.find_by_private_ip(_internal_ip(obj))
    out.update(instance_id=inst["id"], ec2_before=inst["state"])
    if inst["state"] == "running" and _ready(obj) and schedulable:
        _annotate(name, "running")
        return {**out, "status": "no_target", "reason": "이미 켜져 있고 배치 가능", "ec2_after": "running"}
    t0 = time.time()
    if inst["state"] == "stopping":
        steps.append(f"{utc_now_str()} 정지 중 — 정지 완료를 기다린다")
        _until(lambda: ec2.state(inst["id"]) == "stopped", "EC2 stopped(시작 전)")
    if inst["state"] in ("stopped", "stopping"):
        _annotate(name, "starting")
        ec2.start(inst["id"])
        t0 = time.time()
        steps.append(f"{utc_now_str()} EC2 StartInstances {inst['id']}")
    _until(lambda: ec2.state(inst["id"]) == "running", "EC2 running")
    steps.append(f"{utc_now_str()} EC2 running")
    _until(lambda: _ready_since(_node(name), t0), "Node Ready")
    steps.append(f"{utc_now_str()} Node Ready")
    _until(lambda: _device_plugin_ready(name), "GPU 장치 플러그인 Ready")
    steps.append(f"{utc_now_str()} GPU 장치 플러그인 Ready")
    if (_node(name).get("spec") or {}).get("unschedulable"):
        k8s.uncordon_node(name)
        steps.append(f"{utc_now_str()} uncordon")
    _annotate(name, "running")
    return {**out, "status": "applied", "ec2_after": "running"}


def scale_in(name: str, steps: list) -> dict:
    out = {"direction": "in", "node": name, "mode": _mode()}
    obj = _check_scalable(name)
    inst = None
    if config.NODE_SCALE_POWER:
        inst = ec2.find_by_private_ip(_internal_ip(obj))
        out.update(instance_id=inst["id"], ec2_before=inst["state"])
        if inst["state"] in ("stopped", "stopping"):
            _annotate(name, "stopped" if inst["state"] == "stopped" else "stopping")
            return {**out, "status": "no_target", "reason": "이미 꺼져 있음", "ec2_after": inst["state"]}
    was_cordoned = bool((obj.get("spec") or {}).get("unschedulable"))
    managed, unmanaged = _drain_targets(name)
    if inst is None and was_cordoned and not managed and not unmanaged:
        _annotate(name, "out-of-service")
        return {**out, "status": "no_target", "reason": "이미 서비스에서 빠져 있고 비어 있음"}
    if not _other_gpu_worker_ready(name):
        raise ScaleError("다른 GPU 워커가 Ready·배치 가능 상태가 아니라 축소하지 않는다")
    if unmanaged:
        raise ScaleError(f"컨트롤러 없는 Pod가 있어 축소하지 않는다(사라지거나 갈 곳이 없다): {unmanaged}")
    if not was_cordoned:
        k8s.cordon_node(name)
        steps.append(f"{utc_now_str()} cordon")
    try:
        _annotate(name, "stopping" if inst else "draining")
        for p in managed:
            _until(lambda p=p: _evict(p), f"축출 {p.namespace}/{p.name}(PDB 등)")
        steps.append(f"{utc_now_str()} 축출 {len(managed)}개: {[f'{p.namespace}/{p.name}' for p in managed]}")
        _until(lambda: not _drain_targets(name)[0], "노드 비우기")
        steps.append(f"{utc_now_str()} 노드 비움")
        if inst:
            ec2.stop(inst["id"])
            steps.append(f"{utc_now_str()} EC2 StopInstances {inst['id']}")
    except (ScaleError, ec2.Ec2Error, k8s.K8sApiError):
        if not was_cordoned:
            k8s.uncordon_node(name)
            steps.append(f"{utc_now_str()} 실패 — uncordon으로 되돌림")
        _annotate(name, "running" if inst else "in-service")
        raise
    if not inst:
        _annotate(name, "out-of-service")
        return {**out, "status": "applied"}
    _until(lambda: ec2.state(inst["id"]) == "stopped", "EC2 stopped")
    steps.append(f"{utc_now_str()} EC2 stopped")
    _annotate(name, "stopped")
    return {**out, "status": "applied", "ec2_after": "stopped"}


def _evict(p) -> bool:
    try:
        k8s.evict_pod(p.name, p.namespace, uid=p.uid or None)
        return True
    except k8s.K8sApiError as exc:
        if exc.status == 404:
            return True
        if exc.status == 429:
            return False
        raise


def run(name: str, direction: str) -> dict:
    steps: list[str] = []
    started = utc_now_str()
    try:
        result = scale_out(name, steps) if direction == "out" else scale_in(name, steps)
    except (ScaleError, ec2.Ec2Error, k8s.K8sApiError) as exc:
        result = {"direction": direction, "node": name, "mode": _mode(), "status": "failed", "error": str(exc)}
        if isinstance(exc, ec2.Ec2Error) and exc.code:
            result["error_code"] = exc.code
    result.update(steps=steps, started_at=started, completed_at=utc_now_str())
    logger.warning("node_scale_done node=%s direction=%s mode=%s status=%s instance=%s error=%s", name, direction,
                   result["mode"], result["status"], result.get("instance_id"), result.get("error", ""))
    return result
