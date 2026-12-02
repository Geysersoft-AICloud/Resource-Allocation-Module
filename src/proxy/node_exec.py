import base64
import calendar
import logging
import threading
import time

from src import config
from src.k8s import client as k8s, workloads
from src.models import utc_now_str
from src.proxy import node_commands

logger = logging.getLogger("orchestrator-proxy")

LABEL = "aae.io/node-exec"
CONTROL_PLANE_LABEL = "node-role.kubernetes.io/control-plane"
_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


def _lock(node: str) -> threading.Lock:
    with _locks_guard:
        return _locks.setdefault(node, threading.Lock())


def is_worker(node: str) -> bool | None:
    obj = workloads.get("Node", "", node)
    if obj is None:
        return None
    return CONTROL_PLANE_LABEL not in ((obj.get("metadata") or {}).get("labels") or {})


def manifest(node: str, command_id: str, cmd: node_commands.Command, args: list[str], request_id: str) -> dict:
    env = [
        {"name": "AAE_SCRIPT", "value": node_commands.script(cmd)},
        {"name": "AAE_NSENTER", "value": "1" if cmd.nsenter else "0"},
        {"name": "AAE_API", "value": config.NODE_EXEC_API_URL.rstrip("/")},
        {"name": "AAE_NS", "value": config.NODE_EXEC_NAMESPACE},
        {"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
    ]
    spec = {
        "nodeName": node,
        "hostPID": True,
        "hostNetwork": True,
        "restartPolicy": "Never",
        "activeDeadlineSeconds": cmd.timeout + 30,
        "serviceAccountName": config.NODE_EXEC_SERVICE_ACCOUNT,
        "automountServiceAccountToken": True,
        "tolerations": [{"operator": "Exists"}],
        "containers": [{
            "name": "exec",
            "image": config.NODE_EXEC_IMAGE,
            "imagePullPolicy": "IfNotPresent",
            "securityContext": {"privileged": True},
            "command": ["/bin/sh", "-c", node_commands.WRAPPER, "aae-exec", *args],
            "env": env,
            "resources": {"requests": {"cpu": "50m", "memory": "32Mi"}, "limits": {"cpu": "1", "memory": "512Mi"}},
        }],
    }
    if cmd.cluster_dns:
        spec["dnsPolicy"] = "ClusterFirstWithHostNet"
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"generateName": "aae-exec-", "namespace": config.NODE_EXEC_NAMESPACE,
                     "labels": {"app.kubernetes.io/part-of": "aae", LABEL: "true", "aae.io/command": command_id},
                     "annotations": {"aae.io/request-id": request_id}},
        "spec": spec,
    }


def _terminated(pod: dict) -> dict | None:
    for cs in (pod.get("status") or {}).get("containerStatuses") or []:
        term = (cs.get("state") or {}).get("terminated")
        if term:
            return term
    return None


def _wait(name: str, cmd: node_commands.Command) -> tuple[str, dict | None]:
    ns = config.NODE_EXEC_NAMESPACE
    t0 = time.monotonic()
    started = False
    while True:
        elapsed = time.monotonic() - t0
        try:
            pod = workloads.get("Pod", ns, name) or {}
        except k8s.K8sApiError:
            pod = {}
        phase = (pod.get("status") or {}).get("phase")
        term = _terminated(pod)
        if term or phase in ("Succeeded", "Failed"):
            return "started", term
        if phase == "Running":
            started = True
        if not started and elapsed > config.NODE_EXEC_START_TIMEOUT_SECONDS:
            return "not_started", None
        if elapsed > config.NODE_EXEC_START_TIMEOUT_SECONDS + cmd.timeout + 60:
            return "deadline", None
        time.sleep(config.NODE_EXEC_POLL_SECONDS)


def _output(name: str, term: dict | None) -> tuple[str, str]:
    ns = config.NODE_EXEC_NAMESPACE
    for _ in range(3):
        try:
            cm = workloads.get("ConfigMap", ns, f"{name}-out")
        except k8s.K8sApiError:
            cm = None
        if cm and (cm.get("binaryData") or {}).get("out") is not None:
            text = base64.b64decode(cm["binaryData"]["out"]).decode(errors="replace")
            return text[-config.NODE_EXEC_LOG_BYTES:], "configmap"
        time.sleep(config.NODE_EXEC_POLL_SECONDS)
    try:
        return k8s.pod_log(name, ns, config.NODE_EXEC_LOG_BYTES)[-config.NODE_EXEC_LOG_BYTES:], "log"
    except k8s.K8sApiError as exc:
        logger.info("node_exec_log_unavailable pod=%s err=%s", name, exc)
    if term and term.get("message"):
        return term["message"], "termination_message"
    return "", "none"


def _delete(kind: str, name: str) -> None:
    try:
        if kind == "Pod":
            k8s.delete_pod(name, config.NODE_EXEC_NAMESPACE, grace_period_seconds=0)
        else:
            workloads.delete(kind, config.NODE_EXEC_NAMESPACE, name)
    except k8s.K8sApiError as exc:
        if exc.status != 404:
            logger.error("node_exec_delete_failed kind=%s name=%s err=%s", kind, name, exc)


def run(node: str, command_id: str, params: dict | None, request_id: str) -> dict:
    out = {"node": node, "command_id": command_id, "started_at": utc_now_str()}
    try:
        cmd, args = node_commands.build(command_id, params)
        worker = is_worker(node)
        if worker is None:
            raise ValueError(f"노드 없음: {node}")
        if not worker:
            raise ValueError(f"{node}는 컨트롤 플레인 — 노드 명령 대상이 아님(사용자 결정 10-13)")
    except (ValueError, k8s.K8sApiError) as exc:
        return {**out, "status": "failed", "error": str(exc), "completed_at": utc_now_str()}

    with _lock(node):
        try:
            name = k8s.create_pod(manifest(node, command_id, cmd, args, request_id),
                                  config.NODE_EXEC_NAMESPACE)["metadata"]["name"]
        except k8s.K8sApiError as exc:
            return {**out, "status": "failed", "error": f"Pod 생성 실패: {exc}", "completed_at": utc_now_str()}
        out["pod"] = name
        try:
            state, term = _wait(name, cmd)
            if state == "not_started":
                out.update(status="not_executed", reason="노드에서 Pod를 띄우지 못함(kubelet 무응답 등) — 실행 기관 몫(SSH·콘솔)")
            else:
                text, source = _output(name, term)
                out.update(stdout=text, output_source=source)
                if state == "deadline" or term is None:
                    out.update(status="failed", error="시간 초과")
                else:
                    code = int(term.get("exitCode", -1))
                    out["exit_code"] = code
                    if code == 0:
                        out["status"] = "applied"
                    elif code == 3:
                        out["status"] = "no_target"
                    elif code == 127:
                        out.update(status="not_executed", reason="호스트에 도구 없음 — 실행 기관 몫")
                    else:
                        out.update(status="failed", error=f"종료 코드 {code}" + (f" ({term['reason']})" if term.get("reason") else ""))
                    if source == "none" and cmd.kind == node_commands.READ and out["status"] == "applied":
                        out.update(status="failed", error="출력을 받지 못함(ConfigMap·로그·종료 메시지 모두 없음)")
        finally:
            _delete("Pod", name)
            _delete("ConfigMap", f"{name}-out")
    out["completed_at"] = utc_now_str()
    logger.warning("node_exec_done node=%s command=%s pod=%s status=%s exit=%s output=%s", node, command_id, out.get("pod"),
                   out["status"], out.get("exit_code"), out.get("output_source"))
    return out


def sweep(max_age_seconds: int = 600) -> int:
    n = 0
    now = time.time()
    for kind, plural in (("Pod", "pods"), ("ConfigMap", "configmaps")):
        try:
            items = k8s.list_all(f"/api/v1/namespaces/{config.NODE_EXEC_NAMESPACE}/{plural}", {"labelSelector": f"{LABEL}=true"})
        except k8s.K8sApiError as exc:
            logger.warning("node_exec_sweep_skipped kind=%s err=%s", kind, exc)
            continue
        for item in items:
            meta = item.get("metadata") or {}
            try:
                age = now - calendar.timegm(time.strptime(meta.get("creationTimestamp") or "", "%Y-%m-%dT%H:%M:%SZ"))
            except ValueError:
                continue
            if age >= max_age_seconds:
                _delete(kind, meta["name"])
                n += 1
    if n:
        logger.warning("node_exec_sweep deleted=%d", n)
    return n
