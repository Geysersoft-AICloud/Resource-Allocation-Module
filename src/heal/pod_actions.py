import logging

from src import config
from src.dpe import action_policies, step_policies
from src.heal import reasons
from src.k8s import client as k8s, daemon_fit, workloads
from src.models import ExecutionResult, HealStatus, PodInfo, PolicyCandidate, PolicyType

logger = logging.getLogger(__name__)

TYPES = {PolicyType.POD_FORCE_DELETE, PolicyType.POD_CLEANUP, PolicyType.DAEMON_POD_RESTART,
         PolicyType.MISSCHEDULED_POD_DELETE, PolicyType.JOB_POD_KILL}


class NoTarget(Exception):
    pass


class PodMissing(Exception):
    pass


def is_live(namespace: str) -> bool:
    return "*" in config.ACTION_LIVE_NAMESPACES or namespace in config.ACTION_LIVE_NAMESPACES


def execute(result: ExecutionResult, policy: PolicyCandidate) -> ExecutionResult:
    if policy.policy_type == PolicyType.POD_FORCE_DELETE:
        return _force_delete(result, policy)
    if policy.policy_type == PolicyType.POD_CLEANUP:
        return _cleanup(result, policy)
    if policy.policy_type == PolicyType.MISSCHEDULED_POD_DELETE:
        return _misscheduled(result, policy)
    if policy.policy_type == PolicyType.JOB_POD_KILL:
        return _kill_job_pods(result, policy)
    return _daemon_restart(result, policy)


def _force_delete(result, policy):
    namespace = policy.target_namespace
    pod = k8s.get_pod(policy.target_pod, namespace) if policy.target_pod else None
    if pod is None:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(reasons.POD_NOT_FOUND, f"{namespace}/{policy.target_pod}")
        return result
    if pod.deleting or pod.phase not in ("Failed", "Unknown"):
        return finish(result, "pod_force_delete", [], reasons.format_reason(
            reasons.NO_CANDIDATES, f"{namespace}/{pod.name}가 이제 {pod.phase}{' (삭제 중)' if pod.deleting else ''}"))
    return finish(result, "pod_force_delete", [_delete(pod, grace_period_seconds=0)])


def _cleanup(result, policy):
    if policy.action_params.get("scope") == "namespace":
        return _cleanup_namespace(result, policy)
    pods = k8s.list_pods(namespace=None, node_name=policy.target_node)
    done = [p for p in pods if p.phase == "Succeeded" and not p.deleting]
    if not done:
        return finish(result, "pod_cleanup", [], reasons.format_reason(
            reasons.NO_CANDIDATES, f"노드 {policy.target_node}에 완료(Succeeded) Pod 없음"))
    return finish(result, "pod_cleanup", [_delete(p) for p in done])


def _cleanup_namespace(result, policy):
    ns, params = policy.target_namespace, policy.action_params
    phases = set(params.get("phases") or ())
    approved = {t.get("uid") for t in params.get("pods") or []}
    pods = [p for p in k8s.list_pods(namespace=ns) if p.uid in approved and p.phase in phases and not p.deleting]
    if not pods:
        return finish(result, "pod_cleanup", [], reasons.format_reason(
            reasons.NO_CANDIDATES, f"네임스페이스 {ns}에 승인한 끝난 Pod가 남아 있지 않음"))
    return finish(result, "pod_cleanup", [_delete(p) for p in pods])


def _daemon_restart(result, policy):
    params = policy.action_params
    pods = k8s.list_pods(namespace=params.get("namespace"), node_name=policy.target_node,
                         label_selector=params.get("label_selector"))
    pods = [p for p in pods if not p.deleting]
    if not pods:
        return finish(result, "daemon_pod_restart", [], reasons.format_reason(
            reasons.NO_CANDIDATES,
            f"노드 {policy.target_node}에 {params.get('namespace')}/{params.get('label_selector')} Pod 없음"))
    return finish(result, "daemon_pod_restart", [_delete(p) for p in pods])


def _misscheduled(result, policy):
    ns, name = policy.target_namespace, policy.action_params.get("name", "")
    ds = workloads.get("DaemonSet", ns, name)
    if ds is None:
        return finish(result, "misscheduled_pod_delete", [], reasons.format_reason(
            reasons.NO_CANDIDATES, f"DaemonSet {ns}/{name} 없음"))
    nodes = {(n.get("metadata") or {}).get("name"): n for n in k8s.list_all("/api/v1/nodes")}
    pods = [p for p in k8s.list_pods(namespace=ns)
            if p.owner_kind == "DaemonSet" and p.owner_name == name and not p.deleting]
    verdicts = [(p, daemon_fit.should_run(ds, nodes.get(p.node_name), keep_running=True)) for p in pods]
    wrong = [p for p, fits in verdicts if fits is False]
    undecided = [f"{p.namespace}/{p.name}@{p.node_name}" for p, fits in verdicts if fits is None]
    if not wrong:
        result = finish(result, "misscheduled_pod_delete", [], reasons.format_reason(
            reasons.NO_CANDIDATES, f"DaemonSet {ns}/{name}에 돌면 안 되는 노드의 Pod 없음"
            + (f"(판단 못 함: {', '.join(undecided)})" if undecided else "")))
    else:
        result = finish(result, "misscheduled_pod_delete", [_delete(p) for p in wrong])
    result.result["undecided"] = undecided
    return result


def _kill_job_pods(result, policy):
    ns, name = policy.target_namespace, policy.action_params.get("name", "")
    pods = [p for p in k8s.list_pods(namespace=ns)
            if p.owner_kind == "Job" and p.owner_name == name and p.phase == "Running" and not p.deleting]
    if not pods:
        return finish(result, "job_pod_kill", [], reasons.format_reason(
            reasons.NO_CANDIDATES, f"Job {ns}/{name}에 실행 중인 Pod 없음"))
    return finish(result, "job_pod_kill", [_delete(p) for p in pods])


def drain_plan(policy) -> tuple[list[PodInfo], list[str]]:
    node = k8s.get_node(policy.target_node or "")
    if node is None or not node.unschedulable:
        raise NoTarget(f"노드 {policy.target_node}가 " + ("없음" if node is None else
                       "cordon되지 않음 — 1단계 cordon 정책을 먼저 승인해야 한다"))
    pods = [p for p in k8s.list_pods(namespace=None, node_name=policy.target_node)
            if not p.deleting and p.phase not in ("Succeeded", "Failed") and p.owner_kind not in ("DaemonSet", "Node")]
    managed = [p for p in pods if p.owner_kind]
    if not managed:
        raise NoTarget(f"노드 {policy.target_node}에 축출할 Pod 없음")
    return managed, [f"{p.namespace}/{p.name}" for p in pods if not p.owner_kind]


def idle_plan(policy) -> tuple[PodInfo, list[str]]:
    ns, name = policy.target_namespace, policy.target_pod or ""
    try:
        priority, waiting = action_policies.idle_waiting(ns, name)
    except LookupError:
        raise PodMissing(f"{ns}/{name}") from None
    pod = k8s.get_pod(name, ns)
    if pod is None:
        raise PodMissing(f"{ns}/{name}")
    if not waiting:
        raise NoTarget(f"{ns}/{name}(priority {priority})보다 우선순위가 높은 GPU 대기 Pod 없음")
    return pod, waiting


def low_priority_plan(policy) -> tuple[list[PodInfo], list[str]]:
    node = policy.target_node or ""
    approved = {t.get("uid") for t in policy.action_params.get("pods") or []}
    pods = [p for p in k8s.list_pods(namespace=None, node_name=node)
            if p.uid in approved and not p.deleting and p.phase not in ("Succeeded", "Failed")]
    if not pods:
        raise NoTarget(f"노드 {node}에 승인한 저우선순위 Pod가 남아 있지 않음")
    destinations = step_policies.migration_destinations(node)
    if not destinations:
        raise NoTarget(f"노드 {node}의 Pod를 옮겨 갈 다른 노드가 없음(Ready·배치 가능·메모리 압박 없음·taint 없음)")
    return pods, destinations


def pod_target(pod: PodInfo, mode: str, done: str) -> dict:
    return {"namespace": pod.namespace, "pod": pod.name, "uid": pod.uid, "node": pod.node_name,
            "owner_kind": pod.owner_kind, "owner_name": pod.owner_name,
            "mode": mode, "before": pod.phase, "after": done if mode == "live" else f"not_{done}" if mode == "dry_run" else done}


def _delete(pod: PodInfo, grace_period_seconds: int | None = None) -> dict:
    live = is_live(pod.namespace)
    target = pod_target(pod, "live" if live else "dry_run", "deleted")
    if not live:
        logger.info("heal_pod_action_dry_run pod=%s/%s phase=%s", pod.namespace, pod.name, pod.phase)
        return target
    try:
        k8s.delete_pod(pod.name, pod.namespace, uid=pod.uid, grace_period_seconds=grace_period_seconds)
    except k8s.K8sApiError as exc:
        target["after"] = "error"
        target["error"] = str(exc)
    return target


def _ref(target: dict) -> str:
    return target.get("ref") or f"{target['namespace']}/{target['pod']}"


def finish(result, action: str, targets: list[dict], reason: str = "") -> ExecutionResult:
    modes = {t["mode"] for t in targets}
    dry = [t for t in targets if t["mode"] == "dry_run"]
    errors = [t for t in targets if t.get("error")]
    if dry and not reason:
        reason = reasons.format_reason(
            reasons.DRY_RUN, f"실행 범위({','.join(sorted(config.ACTION_LIVE_NAMESPACES))}) 밖 {len(dry)}건: "
            + ", ".join(_ref(t) for t in dry))
    result.result = {
        "action": action,
        "mode": "none" if not modes else modes.pop() if len(modes) == 1 else "mixed",
        "live_namespaces": sorted(config.ACTION_LIVE_NAMESPACES),
        "targets": targets,
        "reason": reason,
    }
    if errors:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(
            reasons.K8S_ERROR, "; ".join(f"{_ref(t)}: {t['error']}" for t in errors))
    else:
        result.status = HealStatus.SUCCESS
    logger.warning(
        "heal_pod_action action=%s mode=%s targets=%d errors=%d",
        action, result.result["mode"], len(targets), len(errors),
    )
    return result
