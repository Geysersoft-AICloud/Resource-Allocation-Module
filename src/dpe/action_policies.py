import logging
import uuid

from src import config
from src.dpe import policy_map
from src.k8s import client as k8s, workloads
from src.models import PolicyCandidate, PolicyType, RiskLevel

logger = logging.getLogger(__name__)

_OBJECT_OF = {
    policy_map.RAISE_HPA_MAX: ("HorizontalPodAutoscaler", "horizontalpodautoscaler"),
    policy_map.RAISE_QUOTA: ("ResourceQuota", "resourcequota"),
    policy_map.EXPAND_PVC: ("PersistentVolumeClaim", "persistentvolumeclaim"),
}
_NAMED_OF = {
    policy_map.DELETE_MISSCHEDULED: ("DaemonSet", "daemonset"),
    policy_map.KILL_DEADLOCK_JOB: ("Job", "job_name"),
    policy_map.CRONJOB_RUN_ONCE: ("CronJob", "cronjob"),
    policy_map.FORBID_CRONJOB_OVERLAP: ("CronJob", "cronjob"),
    policy_map.RERUN_JOB: ("Job", "job_name"),
}
WORKLOAD_ACTIONS = {
    policy_map.RAISE_MEMORY_LIMIT, policy_map.SCALE_OUT_REPLICAS, policy_map.ROLLBACK_WORKLOAD,
    policy_map.RESTART_OR_ROLLBACK, *_OBJECT_OF,
    policy_map.RAISE_CPU_LIMIT, policy_map.CRONJOB_RUN_ONCE, policy_map.RERUN_JOB, policy_map.FORBID_CRONJOB_OVERLAP,
}
ACTIONS = {
    policy_map.FORCE_DELETE_POD,
    policy_map.CLEANUP_SUCCEEDED,
    policy_map.RESTART_DCGM_EXPORTER,
    policy_map.RESTART_CNI_AGENT,
    policy_map.EVICT_IDLE_POD,
    policy_map.DELETE_MISSCHEDULED,
    policy_map.KILL_DEADLOCK_JOB,
} | WORKLOAD_ACTIONS
QUOTA_ITEMS = {"#61": "초과한", "#68": "한도에 닿은", "#69": "사용률 90%를 넘은"}

FORCE_DELETE_PHASES = ("Failed", "Unknown")
NOT_APPLICABLE_NOTES = {
    policy_map.EVICT_IDLE_POD: "정의문서 #8 2단계(유휴 Pod 축출)는 더 높은 우선순위로 기다리는 GPU Pod가 없어 요청하지 않습니다",
}

_DAEMONS = {
    policy_map.RESTART_DCGM_EXPORTER: ("정의문서 #7 1단계", "dcgm-exporter", lambda: config.ACTION_DCGM_EXPORTER_SELECTOR),
    policy_map.RESTART_CNI_AGENT: ("정의문서 #28 2단계", "CNI 에이전트", lambda: config.ACTION_CNI_AGENT_SELECTOR),
}


def applicable(action: str, evidence: dict) -> bool:
    if action == policy_map.FORCE_DELETE_POD:
        return bool(evidence.get("pod")) and evidence.get("phase") in FORCE_DELETE_PHASES
    if action == policy_map.RAISE_MEMORY_LIMIT:
        return bool(evidence.get("pod") and evidence.get("container"))
    if action == policy_map.RAISE_CPU_LIMIT:
        return bool(evidence.get("pod") and _container_of(evidence))
    if action in _NAMED_OF:
        return _named(evidence, *_NAMED_OF[action]) is not None
    if action == policy_map.SCALE_OUT_REPLICAS:
        return bool(evidence.get("pod"))
    if action == policy_map.EVICT_IDLE_POD:
        return bool(evidence.get("pod")) and _idle_evict_condition(evidence)
    if action == policy_map.ROLLBACK_WORKLOAD:
        if evidence.get("entity_kind") == "Pod":
            return bool(evidence.get("pod"))
        return evidence.get("entity_kind") == "StatefulSet"
    if action == policy_map.RESTART_OR_ROLLBACK:
        return evidence.get("entity_kind") in ("Deployment", "StatefulSet")
    if action in _OBJECT_OF:
        return _object_ref(action, evidence) is not None
    return True


def gpu_requested(item: dict) -> int:
    total = 0
    for c in (item.get("spec") or {}).get("containers") or []:
        res = c.get("resources") or {}
        try:
            total += int((res.get("limits") or {}).get("nvidia.com/gpu") or (res.get("requests") or {}).get("nvidia.com/gpu") or 0)
        except (TypeError, ValueError):
            pass
    return total


def idle_waiting(namespace: str, pod: str) -> tuple[int, list[str]]:
    raw = workloads.get("Pod", namespace, pod) if pod else None
    if raw is None:
        raise LookupError(f"{namespace}/{pod}")
    priority = int(raw["spec"].get("priority") or 0)
    return priority, [f"{i['metadata']['namespace']}/{i['metadata']['name']}(priority {int(i['spec'].get('priority') or 0)})"
                      for i in k8s.list_all("/api/v1/pods", {"fieldSelector": "status.phase=Pending"})
                      if gpu_requested(i) > 0 and int(i["spec"].get("priority") or 0) > priority]


def _idle_evict_condition(evidence: dict) -> bool:
    ns = str(evidence.get("namespace") or "")
    try:
        _, waiting = idle_waiting(ns, str(evidence["pod"]))
    except LookupError:
        return False
    except k8s.K8sApiError as exc:
        logger.warning("idle_evict_condition_unread pod=%s/%s err=%s", ns, evidence.get("pod"), exc)
        return True
    return bool(waiting)


def _object_ref(action: str, evidence: dict) -> tuple[str, str] | None:
    return _named(evidence, *_OBJECT_OF[action])


def _container_of(evidence: dict) -> str:
    return str(evidence.get("container") or (evidence.get("labels") or {}).get("container") or "")


def _items(evidence: dict) -> set[str]:
    raw = evidence.get("manual_items") or []
    if isinstance(raw, str):
        raw = raw.split(",")
    return {str(i).strip() for i in raw if str(i).strip()}


def _named(evidence: dict, kind: str, label: str) -> tuple[str, str] | None:
    if evidence.get("entity_kind") == kind and evidence.get("entity_name"):
        return evidence.get("namespace") or "default", evidence["entity_name"]
    labels = evidence.get("labels") or {}
    if labels.get(label):
        return labels.get("namespace") or "default", labels[label]
    return None


def build(action: str, *, node_id: str, description: str, pod: str | None, namespace: str,
          common: dict) -> PolicyCandidate:
    summary = description[:100]
    if action == policy_map.FORCE_DELETE_POD:
        phase = common["evidence"].get("phase")
        return PolicyCandidate(
            policy_id=_new_policy_id("POL-PODDEL"),
            policy_type=PolicyType.POD_FORCE_DELETE,
            risk_level=RiskLevel.MEDIUM,
            description=(f"[이상 탐지 연계] {summary} - 정의문서 #40 2단계: {phase} Pod {namespace}/{pod} "
                         "강제 삭제를 요청합니다. 승인 필요."),
            target_node=node_id,
            target_pod=pod,
            target_namespace=namespace,
            estimated_impact="Pod 강제 삭제: 컨트롤러가 있으면 다시 만든다",
            rollback_possible=False,
            **common,
        )
    if action == policy_map.CLEANUP_SUCCEEDED:
        return PolicyCandidate(
            policy_id=_new_policy_id("POL-PODCLEAN"),
            policy_type=PolicyType.POD_CLEANUP,
            risk_level=RiskLevel.MEDIUM,
            description=(f"[이상 탐지 연계] {summary} - 정의문서 #34 1단계: 노드 {node_id}의 "
                         "완료(Succeeded) Pod 정리를 요청합니다. 승인 필요."),
            target_node=node_id,
            estimated_impact="완료 Pod 삭제: 실행 중인 워크로드 영향 없음",
            rollback_possible=False,
            **common,
        )
    if action in WORKLOAD_ACTIONS:
        return _build_workload(action, node_id, summary, pod, namespace, common)
    if action == policy_map.DELETE_MISSCHEDULED:
        ns, name = _named(common["evidence"], *_NAMED_OF[action])
        return PolicyCandidate(
            policy_id=_new_policy_id("POL-DSPOD"),
            policy_type=PolicyType.MISSCHEDULED_POD_DELETE,
            risk_level=RiskLevel.MEDIUM,
            description=(f"[이상 탐지 연계] {summary} - 정의문서 #49 2단계: DaemonSet {ns}/{name}의 Pod 가운데 돌면 안 되는 노드"
                         "(nodeSelector·affinity 불일치, 견디지 못하는 taint)에 있는 것을 삭제합니다. 승인 필요."),
            target_node=f"{ns}/DaemonSet/{name}",
            target_namespace=ns,
            estimated_impact="잘못 배치된 DaemonSet Pod 삭제: 원래 돌면 안 되는 노드라 컨트롤러가 다시 만들지 않는다",
            rollback_possible=False,
            action_params={"name": name},
            **common,
        )
    if action == policy_map.KILL_DEADLOCK_JOB:
        ns, name = _named(common["evidence"], *_NAMED_OF[action])
        return PolicyCandidate(
            policy_id=_new_policy_id("POL-JOBKILL"),
            policy_type=PolicyType.JOB_POD_KILL,
            risk_level=RiskLevel.HIGH,
            description=(f"[이상 탐지 연계] {summary} - 정의문서 #55 3단계: 완료가 늦어진 Job {ns}/{name}의 실행 중 Pod를 종료합니다. "
                         "Job이 backoffLimit 안에서 Pod를 다시 띄운다. 1·2단계(진행 로그·스택 덤프 확인)는 승인 전에 하세요. 승인 필요."),
            target_node=f"{ns}/Job/{name}",
            target_namespace=ns,
            estimated_impact="Job Pod 종료: 진행 중이던 작업을 잃고 처음(또는 체크포인트)부터 다시 돈다",
            rollback_possible=False,
            action_params={"name": name},
            **common,
        )
    if action == policy_map.EVICT_IDLE_POD:
        return PolicyCandidate(
            policy_id=_new_policy_id("POL-IDLEEVICT"),
            policy_type=PolicyType.IDLE_POD_EVICT,
            risk_level=RiskLevel.HIGH,
            description=(f"[이상 탐지 연계] {summary} - 정의문서 #8 2단계: 고우선순위 GPU Pod가 대기 중이면 유휴 Pod "
                         f"{namespace}/{pod} 축출을 요청합니다. 승인 필요."),
            target_node=node_id,
            target_pod=pod,
            target_namespace=namespace,
            estimated_impact="유휴 Pod 축출: 컨트롤러가 다른 곳에 다시 띄우고, 비운 GPU는 대기 Pod가 쓴다",
            rollback_possible=False,
            **common,
        )
    basis, label, selector = _DAEMONS[action]
    sel_namespace, label_selector = selector().split("/", 1)
    return PolicyCandidate(
        policy_id=_new_policy_id("POL-DAEMON"),
        policy_type=PolicyType.DAEMON_POD_RESTART,
        risk_level=RiskLevel.MEDIUM,
        description=(f"[이상 탐지 연계] {summary} - {basis}: 노드 {node_id}의 {label} Pod 재시작을 "
                     "요청합니다. 승인 필요."),
        target_node=node_id,
        target_namespace=sel_namespace,
        estimated_impact=f"{label} Pod 재시작: 그 노드의 해당 기능이 잠시 중단",
        rollback_possible=False,
        action_params={"namespace": sel_namespace, "label_selector": label_selector, "daemon": label},
        **common,
    )


def build_drain(*, node_id: str, description: str, common: dict) -> PolicyCandidate:
    return PolicyCandidate(
        policy_id=_new_policy_id("POL-DRAIN"),
        policy_type=PolicyType.NODE_DRAIN,
        risk_level=RiskLevel.HIGH,
        description=(f"[이상 탐지 연계] {description[:100]} - 정의문서 #1 2단계: 노드 {node_id} drain"
                     "(--ignore-daemonsets)을 요청합니다. cordon 승인 뒤에 승인하세요."),
        target_node=node_id,
        estimated_impact="노드 drain: 워크로드 Pod가 다른 노드로 옮겨진다",
        rollback_possible=False,
        **common,
    )


def build_uncordon(*, node_id: str, anomaly_type: str, rule_id: str, evidence: dict) -> PolicyCandidate:
    return PolicyCandidate(
        policy_id=_new_policy_id("POL-UNCORDON"),
        policy_type=PolicyType.NODE_UNCORDON,
        risk_level=RiskLevel.MEDIUM,
        trigger_rule=rule_id,
        description=(f"[이상 해제 연계] 노드 {node_id}의 {anomaly_type} 해제(복구 상태 0) - 정의문서 #2 3b: 같은 사건으로 cordon한 "
                     "노드를 uncordon합니다. 정의문서의 nvidia-smi 헬스체크는 노드 명령이라 하지 않으므로 승인 전에 확인하세요. 승인 필요."),
        target_node=node_id,
        priority=1,
        estimated_impact="노드 uncordon: 다시 새 Pod를 받는다",
        rollback_possible=False,
        evidence=evidence,
    )


def _build_workload(action, node_id, summary, pod, namespace, common) -> PolicyCandidate:
    ev = common["evidence"]
    kind, name = ev.get("entity_kind"), ev.get("entity_name")
    if action == policy_map.RAISE_MEMORY_LIMIT:
        c = ev["container"]
        spec = (PolicyType.MEMORY_LIMIT_RAISE, RiskLevel.MEDIUM, "POL-MEMLIMIT",
                f"정의문서 #42 3단계: Pod {namespace}/{pod}의 소유 워크로드 컨테이너 {c} memory limit "
                f"×{config.ACTION_MEMORY_LIMIT_FACTOR:g} 상향",
                "memory limit 상향: 워크로드 Pod가 새 템플릿으로 교체된다", node_id, namespace, pod, {"container": c})
    elif action == policy_map.RAISE_CPU_LIMIT:
        c = _container_of(ev)
        spec = (PolicyType.CPU_LIMIT_RAISE, RiskLevel.MEDIUM, "POL-CPULIMIT",
                f"정의문서 #70 2단계: Pod {namespace}/{pod}의 소유 워크로드 컨테이너 {c} limits.cpu "
                f"×{config.ACTION_CPU_LIMIT_FACTOR:g} 상향",
                "CPU limit 상향: 워크로드 Pod가 새 템플릿으로 교체된다", f"{namespace}/Pod/{pod}", namespace, pod, {"container": c})
    elif action in _NAMED_OF:
        ns, name = _named(ev, *_NAMED_OF[action])
        ref = f"{ns}/{_NAMED_OF[action][0]}/{name}"
        ptype, prefix, text, impact = {
            policy_map.CRONJOB_RUN_ONCE: (
                PolicyType.CRONJOB_RUN_ONCE, "POL-CRONRUN", f"정의문서 #52 3b: CronJob {ns}/{name}의 jobTemplate으로 Job 1회 수동 실행",
                "Job 1개 생성: 그 CronJob 작업이 한 번 더 돈다"),
            policy_map.RERUN_JOB: (
                PolicyType.JOB_RERUN, "POL-JOBRERUN", f"정의문서 #53 3단계: 실패한 Job {ns}/{name}을 같은 spec으로 다시 실행",
                "Job 1개 생성: 같은 작업이 처음부터 다시 돈다(체크포인트 규약은 애플리케이션 몫)"),
            policy_map.FORBID_CRONJOB_OVERLAP: (
                PolicyType.CRONJOB_FORBID, "POL-CRONFORBID", f"정의문서 #56 3단계: CronJob {ns}/{name} concurrencyPolicy=Forbid",
                "겹쳐 실행 금지: 이전 실행이 끝나기 전에는 새 실행을 만들지 않는다"),
        }[action]
        spec = (ptype, RiskLevel.MEDIUM, prefix, text, impact, ref, ns, None, {"name": name})
    elif action == policy_map.SCALE_OUT_REPLICAS:
        spec = (PolicyType.REPLICA_SCALE_OUT, RiskLevel.MEDIUM, "POL-REPLICA",
                f"정의문서 #3 1단계: Pod {namespace}/{pod}의 서빙 Deployment replica +{config.ACTION_REPLICA_INCREMENT}",
                "replica 증설: Pod가 늘어 자원(GPU 포함)을 더 쓴다", node_id, namespace, pod, {})
    elif action == policy_map.ROLLBACK_WORKLOAD and kind == "Pod":
        spec = (PolicyType.WORKLOAD_ROLLBACK, RiskLevel.HIGH, "POL-ROLLBACK",
                f"정의문서 #43 3단계: 크래시 Pod {namespace}/{pod}의 Deployment를 이전 리비전으로 롤백",
                "롤백: 이전 버전 템플릿으로 Pod가 교체된다", node_id, namespace, pod, {"via_pod": True})
    elif action in (policy_map.ROLLBACK_WORKLOAD, policy_map.RESTART_OR_ROLLBACK) and kind == "StatefulSet":
        item = "#48" if action == policy_map.RESTART_OR_ROLLBACK else "#50"
        spec = (PolicyType.WORKLOAD_ROLLBACK, RiskLevel.HIGH, "POL-ROLLBACK",
                f"정의문서 {item} 3단계: StatefulSet {namespace}/{name}을 이전 리비전으로 롤백",
                "롤백: 이전 버전 템플릿으로 Pod가 교체된다", f"{namespace}/{kind}/{name}", namespace, None,
                {"kind": kind, "name": name})
    elif action == policy_map.RESTART_OR_ROLLBACK:
        spec = (PolicyType.ROLLOUT_RESTART, RiskLevel.MEDIUM, "POL-RESTART",
                f"정의문서 #47 3단계: Deployment {namespace}/{name} rollout restart",
                "rollout restart: Pod가 차례로 교체된다", f"{namespace}/{kind}/{name}", namespace, None, {"name": name})
    else:
        ns, obj = _object_ref(action, ev)
        kind = _OBJECT_OF[action][0]
        ref = f"{ns}/{kind}/{obj}"
        if action == policy_map.RAISE_HPA_MAX:
            spec = (PolicyType.HPA_MAX_RAISE, RiskLevel.MEDIUM, "POL-HPAMAX",
                    f"정의문서 #62 2단계: HPA {ns}/{obj} maxReplicas ×{config.ACTION_HPA_MAX_FACTOR:g}(최소 +1) 상향",
                    "HPA 상한 상향: Pod가 더 늘어날 수 있다", ref, ns, None, {"name": obj})
        elif action == policy_map.RAISE_QUOTA:
            found = _items(ev) & set(QUOTA_ITEMS)
            item = next(iter(found)) if len(found) == 1 else "#61"
            spec = (PolicyType.QUOTA_RAISE, RiskLevel.HIGH, "POL-QUOTA",
                    f"정의문서 {item} 3단계: ResourceQuota {ns}/{obj}의 {QUOTA_ITEMS[item]} 항목 hard = used ×{config.ACTION_QUOTA_USED_FACTOR:g}",
                    "쿼터 상향: 네임스페이스가 자원을 더 쓸 수 있다", ref, ns, None, {"name": obj, "item": item})
        else:
            spec = (PolicyType.PVC_EXPAND, RiskLevel.MEDIUM, "POL-PVC",
                    f"정의문서 #59·#60 3단계: PVC {ns}/{obj} 용량 ×{config.ACTION_PVC_FACTOR:g} 확장",
                    "볼륨 확장: 줄일 수 없다", ref, ns, None, {"name": obj})
    ptype, risk, prefix, text, impact, target, ns, target_pod, params = spec
    return PolicyCandidate(
        policy_id=_new_policy_id(prefix),
        policy_type=ptype,
        risk_level=risk,
        description=f"[이상 탐지 연계] {summary} - 조치 요청({text}). 승인 필요.",
        target_node=target,
        target_pod=target_pod,
        target_namespace=ns,
        estimated_impact=impact,
        rollback_possible=False,
        action_params=params,
        **common,
    )


def _new_policy_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"
