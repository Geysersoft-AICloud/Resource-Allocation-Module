import logging
import math
import re
import uuid

from src import config
from src.dpe import action_policies, active_anomalies, node_scaling, policy_map
from src.gateway import gateway
from src.k8s import client as k8s, daemon_fit, workloads
from src.k8s.state import parse_bytes, parse_cpu_millicores
from src.models import PolicyCandidate, PolicyStatus, PolicyType, RiskLevel

logger = logging.getLogger(__name__)

FINISHED_PHASES = {"#61": ("Succeeded", "Failed", "Unknown"), "#68": ("Succeeded", "Failed")}
RECLAIM_RESOURCES = {"#64": ("cpu", ("cpu", "requests.cpu")), "#65": ("memory", ("memory", "requests.memory"))}
_MI = 2 ** 20
_QOS_ORDER = {"BestEffort": 0, "Burstable": 1, "Guaranteed": 2}
LOWERABLE = ("cpu", "memory", "ephemeral-storage")
NODE_FAULT_ITEMS = frozenset({"#1", "#2", "#4", "#5", "#20", "#24", "#27", "#28", "#30", "#33"})
CSR_SIGNERS = {"#35": "kubernetes.io/kube-apiserver-client-kubelet", "#36": "kubernetes.io/kubelet-serving"}
_ROLLBACK_TRIED = (PolicyStatus.VERIFIED, PolicyStatus.FAILED, PolicyStatus.ROLLED_BACK)
_GIB = 2 ** 30


def for_event(node_id: str, description: str, evidence: dict, common: dict) -> list[PolicyCandidate]:
    item, steps = policy_map.steps_for(node_scaling.items_of(evidence))
    out = []
    for step, action in steps:
        try:
            policy = _BUILD[action](item, step, node_id, description[:80], evidence, common)
        except k8s.K8sApiError as exc:
            logger.warning("step_policy_skipped_k8s_error item=%s step=%s target=%s err=%s", item, step, node_id, exc)
            continue
        policies = policy if isinstance(policy, list) else [policy] if policy else []
        if not policies:
            logger.info("step_policy_skipped_condition item=%s step=%s target=%s", item, step, node_id)
            continue
        out.extend(policies)
    return out


def _maintenance_cordon(item, step, node_id, summary, evidence, common):
    node = k8s.get_node(node_id)
    if node is None or node.unschedulable or node_scaling.running_gpu_pods(node_id):
        return None
    return PolicyCandidate(
        policy_id=f"POL-MCORDON-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.NODE_CORDON,
        risk_level=RiskLevel.HIGH,
        description=(f"[이상 탐지 연계·정의문서 {item} {step}] {summary} - 노드 {node_id}에 실행 중인 GPU 작업이 없어 유지보수 모드로 "
                     "전환(cordon)합니다. 1·2단계(버그 리포트 덤프·ECC 누적 확인)는 노드 명령이라 하지 않으므로 승인 전에 확인하세요. "
                     "실행 직전에 GPU 작업이 다시 떴으면 cordon하지 않습니다. 승인 필요."),
        target_node=node_id,
        estimated_impact="노드 격리: 새 Pod를 받지 않는다(실행 중인 Pod는 그대로). 해제는 운영자 uncordon",
        rollback_possible=True,
        action_params={"item": item, "step": step, "require_no_gpu_pods": True},
        **common,
    )


def _finished_pods(item, step, node_id, summary, evidence, common):
    ns = evidence.get("namespace") or ""
    phases = FINISHED_PHASES[item]
    pods = sorted((p for p in k8s.list_pods(namespace=ns) if p.phase in phases and not p.deleting),
                  key=lambda p: p.name) if ns else []
    if not pods:
        return None
    targets = [{"name": p.name, "uid": p.uid, "phase": p.phase} for p in pods[:config.ACTION_CLEANUP_MAX_TARGETS]]
    rest = len(pods) - len(targets)
    return PolicyCandidate(
        policy_id=f"POL-NSCLEAN-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.POD_CLEANUP,
        risk_level=RiskLevel.MEDIUM,
        description=(f"[이상 탐지 연계·정의문서 {item} {step}] {summary} - 네임스페이스 {ns}의 끝난 Pod {len(targets)}개"
                     f"({'·'.join(phases)}) 정리를 요청합니다{f'(나머지 {rest}개는 다음 이상 때)' if rest else ''}. "
                     "끝난 Pod의 로그·종료 기록이 함께 사라집니다. 승인 필요."),
        target_node=f"{ns}/Pod/finished",
        target_namespace=ns,
        estimated_impact="끝난 Pod 삭제: 실행 중인 워크로드 영향 없음(로그·종료 기록이 사라진다)",
        rollback_possible=False,
        action_params={"scope": "namespace", "item": item, "step": step, "phases": list(phases), "pods": targets},
        **common,
    )


def _finished_jobs(item, step, node_id, summary, evidence, common):
    ns = evidence.get("namespace") or ""
    jobs = workloads.cleanable_jobs(ns) if ns else []
    if not jobs:
        return None
    targets = jobs[:config.ACTION_CLEANUP_MAX_TARGETS]
    rest = len(jobs) - len(targets)
    return PolicyCandidate(
        policy_id=f"POL-JOBCLEAN-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.JOB_CLEANUP,
        risk_level=RiskLevel.MEDIUM,
        description=(f"[이상 탐지 연계·정의문서 {item} {step}] {summary} - 네임스페이스 {ns}의 완료(Complete)된 Job {len(targets)}개"
                     f"(CronJob 소유 제외) 정리를 요청합니다{f'(나머지 {rest}개는 다음 이상 때)' if rest else ''}. Job의 Pod도 함께 지워집니다. "
                     "실패한 Job은 남깁니다(#53 재실행의 원본). Job 수 같은 객체 수 쿼터에서 여유가 생깁니다. 승인 필요."),
        target_node=f"{ns}/Job/finished",
        target_namespace=ns,
        estimated_impact="완료 Job 삭제: 실행 중인 워크로드 영향 없음(Job 기록과 그 Pod가 사라진다)",
        rollback_possible=False,
        action_params={"item": item, "step": step, "jobs": targets},
        **common,
    )


def _qty(family: str, value) -> float:
    return parse_cpu_millicores(value) if family == "cpu" else parse_bytes(value)


def _human(family: str, amount: float) -> str:
    return f"{round(amount / 1000, 2):g}코어" if family == "cpu" else f"{amount / 2 ** 30:.2f}GiB"


def reclaim_plan(family: str, keys, quotas: list[dict], target: float) -> tuple[list[dict], float, float]:
    units, total = [], 0.0
    for q in quotas:
        meta = q.get("metadata") or {}
        hard, used = (q.get("spec") or {}).get("hard") or {}, (q.get("status") or {}).get("used") or {}
        for key in keys:
            if key not in hard:
                continue
            h = _qty(family, hard[key])
            total += h
            if key in used and not meta.get("deletionTimestamp"):
                units.append({"unused": h - _qty(family, used[key]), "hard": h, "namespace": meta.get("namespace", ""),
                              "name": meta.get("name", ""), "uid": meta.get("uid", ""), "resource": key,
                              "before": hard[key], "used": used[key]})
    unit, suffix = (1, "m") if family == "cpu" else (_MI, "Mi")
    excess, changes = total - target, []
    for u in sorted(units, key=lambda u: (-u["unused"], u["namespace"], u["name"], u["resource"])):
        if excess <= 0:
            break
        floor = _qty(family, workloads.scale_quantity(u["resource"], u["used"], config.ACTION_QUOTA_RECLAIM_FLOOR_FACTOR)) / unit
        after = max(floor, math.floor(round((u["hard"] - excess) / unit, 6)))
        if after * unit >= u["hard"]:
            continue
        excess -= u["hard"] - after * unit
        changes.append({**{k: u[k] for k in ("namespace", "name", "uid", "resource", "before", "used")},
                        "after": f"{int(after)}{suffix}"})
    return changes, total, target + excess


def _quota_reclaim(item, step, node_id, summary, evidence, common):
    family, keys = RECLAIM_RESOURCES[item]
    alloc = sum(_qty(family, ((n.get("status") or {}).get("allocatable") or {}).get(family) or "0")
                for n in k8s.list_all("/api/v1/nodes"))
    target = alloc * config.ACTION_QUOTA_RECLAIM_TARGET_FACTOR
    changes, total, after_total = reclaim_plan(family, keys, k8s.list_all("/api/v1/resourcequotas"), target)
    if not changes:
        return None
    shortfall = after_total - target if after_total > target else 0.0
    listed = ", ".join(f"{c['namespace']}/{c['name']} {c['resource']} {c['before']}→{c['after']}" for c in changes[:5])
    more = f" 외 {len(changes) - 5}개" if len(changes) > 5 else ""
    miss = (f" 목표 미달: 더 줄일 수 있는 쿼터가 없어 줄인 뒤에도 목표보다 {_human(family, shortfall)} 큽니다."
            if shortfall else "")
    return PolicyCandidate(
        policy_id=f"POL-QRECLAIM-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.QUOTA_RECLAIM,
        risk_level=RiskLevel.HIGH,
        description=(f"[이상 탐지 연계·정의문서 {item} {step}] {summary} - 쿼터 hard {family} 합계 {_human(family, total)}를 클러스터 "
                     f"allocatable {_human(family, alloc)}의 {config.ACTION_QUOTA_RECLAIM_TARGET_FACTOR:g}배인 {_human(family, target)} "
                     f"이하로 낮추려고 쿼터 항목 {len(changes)}개를 줄입니다: {listed}{more}. 미사용(hard − used)이 큰 것부터, 쿼터마다 "
                     f"hard는 used ×{config.ACTION_QUOTA_RECLAIM_FLOOR_FACTOR:g} 아래로 내리지 않습니다.{miss} 승인 필요."),
        target_node=f"Cluster/ResourceQuota/{family}",
        target_namespace="",
        estimated_impact="쿼터 하향: 그 네임스페이스가 새로 요청할 수 있는 자원이 줄어든다(실행 중인 Pod는 그대로)",
        rollback_possible=False,
        action_params={"item": item, "step": step, "resource": family, "allocatable": _human(family, alloc),
                       "target": _human(family, target), "total_before": _human(family, total),
                       "total_after": _human(family, after_total), "shortfall": _human(family, shortfall) if shortfall else "",
                       "quotas": changes},
        **common,
    )


def low_priority_pods(node_name: str) -> list[dict]:
    out = []
    for p in k8s.list_all("/api/v1/pods", {"fieldSelector": f"spec.nodeName={node_name}"}):
        meta, spec, status = p.get("metadata") or {}, p.get("spec") or {}, p.get("status") or {}
        owners = meta.get("ownerReferences") or []
        owner = next((o for o in owners if o.get("controller")), owners[0] if owners else {})
        priority, qos = int(spec.get("priority") or 0), status.get("qosClass", "")
        if meta.get("deletionTimestamp") or status.get("phase") in ("Succeeded", "Failed") or not owner \
                or owner.get("kind") in ("DaemonSet", "Node"):
            continue
        if priority < 0 or (priority == 0 and qos == "BestEffort"):
            out.append({"namespace": meta.get("namespace", ""), "name": meta.get("name", ""), "uid": meta.get("uid", ""),
                        "priority": priority, "qos": qos, "owner_kind": owner.get("kind", ""), "owner_name": owner.get("name", "")})
    return sorted(out, key=lambda t: (t["priority"], _QOS_ORDER.get(t["qos"], 3), t["namespace"], t["name"]))


def migration_destinations(node_name: str) -> list[str]:
    out = []
    for n in k8s.list_all("/api/v1/nodes"):
        meta, spec, status = n.get("metadata") or {}, n.get("spec") or {}, n.get("status") or {}
        cond = {c.get("type"): c.get("status") for c in status.get("conditions") or []}
        if meta.get("name") == node_name or spec.get("unschedulable") or cond.get("Ready") != "True" \
                or cond.get("MemoryPressure") == "True" \
                or any(t.get("effect") in ("NoSchedule", "NoExecute") for t in spec.get("taints") or []):
            continue
        out.append(meta.get("name", ""))
    return sorted(out)


def _low_priority_evict(item, step, node_id, summary, evidence, common):
    pods = low_priority_pods(node_id)
    if not pods:
        return None
    destinations = migration_destinations(node_id)
    if not destinations:
        return None
    targets = pods[:config.ACTION_CLEANUP_MAX_TARGETS]
    rest = len(pods) - len(targets)
    listed = ", ".join(f"{t['namespace']}/{t['name']}(priority {t['priority']}·{t['qos']})" for t in targets[:5])
    more = f" 외 {len(targets) - 5}개" if len(targets) > 5 else ""
    return PolicyCandidate(
        policy_id=f"POL-LOWPRIO-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.LOW_PRIORITY_EVICT,
        risk_level=RiskLevel.HIGH,
        description=(f"[이상 탐지 연계·정의문서 {item} {step}] {summary} - 노드 {node_id}의 우선순위가 낮은 비필수 Pod {len(targets)}개"
                     f"({listed}{more})를 축출해 다른 노드({', '.join(destinations)})로 옮깁니다"
                     f"{f'(나머지 {rest}개는 다음 이상 때)' if rest else ''}. 저우선순위 = priority가 0보다 낮거나 기본(0)이면서 "
                     "BestEffort. 1단계(새 Pod 배치 차단 확인)는 승인 전에 하세요. 승인 필요."),
        target_node=node_id,
        target_namespace="",
        estimated_impact="Pod 축출: 컨트롤러가 다른 노드에 다시 띄운다(옮기는 동안 그 Pod의 작업이 끊긴다)",
        rollback_possible=False,
        action_params={"item": item, "step": step, "pods": targets, "destinations": destinations},
        **common,
    )


def node_faults(node_name: str) -> list[str]:
    out = []
    for e in active_anomalies.snapshot(node_name):
        hit = sorted(set(e.get("items") or []) & NODE_FAULT_ITEMS)
        if hit and not e.get("virtual"):
            out.append(f"{'·'.join(hit)} {e['anomaly_type']}")
    return out


def _stuck_pods(ns: str, name: str):
    return sorted((p for p in k8s.list_pods(namespace=ns)
                   if p.owner_kind == "StatefulSet" and p.owner_name == name and not p.ready
                   and not p.deleting and p.phase not in ("Succeeded", "Failed")), key=lambda p: p.name)


def _faulty_node_cordon(item, step, node_id, summary, evidence, common):
    ref = action_policies._named(evidence, "StatefulSet", "statefulset")
    if ref is None:
        return []
    ns, name = ref
    out = []
    for node_name in sorted({p.node_name for p in _stuck_pods(ns, name)}):
        faults = node_faults(node_name)
        node = k8s.get_node(node_name) if faults else None
        if node is None or node.unschedulable:
            continue
        out.append(PolicyCandidate(
            policy_id=f"POL-HWCORDON-{uuid.uuid4().hex[:8]}",
            policy_type=PolicyType.NODE_CORDON,
            risk_level=RiskLevel.HIGH,
            description=(f"[이상 탐지 연계·정의문서 {item} {step}] {summary} - StatefulSet {ns}/{name}의 Pod가 준비되지 못한 노드 {node_name}에 "
                         f"하드웨어·노드 장애가 활성입니다({', '.join(faults)}). 그 노드를 cordon해 3b 재생성 Pod가 다른 노드에 뜨게 합니다. "
                         "1·2단계(서수·PVC·DNS 확인)는 승인 전에 하세요. 실행 직전에 장애가 풀렸으면 cordon하지 않습니다. 승인 필요."),
            target_node=node_name,
            estimated_impact="노드 격리: 새 Pod를 받지 않는다(실행 중인 Pod는 그대로). 해제는 운영자 uncordon",
            rollback_possible=True,
            action_params={"item": item, "step": step, "statefulset": f"{ns}/{name}", "faults": faults, "recheck": "node_fault"},
            **common,
        ))
    return out


def _stuck_pod_recreate(item, step, node_id, summary, evidence, common):
    ref = action_policies._named(evidence, "StatefulSet", "statefulset")
    if ref is None:
        return []
    ns, name = ref
    out = []
    for pod in _stuck_pods(ns, name):
        faults = node_faults(pod.node_name)
        if not faults:
            continue
        out.append(PolicyCandidate(
            policy_id=f"POL-STSPOD-{uuid.uuid4().hex[:8]}",
            policy_type=PolicyType.POD_RESTART,
            risk_level=RiskLevel.MEDIUM,
            description=(f"[이상 탐지 연계·정의문서 {item} {step}] {summary} - 장애 노드 {pod.node_name}({', '.join(faults)})에서 준비되지 못한 "
                         f"Pod {ns}/{pod.name}를 지워 StatefulSet이 다시 만들게 합니다. 노드 {pod.node_name}가 cordon된 뒤에만 실행합니다"
                         "(3a를 먼저 승인하세요). 승인 필요."),
            target_node=f"{ns}/Pod/{pod.name}",
            target_pod=pod.name,
            target_namespace=ns,
            estimated_impact="Pod 재생성: StatefulSet이 같은 이름으로 다른 노드에 다시 만든다(그 Pod의 로컬 상태는 사라진다)",
            rollback_possible=False,
            action_params={"item": item, "step": step, "node": pod.node_name, "uid": pod.uid, "faults": faults, "recheck": "stuck_pod"},
            **common,
        ))
    return out


def _ready(pod: dict) -> bool:
    return any(c.get("type") == "Ready" and c.get("status") == "True" for c in (pod.get("status") or {}).get("conditions") or [])


def _daemon_pod_node(pod: dict) -> str:
    spec = pod.get("spec") or {}
    if spec.get("nodeName"):
        return spec["nodeName"]
    terms = (((spec.get("affinity") or {}).get("nodeAffinity") or {})
             .get("requiredDuringSchedulingIgnoredDuringExecution") or {}).get("nodeSelectorTerms") or []
    for term in terms:
        for f in term.get("matchFields") or []:
            if f.get("key") == "metadata.name" and f.get("operator") == "In" and f.get("values"):
                return f["values"][0]
    return ""


def insufficient(message: str) -> list[str]:
    return sorted(set(re.findall(r"Insufficient ([A-Za-z0-9./_-]*[A-Za-z0-9])", message or "")))


def _unscheduled_message(pod: dict | None) -> str | None:
    for c in ((pod or {}).get("status") or {}).get("conditions") or []:
        if c.get("type") == "PodScheduled" and c.get("status") == "False":
            return str(c.get("message") or c.get("reason") or "배치 실패")
    return None


def pod_insufficient(pod: dict | None) -> list[str]:
    if ((pod or {}).get("status") or {}).get("phase") != "Pending":
        return []
    return [r for r in insufficient(_unscheduled_message(pod) or "") if r in LOWERABLE]


def _cause(pod: dict | None) -> tuple[bool | None, str, list[str]]:
    if pod is None:
        return None, "Pod 없음", []
    status = pod.get("status") or {}
    msg = _unscheduled_message(pod)
    if msg is not None:
        return "Insufficient" in msg, msg[:160], insufficient(msg)
    waiting = [str((cs.get("state") or {}).get("waiting", {}).get("reason") or "")
               for cs in status.get("containerStatuses") or [] if (cs.get("state") or {}).get("waiting")]
    return False, ", ".join(w for w in waiting if w) or f"{status.get('phase', '?')} · Ready 아님", []


def daemonset_nodes(ns: str, name: str) -> tuple[list[dict], int]:
    ds = workloads.get("DaemonSet", ns, name)
    if ds is None:
        return [], 0
    pods = {}
    for p in k8s.list_all(f"/api/v1/namespaces/{ns}/pods"):
        meta = p.get("metadata") or {}
        owners = meta.get("ownerReferences") or []
        owner = next((o for o in owners if o.get("controller")), owners[0] if owners else {})
        if owner.get("kind") == "DaemonSet" and owner.get("name") == name and not meta.get("deletionTimestamp"):
            pods[_daemon_pod_node(p)] = p
    rows, total = [], 0
    for n in k8s.list_all("/api/v1/nodes"):
        if daemon_fit.should_run(ds, n) is not True:
            continue
        total += 1
        node_name = (n.get("metadata") or {}).get("name", "")
        pod = pods.get(node_name)
        if pod is not None and _ready(pod):
            continue
        shortage, reason, lacking = _cause(pod)
        rows.append({"node": node_name, "pod": ((pod or {}).get("metadata") or {}).get("name", ""), "shortage": shortage, "reason": reason,
                     "resources": lacking})
    return rows, total


def _daemonset_node_cordon(item, step, node_id, summary, evidence, common):
    ref = action_policies._named(evidence, "DaemonSet", "daemonset")
    if ref is None:
        return []
    ns, name = ref
    rows, total = daemonset_nodes(ns, name)
    if total - len(rows) < 1:
        return []
    out = []
    for row in rows:
        node = k8s.get_node(row["node"]) if row["shortage"] is False else None
        if node is None or node.unschedulable:
            continue
        out.append(PolicyCandidate(
            policy_id=f"POL-DSCORDON-{uuid.uuid4().hex[:8]}",
            policy_type=PolicyType.NODE_CORDON,
            risk_level=RiskLevel.HIGH,
            description=(f"[이상 탐지 연계·정의문서 {item} {step}] {summary} - DaemonSet {ns}/{name}의 Pod가 노드 {row['node']}에서만 준비되지 "
                         f"못했습니다(원인: {row['reason']} — 자원 부족 아님, 다른 노드 {total - len(rows)}곳은 준비됨). 그 노드를 일시 cordon하고 "
                         "점검합니다. 실행 직전에 다시 봅니다. 승인 필요."),
            target_node=row["node"],
            estimated_impact="노드 격리: 새 Pod를 받지 않는다(실행 중인 Pod·DaemonSet Pod는 그대로). 점검 뒤 운영자 uncordon",
            rollback_possible=True,
            action_params={"item": item, "step": step, "daemonset": f"{ns}/{name}", "pod": row["pod"], "reason": row["reason"],
                           "recheck": "daemonset_node"},
            **common,
        ))
    return out


def _requests_target(kind: str, obj: dict, changes: dict) -> dict:
    meta = obj.get("metadata") or {}
    return {"kind": kind, "namespace": meta.get("namespace", ""), "name": meta.get("name", ""), "uid": meta.get("uid", ""),
            "containers": changes}


def _changes_text(targets: list[dict]) -> str:
    return "; ".join(f"{t['namespace']}/{t['kind']}/{t['name']} " + ", ".join(
        f"{c} {r} {ch['before'][r]}→{ch['after'][r]}" for c, ch in t["containers"].items() for r in ch["after"]) for t in targets)


def _requests_policy(prefix, item, step, target, summary, text, impact, params, common):
    return PolicyCandidate(
        policy_id=f"{prefix}-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.REQUESTS_ADJUST,
        risk_level=RiskLevel.MEDIUM,
        description=f"[이상 탐지 연계·정의문서 {item} {step}] {summary} - {text} 승인 필요.",
        target_node=target,
        target_namespace="",
        estimated_impact=impact,
        rollback_possible=False,
        action_params={"item": item, "step": step, **params},
        **common,
    )


def _requests_to_limits(item, step, node_id, summary, evidence, common):
    targets = {}
    for ref in evidence.get("evicted_pods") or []:
        ns, _, name = str(ref).partition("/")
        owner = workloads.owner_workload(ns, name)
        if owner is None:
            continue
        obj = workloads.get(owner[0], ns, owner[1])
        changes = workloads.requests_changes(obj, "to_limits") if obj else {}
        if changes:
            targets[(owner[0], ns, owner[1])] = _requests_target(owner[0], obj, changes)
    if not targets:
        return None
    ts = list(targets.values())
    return _requests_policy(
        "POL-REQLIMIT", item, step, node_id, summary,
        f"노드 {node_id}에서 퇴거된 Pod의 워크로드 {len(ts)}개의 requests를 limits와 같게 올려 QoS를 높입니다: {_changes_text(ts)}. "
        "워크로드 Pod가 새 템플릿으로 교체되고, 노드 여유·쿼터가 모자라면 새 Pod가 Pending일 수 있습니다. 1단계(퇴거 원인 확인)는 승인 전에 하세요.",
        "requests 상향: 워크로드 Pod가 새 템플릿으로 교체된다(스케줄러가 더 많은 자원을 예약)",
        {"mode": "to_limits", "targets": ts}, common)


def _lower_pod_requests(item, step, node_id, summary, evidence, common):
    ns, name = evidence.get("namespace") or "", evidence.get("pod") or ""
    if evidence.get("phase") != "Pending" or not name:
        return None
    pod = workloads.get("Pod", ns, name)
    lacking = pod_insufficient(pod)
    owner = workloads.owner_workload(ns, name) if lacking else None
    obj = workloads.get(owner[0], ns, owner[1]) if owner else None
    changes = workloads.requests_changes(obj, "lower", lacking, config.ACTION_REQUESTS_LOWER_FACTOR) if obj else {}
    if not changes:
        return None
    ts = [_requests_target(owner[0], obj, changes)]
    factor = config.ACTION_REQUESTS_LOWER_FACTOR
    return _requests_policy(
        "POL-REQLOWER", item, step, f"{ns}/{owner[0]}/{owner[1]}", summary,
        f"Pod {ns}/{name}가 자원 부족({', '.join(lacking)})으로 배치되지 못해 소유 {owner[0]}의 그 requests를 ×{factor:g}로 낮춥니다: "
        f"{_changes_text(ts)}. Pod가 새 템플릿으로 교체됩니다(낮춘 만큼 실제 사용이 requests를 넘을 수 있다). 1단계(실패 원인 확인)는 승인 전에 하세요.",
        "requests 하향: 워크로드 Pod가 새 템플릿으로 교체된다(스케줄러가 덜 예약)",
        {"mode": "lower", "factor": factor, "resources": lacking,
         "pod": {"namespace": ns, "name": name, "uid": ((pod or {}).get("metadata") or {}).get("uid", "")},
         "recheck": "insufficient_pod", "targets": ts}, common)


def _lower_daemonset_requests(item, step, node_id, summary, evidence, common):
    ref = action_policies._named(evidence, "DaemonSet", "daemonset")
    if ref is None:
        return None
    ns, name = ref
    rows, _ = daemonset_nodes(ns, name)
    lacking = sorted({r for row in rows if row["shortage"] for r in row["resources"] if r in LOWERABLE})
    obj = workloads.get("DaemonSet", ns, name) if lacking else None
    changes = workloads.requests_changes(obj, "lower", lacking, config.ACTION_REQUESTS_LOWER_FACTOR) if obj else {}
    if not changes:
        return None
    ts = [_requests_target("DaemonSet", obj, changes)]
    factor = config.ACTION_REQUESTS_LOWER_FACTOR
    nodes = [row["node"] for row in rows if row["shortage"]]
    return _requests_policy(
        "POL-DSREQ", item, step, f"{ns}/DaemonSet/{name}", summary,
        f"DaemonSet {ns}/{name}의 Pod가 노드 {', '.join(nodes)}에서 자원 부족({', '.join(lacking)})으로 배치되지 못해 그 requests를 ×{factor:g}로 "
        f"낮춥니다: {_changes_text(ts)}. 모든 노드의 DaemonSet Pod가 차례로 교체됩니다.",
        "requests 하향: DaemonSet Pod가 노드마다 새 템플릿으로 교체된다",
        {"mode": "lower", "factor": factor, "resources": lacking, "daemonset": f"{ns}/{name}", "recheck": "daemonset_shortage",
         "targets": ts}, common)


def pending_csrs(signer: str, node_name: str = "") -> list[dict]:
    out = []
    for c in k8s.list_all("/apis/certificates.k8s.io/v1/certificatesigningrequests"):
        meta, spec = c.get("metadata") or {}, c.get("spec") or {}
        user = str(spec.get("username") or "")
        if spec.get("signerName") != signer or not user.startswith("system:node:") or (c.get("status") or {}).get("conditions") \
                or (node_name and user != f"system:node:{node_name}"):
            continue
        out.append({"name": meta.get("name", ""), "requester": user, "created": meta.get("creationTimestamp", "")})
    return sorted(out, key=lambda c: c["name"])


def _csr_notice(item, step, node_id, summary, evidence, common):
    signer = CSR_SIGNERS[item]
    csrs = pending_csrs(signer, node_id if k8s.get_node(node_id) is not None else "")
    if not csrs:
        return None
    listed = ", ".join(f"{c['name']}({c['requester']})" for c in csrs[:5])
    more = f" 외 {len(csrs) - 5}개" if len(csrs) > 5 else ""
    return PolicyCandidate(
        policy_id=f"POL-CSRNOTE-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.DELEGATE_NOTICE,
        risk_level=RiskLevel.LOW,
        description=(f"[이상 탐지 연계·정의문서 {item} {step}] {summary} - 대기 중인 kubelet CSR {len(csrs)}개({listed}{more}, signer {signer})를 "
                     "AAE는 승인하지 않고 운영자 확인 몫으로 통지합니다(미실행). 발급된 인증서는 철회할 수 없고, 정상 갱신은 자동 승인기가 처리하므로 "
                     "대기 CSR은 그 자체로 비정상 신호입니다. 요청자와 CSR 안의 CN(system:node:<노드>)을 확인한 뒤 운영자가 "
                     "kubectl certificate approve <이름>으로 승인하세요."),
        target_node=node_id,
        estimated_impact="미실행 통지: 클러스터를 바꾸지 않는다(승인은 운영자)",
        rollback_possible=False,
        action_params={"item": item, "step": step, "category": "운영자 확인(보안)", "what": "대기 kubelet CSR 승인", "signer": signer,
                       "csrs": csrs},
        **common,
    )


def generation_mismatch(statefulset: dict) -> bool:
    return int((statefulset.get("metadata") or {}).get("generation") or 0) \
        != int((statefulset.get("status") or {}).get("observedGeneration") or 0)


def _statefulset_recreate(item, step, node_id, summary, evidence, common):
    ref = action_policies._named(evidence, "StatefulSet", "statefulset")
    sts = workloads.get("StatefulSet", *ref) if ref else None
    if sts is None or not generation_mismatch(sts) or workloads._controller(sts):
        return None
    ns, name = ref
    meta = sts.get("metadata") or {}
    return PolicyCandidate(
        policy_id=f"POL-STSRECREATE-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.STATEFULSET_RECREATE,
        risk_level=RiskLevel.HIGH,
        description=(f"[이상 탐지 연계·정의문서 {item} {step}] {summary} - 3a(이전 버전 롤백)로 풀리지 않으면 StatefulSet {ns}/{name}을 Orphan으로 "
                     "지우고(Pod·PVC는 남는다) 같은 spec으로 다시 만들어 컨트롤러가 처음부터 맞추게 합니다. 3a를 먼저 승인하세요 — 실행 직전에 같은 "
                     "StatefulSet(UID)이 아직 세대 불일치이고 같은 사건의 3a가 실행됐는지 보고, 아니면 실행하지 않습니다. 지우기 전 spec을 파일로 "
                     "남기고, 다시 만들지 못하면 그 경로와 함께 알립니다(그동안 Pod는 컨트롤러 없이 돈다). 1·2단계(불변 필드 변경 시도·controller-manager "
                     "Sync 오류 확인)는 승인 전에 하세요. 승인 필요."),
        target_node=f"{ns}/StatefulSet/{name}",
        target_namespace=ns,
        estimated_impact="StatefulSet 재생성: 객체를 지웠다 같은 spec으로 다시 만든다(Pod·PVC는 남아 새 객체가 넘겨받는다)",
        rollback_possible=False,
        action_params={"item": item, "step": step, "kind": "StatefulSet", "name": name, "uid": meta.get("uid", ""),
                       "generation": meta.get("generation"), "observed_generation": (sts.get("status") or {}).get("observedGeneration"),
                       "recheck": "rollback_failed"},
        **common,
    )


def image_ref(image: str) -> str:
    name, _, digest = image.partition("@")
    first, _, rest = name.partition("/")
    if not rest:
        name = f"docker.io/library/{name}"
    elif "." not in first and ":" not in first and first != "localhost":
        name = f"docker.io/{name}"
    elif first == "docker.io" and "/" not in rest:
        name = f"docker.io/library/{rest}"
    if digest:
        return f"{name}@{digest}"
    return name if ":" in name.rsplit("/", 1)[-1] else f"{name}:latest"


def pulling_images(pod: dict) -> list[str]:
    meta, spec, status = pod.get("metadata") or {}, pod.get("spec") or {}, pod.get("status") or {}
    by_path = {f"spec.{group}{{{c.get('name')}}}": c.get("image", "") for group in ("initContainers", "containers")
               for c in spec.get(group) or []}
    have_id = {f"spec.{group}{{{s.get('name')}}}" for group, key in (("initContainers", "initContainerStatuses"), ("containers", "containerStatuses"))
               for s in status.get(key) or [] if s.get("imageID")}
    events = k8s.list_all(f"/api/v1/namespaces/{meta.get('namespace', '')}/events", {"fieldSelector": f"involvedObject.uid={meta.get('uid', '')}"})
    pulled = {(e.get("involvedObject") or {}).get("fieldPath") for e in events if e.get("reason") == "Pulled"}
    paths = {(e.get("involvedObject") or {}).get("fieldPath") for e in events if e.get("reason") == "Pulling"} - pulled - have_id
    return sorted({by_path[p] for p in paths if by_path.get(p)})


def prepull_nodes(images: list[str], source_node: str) -> list[dict]:
    want = {image_ref(i) for i in images}
    out = []
    for n in k8s.list_all("/api/v1/nodes"):
        meta, spec, status = n.get("metadata") or {}, n.get("spec") or {}, n.get("status") or {}
        cond = {c.get("type"): c.get("status") for c in status.get("conditions") or []}
        if meta.get("name") == source_node or spec.get("unschedulable") or cond.get("Ready") != "True" or cond.get("DiskPressure") == "True" \
                or any(t.get("effect") in ("NoSchedule", "NoExecute") for t in spec.get("taints") or []):
            continue
        cached = status.get("images") or []
        if want - {image_ref(x) for i in cached for x in i.get("names") or []}:
            alloc = (status.get("allocatable") or {}).get("ephemeral-storage")
            out.append({"node": meta.get("name", ""), "allocatable": f"{parse_bytes(alloc) / _GIB:.2f}Gi" if alloc else "?",
                        "images": f"{sum(i.get('sizeBytes') or 0 for i in cached) / _GIB:.2f}Gi"})
    return sorted(out, key=lambda n: n["node"])


def _image_prepull(item, step, node_id, summary, evidence, common):
    ns, name = evidence.get("namespace") or "", evidence.get("pod") or ""
    pod = workloads.get("Pod", ns, name) if name else None
    if pod is None or (pod.get("spec") or {}).get("imagePullSecrets"):
        return None
    images = pulling_images(pod)
    nodes = prepull_nodes(images, (pod.get("spec") or {}).get("nodeName", "")) if images else []
    if not nodes:
        return None
    disk = ", ".join(f"{n['node']} 임시 저장소 allocatable {n['allocatable']}·받아 둔 이미지 {n['images']}" for n in nodes)
    return PolicyCandidate(
        policy_id=f"POL-PREPULL-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.IMAGE_PREPULL,
        risk_level=RiskLevel.MEDIUM,
        description=(f"[이상 탐지 연계·정의문서 {item} {step}] {summary} - Pod {ns}/{name}의 지연 구간이 이미지 받기(Pulling)입니다: {', '.join(images)}. "
                     f"이 이미지를 다른 노드 {len(nodes)}곳에 미리 받아 둡니다 — 노드마다 일회용 Job({config.IMAGE_PREPULL_NAMESPACE})이 받고 끝나며, "
                     f"끝나고 {config.ACTION_IMAGE_PREPULL_TTL_SECONDS // 60}분 뒤 K8s가 지웁니다({config.ACTION_IMAGE_PREPULL_SECONDS // 60}분 안에 못 받으면 "
                     f"K8s가 멈춘다). 받은 이미지는 노드 디스크를 그 크기만큼 차지합니다(크기는 받기 전에는 모른다 — {disk}). 디스크가 모자라면 "
                     "DiskPressure로 그 노드의 Pod가 퇴거될 수 있습니다. 3단계(CNI 잔여 IP)는 승인 전에 확인하세요. 승인 필요."),
        target_node=f"Image/{','.join(images)}",
        target_namespace=config.IMAGE_PREPULL_NAMESPACE,
        estimated_impact="이미지 받기: 대상 노드 디스크를 이미지 크기만큼 쓴다(쓰지 않는 이미지는 kubelet 이미지 정리가 지운다). Job은 끝나면 K8s가 지운다",
        rollback_possible=False,
        action_params={"item": item, "step": step, "images": images, "nodes": [n["node"] for n in nodes], "disk": nodes,
                       "pod": {"namespace": ns, "name": name, "uid": (pod.get("metadata") or {}).get("uid", "")}},
        **common,
    )


def recheck(policy: PolicyCandidate) -> str:
    params = policy.action_params
    kind = params.get("recheck")
    if kind == "node_fault":
        node = policy.target_node or ""
        return "" if node_faults(node) else f"노드 {node}의 하드웨어·노드 장애가 더는 활성이 아니다"
    if kind == "stuck_pod":
        pod = k8s.get_pod(policy.target_pod or "", policy.target_namespace)
        if pod is None or pod.uid != params.get("uid") or pod.deleting:
            return f"승인한 Pod {policy.target_namespace}/{policy.target_pod}가 없다(지워졌거나 다시 만들어졌다)"
        if pod.ready:
            return f"Pod {policy.target_namespace}/{pod.name}가 이제 준비됐다"
        node = k8s.get_node(params.get("node", ""))
        if node is None or not node.unschedulable:
            return f"노드 {params.get('node')}가 cordon되지 않았다 — 3a cordon을 먼저 승인해야 다른 노드에 다시 만들어진다"
        return ""
    if kind == "daemonset_node":
        ns, name = params.get("daemonset", "/").split("/", 1)
        rows, total = daemonset_nodes(ns, name)
        row = next((r for r in rows if r["node"] == policy.target_node), None)
        if row is None:
            return f"DaemonSet {ns}/{name}의 Pod가 노드 {policy.target_node}에서 이제 준비됐다(또는 돌 노드가 아니다)"
        if row["shortage"] is not False:
            return f"원인이 자원 부족이거나 알 수 없다({row['reason']}) — 3b cordon 대상이 아니다"
        if total - len(rows) < 1:
            return f"DaemonSet {ns}/{name}이 돌아야 하는 모든 노드에서 준비되지 못했다 — 노드가 아니라 DaemonSet 문제"
        return ""
    if kind == "insufficient_pod":
        want = params.get("pod") or {}
        ns = want.get("namespace", "")
        pod = workloads.get("Pod", ns, want.get("name", ""))
        if pod is None or (pod.get("metadata") or {}).get("uid") != want.get("uid"):
            return f"승인한 Pod {ns}/{want.get('name')}가 없다(지워졌거나 다시 만들어졌다)"
        if not set(pod_insufficient(pod)) & set(params.get("resources") or []):
            return f"Pod {ns}/{want.get('name')}가 이제 배치됐거나 그 자원이 부족하지 않다"
        return ""
    if kind == "daemonset_shortage":
        ns, name = params.get("daemonset", "/").split("/", 1)
        rows, _ = daemonset_nodes(ns, name)
        if not any(row["shortage"] and set(row["resources"]) & set(params.get("resources") or []) for row in rows):
            return f"DaemonSet {ns}/{name}에 그 자원이 부족해 배치되지 못한 노드가 이제 없다"
        return ""
    if kind == "rollback_failed":
        ns, name = policy.target_namespace or "", params.get("name", "")
        sts = workloads.get("StatefulSet", ns, name)
        if sts is None or (sts.get("metadata") or {}).get("uid") != params.get("uid") or (sts.get("metadata") or {}).get("deletionTimestamp"):
            return f"승인한 StatefulSet {ns}/{name}가 없다(지워졌거나 다시 만들어졌다)"
        if not generation_mismatch(sts):
            return f"StatefulSet {ns}/{name}의 세대 불일치가 풀렸다"
        if not any(p.episode_id == policy.episode_id and p.policy_type == PolicyType.WORKLOAD_ROLLBACK and p.target_node == policy.target_node
                   and p.status in _ROLLBACK_TRIED for p in gateway.list_all()):
            return "같은 사건의 3a 롤백이 실행된 기록이 없다 — 3a를 먼저 승인하세요(실행하고도 불일치가 남으면 그때 재생성한다)"
        return ""
    return ""


_BUILD = {
    policy_map.MAINTENANCE_CORDON: _maintenance_cordon,
    policy_map.CLEANUP_FINISHED_PODS: _finished_pods,
    policy_map.CLEANUP_FINISHED_JOBS: _finished_jobs,
    policy_map.RECLAIM_QUOTA: _quota_reclaim,
    policy_map.EVICT_LOW_PRIORITY: _low_priority_evict,
    policy_map.CORDON_FAULTY_NODE: _faulty_node_cordon,
    policy_map.RECREATE_STUCK_POD: _stuck_pod_recreate,
    policy_map.CORDON_DAEMONSET_NODE: _daemonset_node_cordon,
    policy_map.SET_REQUESTS_TO_LIMITS: _requests_to_limits,
    policy_map.LOWER_POD_REQUESTS: _lower_pod_requests,
    policy_map.LOWER_DAEMONSET_REQUESTS: _lower_daemonset_requests,
    policy_map.NOTIFY_PENDING_CSR: _csr_notice,
    policy_map.RECREATE_STATEFULSET: _statefulset_recreate,
    policy_map.PREPULL_IMAGES: _image_prepull,
}
