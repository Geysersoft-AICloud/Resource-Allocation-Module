import copy
import json
import logging
import os
import time
import uuid

from src import config, models
from src.dpe import step_policies
from src.heal import pod_actions, reasons
from src.k8s import client, workloads
from src.k8s.state import parse_bytes, parse_cpu_millicores
from src.models import ExecutionResult, PolicyCandidate, PolicyType

logger = logging.getLogger(__name__)

TYPES = {
    PolicyType.MEMORY_LIMIT_RAISE, PolicyType.REPLICA_SCALE_OUT, PolicyType.WORKLOAD_ROLLBACK,
    PolicyType.ROLLOUT_RESTART, PolicyType.HPA_MAX_RAISE, PolicyType.QUOTA_RAISE, PolicyType.PVC_EXPAND,
    PolicyType.CPU_LIMIT_RAISE, PolicyType.CRONJOB_FORBID, PolicyType.CRONJOB_RUN_ONCE, PolicyType.JOB_RERUN,
    PolicyType.JOB_CLEANUP, PolicyType.QUOTA_RECLAIM, PolicyType.REQUESTS_ADJUST, PolicyType.STATEFULSET_RECREATE,
}
DIRECT = {PolicyType.ROLLOUT_RESTART}


class _Skip(Exception):
    pass


Skip = _Skip


def plan(policy: PolicyCandidate) -> dict:
    return _PLANS[policy.policy_type](policy)


def execute(result: ExecutionResult, policy: PolicyCandidate) -> ExecutionResult:
    action = policy.policy_type.value
    try:
        change = plan(policy)
    except _Skip as exc:
        return pod_actions.finish(result, action, [], reasons.format_reason(reasons.NO_CANDIDATES, str(exc)))
    return pod_actions.finish(result, action, [_apply(change)])


def _apply(change: dict) -> dict:
    body, json_patch = change.pop("body"), change.pop("json_patch", False)
    live = pod_actions.is_live(change["namespace"])
    target = dict(change, ref=f"{change['namespace']}/{change['kind']}/{change['name']}",
                  mode="live" if live else "dry_run", applied=False)
    if not live:
        logger.info("heal_workload_action_dry_run ref=%s field=%s %s -> %s",
                    target["ref"], target["field"], target["before"], target["after"])
        return target
    try:
        workloads.patch(change["kind"], change["namespace"], change["name"], body, json_patch=json_patch)
        target["applied"] = True
    except client.K8sApiError as exc:
        target["error"] = str(exc)
    return target


def _require(obj, what: str) -> dict:
    if obj is None:
        raise _Skip(f"{what} 없음")
    return obj


def _pod_workload(policy, kinds=("Deployment", "StatefulSet")) -> tuple[str, str, str]:
    owner = workloads.owner_workload(policy.target_namespace, policy.target_pod or "")
    if owner is None or owner[0] not in kinds:
        raise _Skip(f"{policy.target_namespace}/{policy.target_pod}의 소유 {'·'.join(kinds)} 없음")
    return owner


def _plan_memory_limit(policy):
    return _plan_limit(policy, "memory", config.ACTION_MEMORY_LIMIT_FACTOR)


def _plan_cpu_limit(policy):
    return _plan_limit(policy, "cpu", config.ACTION_CPU_LIMIT_FACTOR)


def _plan_limit(policy, resource: str, factor: float):
    kind, name, _ = _pod_workload(policy)
    ns, container = policy.target_namespace, policy.action_params.get("container", "")
    obj = _require(workloads.get(kind, ns, name), f"{kind} {ns}/{name}")
    spec = next((c for c in obj["spec"]["template"]["spec"]["containers"] if c.get("name") == container), None)
    limit = ((spec or {}).get("resources") or {}).get("limits", {}).get(resource)
    if not limit:
        raise _Skip(f"{kind} {ns}/{name} 컨테이너 {container}에 {resource} limit 없음(상향할 기준이 없다)")
    after = workloads.scale_quantity(resource, limit, factor)
    return dict(kind=kind, namespace=ns, name=name, field=f"containers[{container}].resources.limits.{resource}",
                before=limit, after=after, container=container,
                body={"spec": {"template": {"spec": {"containers": [
                    {"name": container, "resources": {"limits": {resource: after}}}]}}}})


def _plan_replicas(policy):
    kind, name, _ = _pod_workload(policy, kinds=("Deployment",))
    ns = policy.target_namespace
    obj = _require(workloads.get(kind, ns, name), f"Deployment {ns}/{name}")
    before = int(obj["spec"].get("replicas", 1))
    after = before + config.ACTION_REPLICA_INCREMENT
    return dict(kind=kind, namespace=ns, name=name, field="spec.replicas", before=before, after=after,
                body={"spec": {"replicas": after}})


def _plan_rollback(policy):
    params = policy.action_params
    if params.get("via_pod"):
        kind, name, pod_rs = _pod_workload(policy, kinds=("Deployment",))
    else:
        kind, name, pod_rs = params["kind"], params["name"], ""
    ns = policy.target_namespace
    obj = _require(workloads.get(kind, ns, name), f"{kind} {ns}/{name}")
    if kind == "Deployment":
        revs = workloads.deployment_revisions(ns, obj)
        if len(revs) < 2:
            raise _Skip(f"Deployment {ns}/{name}에 이전 리비전 없음")
        current, target = revs[-1], revs[-2]
        if pod_rs and pod_rs != current["metadata"]["name"]:
            raise _Skip(f"크래시 Pod({pod_rs})가 최신 리비전({current['metadata']['name']})이 아님 — 새 배포의 결함이 아니다")
        template = target["spec"]["template"]
        template.get("metadata", {}).get("labels", {}).pop("pod-template-hash", None)
        rev = lambda r: (r["metadata"].get("annotations") or {}).get("deployment.kubernetes.io/revision")
        return dict(kind=kind, namespace=ns, name=name, field="spec.template",
                    before={"revision": rev(current), "images": workloads.images(obj["spec"]["template"]),
                            "containers": workloads.containers(obj["spec"]["template"])},
                    after={"revision": rev(target), "images": workloads.images(template),
                           "containers": workloads.containers(template)},
                    body=[{"op": "replace", "path": "/spec/template", "value": template}], json_patch=True)
    revs = workloads.statefulset_revisions(ns, obj)
    current_name = (obj.get("status") or {}).get("updateRevision")
    current = next((r for r in revs if r["metadata"]["name"] == current_name), revs[-1] if revs else None)
    older = [r for r in revs if current and int(r.get("revision") or 0) < int(current.get("revision") or 0)]
    if not older:
        raise _Skip(f"StatefulSet {ns}/{name}에 이전 리비전 없음")
    target = older[-1]
    stuck = [p for p in client.list_pods(namespace=ns, label_selector=f"controller-revision-hash={current['metadata']['name']}")
             if p.owner_kind == "StatefulSet" and p.owner_name == name and not p.ready and not p.deleting]
    return dict(kind=kind, namespace=ns, name=name, field="spec.template",
                before={"revision": current.get("revision"), "images": workloads.images(obj["spec"]["template"]),
                        "containers": workloads.containers(obj["spec"]["template"])},
                after={"revision": target.get("revision"), "images": workloads.images(target["data"]["spec"]["template"]),
                       "containers": workloads.containers(target["data"]["spec"]["template"])},
                body=target["data"], evict=stuck)


def _plan_restart(policy):
    ns, name = policy.target_namespace, policy.action_params["name"]
    obj = _require(workloads.get("Deployment", ns, name), f"Deployment {ns}/{name}")
    key = "kubectl.kubernetes.io/restartedAt"
    before = (obj["spec"]["template"].get("metadata", {}).get("annotations") or {}).get(key, "")
    after = models.utc_now_str()
    return dict(kind="Deployment", namespace=ns, name=name, field=f"spec.template.metadata.annotations[{key}]",
                before=before, after=after,
                body={"spec": {"template": {"metadata": {"annotations": {key: after}}}}})


def _plan_hpa(policy):
    ns, name = policy.target_namespace, policy.action_params["name"]
    obj = _require(workloads.get("HorizontalPodAutoscaler", ns, name), f"HPA {ns}/{name}")
    before = int(obj["spec"]["maxReplicas"])
    after = max(before + 1, int(workloads.scale_quantity("count", str(before), config.ACTION_HPA_MAX_FACTOR)))
    return dict(kind="HorizontalPodAutoscaler", namespace=ns, name=name, field="spec.maxReplicas",
                before=before, after=after, body={"spec": {"maxReplicas": after}})


_QUOTA_PICK = {
    "#61": ("한도를 넘은", lambda used, hard: used > hard),
    "#68": ("한도에 닿은", lambda used, hard: hard > 0 and used >= hard),
    "#69": ("사용률 90%를 넘은", lambda used, hard: hard > 0 and used / hard > config.STATE_QUOTA_ALMOST_FULL_RATIO),
}


def _plan_quota(policy):
    ns, name = policy.target_namespace, policy.action_params["name"]
    what, hit = _QUOTA_PICK[policy.action_params.get("item", "#61")]
    obj = _require(workloads.get("ResourceQuota", ns, name), f"ResourceQuota {ns}/{name}")
    hard, used = obj["spec"].get("hard") or {}, (obj.get("status") or {}).get("used") or {}
    picked = {r: h for r, h in hard.items() if r in used and hit(_amount(r, used[r]), _amount(r, h))}
    if not picked:
        raise _Skip(f"ResourceQuota {ns}/{name}에 지금 {what} 항목 없음")
    after = {r: workloads.scale_quantity(r, used[r], config.ACTION_QUOTA_USED_FACTOR) for r in picked}
    return dict(kind="ResourceQuota", namespace=ns, name=name, field="spec.hard",
                before=picked, after=after, used={r: used[r] for r in picked}, body={"spec": {"hard": after}})


def _amount(resource: str, value: str) -> float:
    if resource.endswith("cpu"):
        return parse_cpu_millicores(value)
    if resource.endswith("memory") or "storage" in resource:
        return parse_bytes(value)
    return float(value)


def _plan_pvc(policy):
    ns, name = policy.target_namespace, policy.action_params["name"]
    obj = _require(workloads.get("PersistentVolumeClaim", ns, name), f"PVC {ns}/{name}")
    sc_name = obj["spec"].get("storageClassName") or ""
    sc = workloads.get("StorageClass", "", sc_name) if sc_name else None
    if not (sc or {}).get("allowVolumeExpansion"):
        raise _Skip(f"PVC {ns}/{name}의 StorageClass({sc_name or '없음'})가 확장을 허용하지 않음")
    before = obj["spec"]["resources"]["requests"]["storage"]
    after = workloads.scale_quantity("storage", before, config.ACTION_PVC_FACTOR)
    return dict(kind="PersistentVolumeClaim", namespace=ns, name=name, field="spec.resources.requests.storage",
                before=before, after=after, body={"spec": {"resources": {"requests": {"storage": after}}}})


def _plan_cronjob_forbid(policy):
    ns, name = policy.target_namespace, policy.action_params["name"]
    obj = _require(workloads.get("CronJob", ns, name), f"CronJob {ns}/{name}")
    before = obj["spec"].get("concurrencyPolicy") or "Allow"
    if before == "Forbid":
        raise _Skip(f"CronJob {ns}/{name}는 이미 concurrencyPolicy=Forbid")
    return dict(kind="CronJob", namespace=ns, name=name, field="spec.concurrencyPolicy", before=before, after="Forbid",
                body={"spec": {"concurrencyPolicy": "Forbid"}})


_JOB_CONTROLLER_LABELS = {"controller-uid", "batch.kubernetes.io/controller-uid", "job-name", "batch.kubernetes.io/job-name"}


def _new_job(ns: str, base: str, tag: str, labels: dict, annotations: dict, owners: list, spec: dict) -> dict:
    name = f"{base[:42]}-{tag}-{uuid.uuid4().hex[:6]}"
    owners = [{k: v for k, v in o.items() if k != "blockOwnerDeletion"} for o in owners]
    return {"apiVersion": "batch/v1", "kind": "Job",
            "metadata": {"name": name, "namespace": ns, "labels": labels, "annotations": annotations,
                         **({"ownerReferences": owners} if owners else {})},
            "spec": spec}


def _created(ns: str, body: dict, source: str) -> dict:
    name = body["metadata"]["name"]
    return dict(op="create", kind="Job", namespace=ns, name=name, field="created", before={"from": source},
                after={"job": name}, body=body)


def _plan_cronjob_run_once(policy):
    ns, name = policy.target_namespace, policy.action_params["name"]
    cron = _require(workloads.get("CronJob", ns, name), f"CronJob {ns}/{name}")
    tmpl = copy.deepcopy(cron["spec"]["jobTemplate"])
    meta = tmpl.get("metadata") or {}
    body = _new_job(ns, name, "aae-run", dict(meta.get("labels") or {}),
                    {**(meta.get("annotations") or {}), "cronjob.kubernetes.io/instantiate": "manual", "aae/policy": policy.policy_id},
                    [{"apiVersion": "batch/v1", "kind": "CronJob", "name": name, "uid": cron["metadata"]["uid"], "controller": True}],
                    tmpl["spec"])
    return _created(ns, body, f"CronJob/{name}")


def _plan_job_rerun(policy):
    ns, name = policy.target_namespace, policy.action_params["name"]
    job = _require(workloads.get("Job", ns, name), f"Job {ns}/{name}")
    spec = copy.deepcopy(job["spec"])
    spec.pop("selector", None)
    spec.pop("manualSelector", None)
    tmeta = spec.setdefault("template", {}).setdefault("metadata", {})
    tmeta["labels"] = {k: v for k, v in (tmeta.get("labels") or {}).items() if k not in _JOB_CONTROLLER_LABELS}
    meta = job["metadata"]
    body = _new_job(ns, name, "aae-rerun", {k: v for k, v in (meta.get("labels") or {}).items() if k not in _JOB_CONTROLLER_LABELS},
                    {"aae/rerun-of": name, "aae/policy": policy.policy_id}, meta.get("ownerReferences") or [], spec)
    return _created(ns, body, f"Job/{name}")


def plan_job_cleanup(policy: PolicyCandidate) -> list[dict]:
    ns = policy.target_namespace
    out = []
    for t in policy.action_params.get("jobs") or []:
        job = workloads.get("Job", ns, t.get("name", ""))
        meta = (job or {}).get("metadata") or {}
        status = workloads.job_finished(job) if job else ""
        if status != "Complete" or meta.get("uid") != t.get("uid") or meta.get("deletionTimestamp"):
            continue
        out.append(dict(op="delete", kind="Job", namespace=ns, name=t["name"], uid=t["uid"], field="deleted",
                        before={"status": status}, after="deleted"))
    if not out:
        raise _Skip(f"네임스페이스 {ns}에 승인한 완료 Job이 남아 있지 않음")
    return out


def plan_quota_reclaim(policy: PolicyCandidate) -> list[dict]:
    by_quota: dict[tuple[str, str], list[dict]] = {}
    for t in policy.action_params.get("quotas") or []:
        by_quota.setdefault((t.get("namespace", ""), t.get("name", "")), []).append(t)
    out = []
    for (ns, name), items in by_quota.items():
        obj = workloads.get("ResourceQuota", ns, name)
        meta = (obj or {}).get("metadata") or {}
        if obj is None or meta.get("uid") != items[0].get("uid") or meta.get("deletionTimestamp"):
            continue
        hard, used = obj["spec"].get("hard") or {}, (obj.get("status") or {}).get("used") or {}
        before, after, use = {}, {}, {}
        for t in items:
            r = t["resource"]
            if r not in used or not workloads.same_quantity(r, hard.get(r), t["before"]):
                continue
            floor = workloads.scale_quantity(r, used[r], config.ACTION_QUOTA_RECLAIM_FLOOR_FACTOR)
            value = t["after"] if _amount(r, t["after"]) >= _amount(r, floor) else floor
            if _amount(r, value) >= _amount(r, hard[r]):
                continue
            before[r], after[r], use[r] = hard[r], value, used[r]
        if after:
            out.append(dict(kind="ResourceQuota", namespace=ns, name=name, field="spec.hard", before=before, after=after,
                            used=use, body={"spec": {"hard": after}}))
    if not out:
        raise _Skip("승인한 쿼터 가운데 지금 줄일 항목이 없음(지워졌거나 hard가 바뀌었거나 used ×1.2보다 낮출 수 없음)")
    return out


def plan_requests_adjust(policy: PolicyCandidate) -> list[dict]:
    params = policy.action_params
    why = step_policies.recheck(policy) if params.get("recheck") else ""
    if why:
        raise _Skip(why)
    out = []
    for t in params.get("targets") or []:
        obj = workloads.get(t["kind"], t["namespace"], t["name"])
        if obj is None or (obj.get("metadata") or {}).get("uid") != t.get("uid"):
            continue
        current = {c.get("name"): (c.get("resources") or {}).get("requests") or {} for c in obj["spec"]["template"]["spec"]["containers"]}
        before, after = {}, {}
        for name, change in (t.get("containers") or {}).items():
            for r, value in change["after"].items():
                if name in current and workloads.same_quantity(r, current[name].get(r), change["before"].get(r)):
                    before.setdefault(name, {})[r] = current[name][r]
                    after.setdefault(name, {})[r] = value
        if after:
            out.append(dict(kind=t["kind"], namespace=t["namespace"], name=t["name"], field="requests", before=before, after=after,
                            body={"spec": {"template": {"spec": {"containers": [
                                {"name": n, "resources": {"requests": rs}} for n, rs in after.items()]}}}}))
    if not out:
        raise _Skip("승인한 워크로드 가운데 지금 바꿀 request가 없음(지워졌거나 다시 만들어졌거나 request가 바뀜)")
    return out


def recreate_body(statefulset: dict, policy_id: str) -> dict:
    meta = statefulset.get("metadata") or {}
    new_meta = {k: copy.deepcopy(meta[k]) for k in ("name", "namespace", "labels", "annotations") if meta.get(k)}
    new_meta["annotations"] = {**new_meta.get("annotations", {}), "aae/recreated-by": policy_id}
    return {"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": new_meta, "spec": copy.deepcopy(statefulset.get("spec") or {})}


def _save_backup(policy_id: str, statefulset: dict) -> str:
    meta = statefulset["metadata"]
    os.makedirs(config.ACTION_RECREATE_BACKUP_DIR, exist_ok=True)
    path = os.path.join(config.ACTION_RECREATE_BACKUP_DIR, f"{policy_id}-{meta['namespace']}-{meta['name']}.json")
    with open(path, "w", encoding="utf-8") as fp:
        json.dump(statefulset, fp, ensure_ascii=False, indent=1)
    return path


def plan_statefulset_recreate(policy: PolicyCandidate) -> dict:
    why = step_policies.recheck(policy)
    if why:
        raise _Skip(why)
    ns, name = policy.target_namespace or "", policy.action_params["name"]
    sts = _require(workloads.get("StatefulSet", ns, name), f"StatefulSet {ns}/{name}")
    meta, status = sts["metadata"], sts.get("status") or {}
    backup = _save_backup(policy.policy_id, sts)
    return {
        "delete": dict(kind="StatefulSet", namespace=ns, name=name, uid=meta["uid"], propagation="Orphan", field="deleted",
                       before={"uid": meta["uid"], "generation": meta.get("generation"), "observed_generation": status.get("observedGeneration")},
                       after="deleted(Orphan — Pod·PVC 유지)"),
        "create": dict(kind="StatefulSet", namespace=ns, name=name, ref=f"{ns}/StatefulSet/{name}/recreate", field="recreated",
                       before={"uid": meta["uid"]}, after={"spec": "지우기 전 그대로", "backup": backup}, body=recreate_body(sts, policy.policy_id)),
        "wait_gone": {"kind": "StatefulSet", "namespace": ns, "name": name, "uid": meta["uid"]},
        "backup": backup,
    }


def wait_gone(ref: dict) -> str:
    kind, ns, name = ref["kind"], ref["namespace"], ref["name"]
    deadline = time.time() + config.ACTION_RECREATE_WAIT_SECONDS
    while True:
        try:
            obj = workloads.get(kind, ns, name)
            if obj is None:
                return ""
            if (obj.get("metadata") or {}).get("uid") != ref["uid"]:
                return f"같은 이름의 다른 {kind} {ns}/{name}이 이미 있다(누가 먼저 만들었다)"
        except client.K8sApiError as exc:
            logger.warning("heal_wait_gone_read_error ref=%s/%s/%s err=%s", kind, ns, name, exc)
        if time.time() >= deadline:
            return f"지운 {kind} {ns}/{name}이 {config.ACTION_RECREATE_WAIT_SECONDS}초 안에 사라지지 않았다(Orphan 정리 중)"
        time.sleep(1)


def prepull_job(policy_id: str, index: int, node: str, images: list[str], source: str) -> dict:
    tag = policy_id.rsplit("-", 1)[-1].lower()
    labels = {"app.kubernetes.io/part-of": "aae", "aae.io/prepull": tag}
    return {"apiVersion": "batch/v1", "kind": "Job",
            "metadata": {"name": f"aae-prepull-{tag}-{index}", "namespace": config.IMAGE_PREPULL_NAMESPACE, "labels": labels,
                         "annotations": {"aae/policy": policy_id, "aae/node": node, "aae/source-pod": source}},
            "spec": {"backoffLimit": 0, "activeDeadlineSeconds": config.ACTION_IMAGE_PREPULL_SECONDS,
                     "ttlSecondsAfterFinished": config.ACTION_IMAGE_PREPULL_TTL_SECONDS,
                     "template": {"metadata": {"labels": labels}, "spec": {
                         "nodeName": node, "restartPolicy": "Never", "automountServiceAccountToken": False, "enableServiceLinks": False,
                         "terminationGracePeriodSeconds": 1,
                         "containers": [{"name": f"pull-{i}", "image": image, "imagePullPolicy": "IfNotPresent", "command": ["sh", "-c", "exit 0"],
                                         "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"cpu": "100m", "memory": "64Mi"}},
                                         "securityContext": {"allowPrivilegeEscalation": False}}
                                        for i, image in enumerate(images)]}}}}


def plan_image_prepull(policy: PolicyCandidate) -> list[dict]:
    params = policy.action_params
    want = params.get("pod") or {}
    ns, name = want.get("namespace", ""), want.get("name", "")
    pod = workloads.get("Pod", ns, name)
    if pod is None or (pod.get("metadata") or {}).get("uid") != want.get("uid"):
        raise _Skip(f"승인한 Pod {ns}/{name}가 없다(지워졌거나 다시 만들어졌다)")
    open_now = {n["node"] for n in step_policies.prepull_nodes(params["images"], (pod.get("spec") or {}).get("nodeName", ""))}
    nodes = [n for n in params.get("nodes") or [] if n in open_now]
    if not nodes:
        raise _Skip("승인한 노드 모두에 그 이미지가 이미 있거나 지금은 받을 수 없다(NotReady·cordon·DiskPressure)")
    out = []
    for i, node in enumerate(nodes):
        body = prepull_job(policy.policy_id, i, node, params["images"], f"{ns}/{name}")
        out.append(dict(kind="Job", namespace=config.IMAGE_PREPULL_NAMESPACE, name=body["metadata"]["name"], field="prepulled",
                        before={"node": node}, after={"images": params["images"]}, body=body))
    return out


def prepulled(target: dict) -> bool:
    for pod in client.list_all(f"/api/v1/namespaces/{target['namespace']}/pods", {"labelSelector": f"job-name={target['name']}"}):
        statuses = (pod.get("status") or {}).get("containerStatuses") or []
        if len(statuses) == len((pod.get("spec") or {}).get("containers") or []) and all(s.get("imageID") for s in statuses):
            return True
    return False


_PLANS = {
    PolicyType.MEMORY_LIMIT_RAISE: _plan_memory_limit,
    PolicyType.REPLICA_SCALE_OUT: _plan_replicas,
    PolicyType.WORKLOAD_ROLLBACK: _plan_rollback,
    PolicyType.ROLLOUT_RESTART: _plan_restart,
    PolicyType.HPA_MAX_RAISE: _plan_hpa,
    PolicyType.QUOTA_RAISE: _plan_quota,
    PolicyType.PVC_EXPAND: _plan_pvc,
    PolicyType.CPU_LIMIT_RAISE: _plan_cpu_limit,
    PolicyType.CRONJOB_FORBID: _plan_cronjob_forbid,
    PolicyType.CRONJOB_RUN_ONCE: _plan_cronjob_run_once,
    PolicyType.JOB_RERUN: _plan_job_rerun,
}


def check(target: dict) -> bool:
    obj = workloads.get(target["kind"], target["namespace"], target["name"])
    field, after = target["field"], target["after"]
    if field == "deleted":
        return obj is None or (obj.get("metadata") or {}).get("uid") != target.get("uid")
    if obj is None:
        return False
    if field == "created":
        return True
    if field == "recreated":
        return (obj.get("metadata") or {}).get("uid") != target["before"]["uid"] and not step_policies.generation_mismatch(obj)
    if field == "prepulled":
        return prepulled(target)
    if field == "spec.template":
        same = workloads.containers(obj["spec"]["template"]) == after["containers"]
        return same and (target["kind"] != "StatefulSet" or rolled_out(obj))
    if field.startswith("containers["):
        resource = field.rsplit(".", 1)[1]
        c = next((c for c in obj["spec"]["template"]["spec"]["containers"] if c.get("name") == target["container"]), {})
        return workloads.same_quantity(resource, (c.get("resources") or {}).get("limits", {}).get(resource), after)
    if field.startswith("spec.template.metadata.annotations["):
        key = field[len("spec.template.metadata.annotations["):-1]
        return (obj["spec"]["template"].get("metadata", {}).get("annotations") or {}).get(key) == after
    if field == "requests":
        current = {c.get("name"): (c.get("resources") or {}).get("requests") or {} for c in obj["spec"]["template"]["spec"]["containers"]}
        return all(workloads.same_quantity(r, current.get(n, {}).get(r), v) for n, rs in after.items() for r, v in rs.items())
    if field == "spec.hard":
        hard = obj["spec"].get("hard") or {}
        return all(workloads.same_quantity(r, hard.get(r), v) for r, v in after.items())
    if field == "spec.resources.requests.storage":
        return workloads.same_quantity("storage", obj["spec"]["resources"]["requests"].get("storage"), after)
    value = obj["spec"].get(field.split(".", 1)[1])
    return value == after


def rolled_out(statefulset: dict) -> bool:
    spec, status = statefulset.get("spec") or {}, statefulset.get("status") or {}
    want = int(spec.get("replicas", 1))
    return (int(status.get("observedGeneration") or 0) >= int((statefulset.get("metadata") or {}).get("generation") or 0)
            and status.get("currentRevision") == status.get("updateRevision")
            and int(status.get("readyReplicas") or 0) == want and int(status.get("updatedReplicas") or 0) == want)
