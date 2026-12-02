import math

from src.k8s import client
from src.k8s.state import parse_bytes, parse_cpu_millicores

_PATHS = {
    "Pod": "/api/v1/namespaces/{ns}/pods/{name}",
    "ReplicaSet": "/apis/apps/v1/namespaces/{ns}/replicasets/{name}",
    "Deployment": "/apis/apps/v1/namespaces/{ns}/deployments/{name}",
    "StatefulSet": "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}",
    "DaemonSet": "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}",
    "Job": "/apis/batch/v1/namespaces/{ns}/jobs/{name}",
    "CronJob": "/apis/batch/v1/namespaces/{ns}/cronjobs/{name}",
    "Node": "/api/v1/nodes/{name}",
    "ConfigMap": "/api/v1/namespaces/{ns}/configmaps/{name}",
    "HorizontalPodAutoscaler": "/apis/autoscaling/v2/namespaces/{ns}/horizontalpodautoscalers/{name}",
    "ResourceQuota": "/api/v1/namespaces/{ns}/resourcequotas/{name}",
    "PersistentVolumeClaim": "/api/v1/namespaces/{ns}/persistentvolumeclaims/{name}",
    "StorageClass": "/apis/storage.k8s.io/v1/storageclasses/{name}",
}
JSON_PATCH = "application/json-patch+json"


def get(kind: str, namespace: str, name: str) -> dict | None:
    try:
        return client._request("GET", _PATHS[kind].format(ns=namespace, name=name))
    except client.K8sApiError as exc:
        if exc.status == 404:
            return None
        raise


def patch(kind: str, namespace: str, name: str, body, json_patch: bool = False) -> dict:
    return client._request("PATCH", _PATHS[kind].format(ns=namespace, name=name), body,
                           content_type=JSON_PATCH if json_patch else None)


def create(kind: str, namespace: str, body: dict) -> dict:
    return client._request("POST", _PATHS[kind].format(ns=namespace, name="").rstrip("/"), body)


def delete(kind: str, namespace: str, name: str, propagation: str = "Background") -> dict:
    body = {"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": propagation}
    return client._request("DELETE", _PATHS[kind].format(ns=namespace, name=name), body)


def _controller(obj: dict) -> dict:
    owners = (obj.get("metadata") or {}).get("ownerReferences") or []
    return next((o for o in owners if o.get("controller")), owners[0] if owners else {})


def job_finished(job: dict) -> str:
    for c in (job.get("status") or {}).get("conditions") or []:
        if c.get("type") in ("Complete", "Failed") and c.get("status") == "True":
            return c["type"]
    return ""


def cleanable_jobs(namespace: str) -> list[dict]:
    out = []
    for j in client.list_all(f"/apis/batch/v1/namespaces/{namespace}/jobs"):
        meta = j.get("metadata") or {}
        if meta.get("deletionTimestamp") or _controller(j).get("kind") == "CronJob":
            continue
        if job_finished(j) == "Complete":
            out.append({"name": meta.get("name", ""), "uid": meta.get("uid", ""), "status": "Complete"})
    return sorted(out, key=lambda t: t["name"])


def owner_workload(namespace: str, pod_name: str) -> tuple[str, str, str] | None:
    pod = get("Pod", namespace, pod_name)
    if pod is None:
        return None
    owner = _controller(pod)
    if owner.get("kind") == "StatefulSet":
        return "StatefulSet", owner["name"], ""
    if owner.get("kind") == "ReplicaSet":
        rs = get("ReplicaSet", namespace, owner["name"]) or {}
        dep = _controller(rs)
        if dep.get("kind") == "Deployment":
            return "Deployment", dep["name"], owner["name"]
    return None


def _owned_by(obj: dict, uid: str) -> bool:
    return any(o.get("uid") == uid for o in (obj.get("metadata") or {}).get("ownerReferences") or [])


def deployment_revisions(namespace: str, deployment: dict) -> list[dict]:
    uid = deployment["metadata"]["uid"]
    rss = [r for r in client.list_all(f"/apis/apps/v1/namespaces/{namespace}/replicasets") if _owned_by(r, uid)]
    return sorted(rss, key=lambda r: int(((r["metadata"].get("annotations") or {})
                                          .get("deployment.kubernetes.io/revision")) or 0))


def statefulset_revisions(namespace: str, statefulset: dict) -> list[dict]:
    uid = statefulset["metadata"]["uid"]
    crs = [c for c in client.list_all(f"/apis/apps/v1/namespaces/{namespace}/controllerrevisions") if _owned_by(c, uid)]
    return sorted(crs, key=lambda c: int(c.get("revision") or 0))


def images(template: dict) -> list[list[str]]:
    return [[c.get("name", ""), c.get("image", "")] for c in (template.get("spec") or {}).get("containers") or []]


def containers(template: dict) -> list[list]:
    return [[c.get("name", ""), c.get("image", ""), c.get("command"), c.get("args")]
            for c in (template.get("spec") or {}).get("containers") or []]


def scale_quantity(resource: str, value: str, factor: float) -> str:
    if resource.endswith("cpu"):
        return f"{_ceil(parse_cpu_millicores(value) * factor)}m"
    if resource.endswith("memory") or "storage" in resource:
        return f"{_ceil(parse_bytes(value) * factor / 2 ** 20)}Mi"
    return str(_ceil(float(value) * factor))


def requests_changes(obj: dict, mode: str, resources=("cpu", "memory"), factor: float = 1.0) -> dict:
    out = {}
    for c in (((obj.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []:
        res = c.get("resources") or {}
        req, lim = res.get("requests") or {}, res.get("limits") or {}
        before, after = {}, {}
        for r in resources:
            cur = req.get(r)
            if cur is None:
                continue
            if mode == "to_limits":
                new = lim.get(r)
                if new is None or _qty(r, new) == _qty(r, cur):
                    continue
            else:
                new = scale_quantity(r, cur, factor)
                if _qty(r, new) >= _qty(r, cur):
                    continue
            before[r], after[r] = cur, new
        if after:
            out[c.get("name", "")] = {"before": before, "after": after}
    return out


def _qty(resource: str, value) -> float:
    if resource.endswith("cpu"):
        return parse_cpu_millicores(value)
    if resource.endswith("memory") or "storage" in resource:
        return parse_bytes(value)
    return float(value)


def same_quantity(resource: str, a, b) -> bool:
    if a is None or b is None:
        return a == b
    if resource.endswith("cpu"):
        return parse_cpu_millicores(a) == parse_cpu_millicores(b)
    if resource.endswith("memory") or "storage" in resource:
        return parse_bytes(a) == parse_bytes(b)
    return float(a) == float(b)


def _ceil(x: float) -> int:
    return math.ceil(round(x, 6))
