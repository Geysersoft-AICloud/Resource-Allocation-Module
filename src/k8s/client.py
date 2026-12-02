import json
import logging
import ssl
import urllib.request
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request

from src import config
from src.models import NodeResource, PodInfo

logger = logging.getLogger(__name__)

SCALE_STATE_ANNOTATION = "aae.io/scale-state"
POWERED_OFF_STATES = frozenset({"stopped", "stopping", "starting"})


class K8sApiError(RuntimeError):

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def _ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not config.K8S_VERIFY_SSL:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _request(method: str, path: str, body: dict | list | None = None, content_type: str | None = None) -> dict:
    url = config.K8S_API_URL.rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    headers = {
        "Authorization": f"Bearer {config.K8S_TOKEN}",
        "Accept": "application/json",
    }
    if data is not None:
        headers["Content-Type"] = content_type or (
            "application/strategic-merge-patch+json" if method == "PATCH"
            else "application/json"
        )
    req = Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, context=_ssl_ctx(), timeout=config.K8S_TIMEOUT_SECONDS) as resp:
            raw = resp.read()
            return json.loads(raw.decode()) if raw else {}
    except HTTPError as exc:
        detail = exc.read().decode(errors="replace").strip()
        raise K8sApiError(f"K8s API {exc.code} {method} {path}: {detail[:300]}", status=exc.code) from exc
    except URLError as exc:
        raise K8sApiError(f"K8s API 연결 실패 {path}: {exc.reason}") from exc
    except OSError as exc:
        raise K8sApiError(f"K8s API 연결 실패 {path}: {exc}") from exc


def get_text(path: str) -> str:
    url = config.K8S_API_URL.rstrip("/") + path
    req = Request(url, method="GET", headers={"Authorization": f"Bearer {config.K8S_TOKEN}", "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, context=_ssl_ctx(), timeout=config.K8S_TIMEOUT_SECONDS) as resp:
            return resp.read().decode(errors="replace")
    except HTTPError as exc:
        detail = exc.read().decode(errors="replace").strip()
        raise K8sApiError(f"K8s API {exc.code} GET {path}: {detail[:300]}", status=exc.code) from exc
    except (URLError, OSError) as exc:
        raise K8sApiError(f"K8s API 연결 실패 {path}: {exc}") from exc


def list_all(path: str, params: dict | None = None) -> list[dict]:
    items: list[dict] = []
    token: str | None = None
    while True:
        query = dict(params or {})
        query["limit"] = str(config.K8S_LIST_LIMIT)
        if token:
            query["continue"] = token
        data = _request("GET", path + "?" + urlencode(query))
        items.extend(data.get("items", []) or [])
        token = (data.get("metadata") or {}).get("continue") or None
        if not token:
            return items


def ping() -> bool:
    try:
        url = config.K8S_API_URL.rstrip("/") + "/livez"
        req = Request(url, headers={"Authorization": f"Bearer {config.K8S_TOKEN}"})
        with urllib.request.urlopen(req, context=_ssl_ctx(), timeout=5) as resp:
            return resp.status == 200
    except Exception as exc:
        logger.warning("k8s_ping_failed: %s", exc)
        return False


def list_nodes() -> list[NodeResource]:
    nodes: list[NodeResource] = []
    for item in list_all("/api/v1/nodes"):
        meta = item["metadata"]
        alloc = item["status"].get("allocatable", {})
        conditions = item["status"].get("conditions", [])
        ready = any(c["type"] == "Ready" and c["status"] == "True" for c in conditions)
        gpu_str = alloc.get("nvidia.com/gpu", "0")
        try:
            gpu_count = int(gpu_str)
        except ValueError:
            gpu_count = 0
        nodes.append(NodeResource(
            name=meta["name"],
            ready=ready,
            cpu_allocatable=alloc.get("cpu", "0"),
            memory_allocatable=alloc.get("memory", "0"),
            gpu_allocatable=gpu_count,
            unschedulable=bool(item.get("spec", {}).get("unschedulable", False)),
            scale_state=(meta.get("annotations") or {}).get(SCALE_STATE_ANNOTATION, ""),
        ))
    logger.info("k8s_list_nodes count=%d", len(nodes))
    return nodes


def get_node(name: str) -> NodeResource | None:
    try:
        data = _request("GET", f"/api/v1/nodes/{name}")
    except K8sApiError as exc:
        if exc.status == 404:
            return None
        raise
    alloc = data["status"].get("allocatable", {})
    conditions = data["status"].get("conditions", [])
    ready = any(c["type"] == "Ready" and c["status"] == "True" for c in conditions)
    try:
        gpu_count = int(alloc.get("nvidia.com/gpu", "0"))
    except ValueError:
        gpu_count = 0
    return NodeResource(
        name=data["metadata"]["name"],
        ready=ready,
        cpu_allocatable=alloc.get("cpu", "0"),
        memory_allocatable=alloc.get("memory", "0"),
        gpu_allocatable=gpu_count,
        unschedulable=bool(data.get("spec", {}).get("unschedulable", False)),
        scale_state=(data["metadata"].get("annotations") or {}).get(SCALE_STATE_ANNOTATION, ""),
    )


def _to_pod_info(item: dict, default_namespace: str) -> PodInfo:
    meta = item["metadata"]
    spec = item.get("spec", {})
    status = item.get("status", {})

    gpu_req = 0
    for container in spec.get("containers", []):
        limits = container.get("resources", {}).get("limits", {})
        try:
            gpu_req += int(limits.get("nvidia.com/gpu", 0))
        except (ValueError, TypeError):
            pass

    owners = meta.get("ownerReferences", []) or []
    owner = next((o for o in owners if o.get("controller")), owners[0] if owners else {})

    ready = any(
        c.get("type") == "Ready" and c.get("status") == "True"
        for c in status.get("conditions", []) or []
    )

    return PodInfo(
        name=meta["name"],
        namespace=meta.get("namespace", default_namespace),
        node_name=spec.get("nodeName", ""),
        phase=status.get("phase", "Unknown"),
        gpu_requested=gpu_req,
        labels=meta.get("labels", {}),
        created_at=meta.get("creationTimestamp", ""),
        uid=meta.get("uid", ""),
        owner_kind=owner.get("kind", ""),
        owner_name=owner.get("name", ""),
        ready=ready,
        deleting=bool(meta.get("deletionTimestamp")),
    )


def list_pods(namespace: str | None = "default", node_name: str | None = None,
              label_selector: str | None = None) -> list[PodInfo]:
    path = "/api/v1/pods" if namespace is None else f"/api/v1/namespaces/{namespace}/pods"
    params = {}
    if node_name:
        params["fieldSelector"] = f"spec.nodeName={node_name}"
    if label_selector:
        params["labelSelector"] = label_selector
    return [_to_pod_info(item, namespace or "default") for item in list_all(path, params)]


def get_pod(pod_name: str, namespace: str = "default") -> PodInfo | None:
    try:
        data = _request("GET", f"/api/v1/namespaces/{namespace}/pods/{pod_name}")
    except K8sApiError as exc:
        if exc.status == 404:
            return None
        raise
    return _to_pod_info(data, namespace)


def delete_pod(pod_name: str, namespace: str = "default", uid: str | None = None,
               grace_period_seconds: int | None = None):
    body = None
    if uid or grace_period_seconds is not None:
        body = {"apiVersion": "v1", "kind": "DeleteOptions"}
        if uid:
            body["preconditions"] = {"uid": uid}
        if grace_period_seconds is not None:
            body["gracePeriodSeconds"] = grace_period_seconds
    _request("DELETE", f"/api/v1/namespaces/{namespace}/pods/{pod_name}", body)
    logger.info("k8s_pod_deleted pod=%s namespace=%s uid=%s", pod_name, namespace, uid or "-")


def evict_pod(pod_name: str, namespace: str, uid: str | None = None):
    body = {"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": pod_name, "namespace": namespace}}
    if uid:
        body["deleteOptions"] = {"preconditions": {"uid": uid}}
    _request("POST", f"/api/v1/namespaces/{namespace}/pods/{pod_name}/eviction", body)
    logger.info("k8s_pod_evicted pod=%s namespace=%s uid=%s", pod_name, namespace, uid or "-")


def cordon_node(node_name: str):
    patch = {"spec": {"unschedulable": True}}
    _request("PATCH", f"/api/v1/nodes/{node_name}", patch)
    logger.warning("k8s_node_cordoned node=%s", node_name)


def uncordon_node(node_name: str):
    patch = {"spec": {"unschedulable": False}}
    _request("PATCH", f"/api/v1/nodes/{node_name}", patch)
    logger.info("k8s_node_uncordoned node=%s", node_name)


def create_pod(manifest: dict, namespace: str = "default") -> dict:
    result = _request("POST", f"/api/v1/namespaces/{namespace}/pods", manifest)
    logger.info("k8s_pod_created name=%s namespace=%s", (result.get("metadata") or {}).get("name"), namespace)
    return result


def pod_log(pod_name: str, namespace: str, limit_bytes: int) -> str:
    query = urlencode({"limitBytes": str(limit_bytes), "tailLines": "2000"})
    return get_text(f"/api/v1/namespaces/{namespace}/pods/{pod_name}/log?{query}")


def approve_csr(name: str, username: str, signers: set[str], reason: str) -> dict:
    path = f"/apis/certificates.k8s.io/v1/certificatesigningrequests/{name}"
    csr = _request("GET", path)
    spec, status = csr.get("spec") or {}, csr.get("status") or {}
    if spec.get("username") != username:
        raise ValueError(f"CSR {name} 요청자 {spec.get('username')!r} ≠ {username!r}")
    if spec.get("signerName") not in signers:
        raise ValueError(f"CSR {name} signer {spec.get('signerName')!r} 는 승인 대상이 아님")
    if status.get("conditions"):
        raise ValueError(f"CSR {name} 은 이미 결정됨: {[c.get('type') for c in status['conditions']]}")
    csr.setdefault("status", {})["conditions"] = [{
        "type": "Approved", "status": "True", "reason": "AAEApproved", "message": reason}]
    result = _request("PUT", path + "/approval", csr)
    logger.warning("k8s_csr_approved name=%s username=%s", name, username)
    return result


def get_latest_gpu_utilization(node_id: str, minutes: int = 5) -> float | None:
    query = (
        f"SELECT avg(value) FROM {config.CLICKHOUSE_GPU_TABLE} "
        "WHERE node_id = {node:String} AND metric_name = 'gpu_utilization' "
        "AND event_time >= now() - INTERVAL {minutes:UInt32} MINUTE"
    )
    sep = "&" if "?" in config.CLICKHOUSE_HTTP_URL else "?"
    url = config.CLICKHOUSE_HTTP_URL + sep + urlencode({
        "query": query,
        "param_node": node_id,
        "param_minutes": str(int(minutes)),
    })
    try:
        req = Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            result = resp.read().decode().strip()
            if result and result != "\\N" and result.lower() != "nan":
                return float(result)
    except Exception as exc:
        logger.warning("ch_gpu_util_query_failed node=%s reason=%s", node_id, exc)
    return None
