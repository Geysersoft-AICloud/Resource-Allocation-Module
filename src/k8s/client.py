"""K8s API 클라이언트 (urllib만 사용). 노드/Pod 조회, Pod 삭제, cordon/uncordon, CH 메트릭 조회."""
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


def _ssl_ctx() -> ssl.SSLContext:
    # API 서버 자체 서명 인증서. 기본은 검증 끔
    ctx = ssl.create_default_context()
    if not config.K8S_VERIFY_SSL:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _request(method: str, path: str, body: dict | None = None) -> dict:
    """비-2xx는 RuntimeError."""
    url = config.K8S_API_URL.rstrip("/") + path
    data = json.dumps(body).encode() if body else None
    headers = {
        "Authorization": f"Bearer {config.K8S_TOKEN}",
        "Accept": "application/json",
    }
    if data is not None:
        # K8s API는 PATCH에 application/json을 주면 415를 던진다. strategic-merge-patch 필수
        headers["Content-Type"] = (
            "application/strategic-merge-patch+json" if method == "PATCH"
            else "application/json"
        )
    req = Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, context=_ssl_ctx(), timeout=config.K8S_TIMEOUT_SECONDS) as resp:
            return json.loads(resp.read().decode())
    except HTTPError as exc:
        detail = exc.read().decode(errors="replace").strip()
        raise RuntimeError(f"K8s API {exc.code} {method} {path}: {detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"K8s API 연결 실패 {path}: {exc.reason}") from exc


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
    data = _request("GET", "/api/v1/nodes")
    nodes: list[NodeResource] = []
    for item in data.get("items", []):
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
        ))
    logger.info("k8s_list_nodes count=%d", len(nodes))
    return nodes


def get_node(name: str) -> NodeResource | None:
    try:
        data = _request("GET", f"/api/v1/nodes/{name}")
    except RuntimeError as exc:
        if "404" in str(exc):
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
    )


def list_pods(namespace: str = "default", node_name: str | None = None) -> list[PodInfo]:
    path = f"/api/v1/namespaces/{namespace}/pods"
    if node_name:
        path += f"?fieldSelector=spec.nodeName={node_name}"
    data = _request("GET", path)
    pods: list[PodInfo] = []
    for item in data.get("items", []):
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
        pods.append(PodInfo(
            name=meta["name"],
            namespace=meta.get("namespace", namespace),
            node_name=spec.get("nodeName", ""),
            phase=status.get("phase", "Unknown"),
            gpu_requested=gpu_req,
            labels=meta.get("labels", {}),
            created_at=meta.get("creationTimestamp", ""),
        ))
    return pods


def delete_pod(pod_name: str, namespace: str = "default"):
    # RestartPolicy=Always면 컨트롤러가 다시 만든다
    _request("DELETE", f"/api/v1/namespaces/{namespace}/pods/{pod_name}")
    logger.info("k8s_pod_deleted pod=%s namespace=%s", pod_name, namespace)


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
    logger.info("k8s_pod_created name=%s namespace=%s", manifest.get("metadata", {}).get("name"), namespace)
    return result


def get_latest_gpu_utilization(node_id: str, minutes: int = 5) -> float | None:
    """최근 N분 평균 gpu_utilization. 데이터 없으면 None."""
    # node_id는 외부 입력이라 f-string으로 박지 말고 CH 파라미터 바인딩으로 넘긴다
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
