import json
import logging
import os
import queue
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

from src import config
from src.k8s import client as k8s, workloads
from src.models import utc_now_str
from src.proxy import node_commands, node_exec, node_scale

logger = logging.getLogger("orchestrator-proxy")

PATCH_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "HorizontalPodAutoscaler", "PersistentVolumeClaim",
               "ResourceQuota"}
CREATE_KINDS = {"Job", "StatefulSet", "DaemonSet"}
DELETE_KINDS = {"Job", "StatefulSet", "DaemonSet"}
CSR_SIGNERS = {"kubernetes.io/kube-apiserver-client-kubelet", "kubernetes.io/kubelet-serving"}
NAMESPACED_OPS = {"patch", "evict", "create", "delete"}
DELEGATED = "실행 기관 몫 · 미실행"
MAX_OPERATIONS = 50
_CALLBACK_HOSTS = {"127.0.0.1", "localhost"}
_CALLBACK_RETRY_SECONDS = (1, 3, 9)
_MAX_BODY = 1024 * 1024

_queue: "queue.Queue[dict]" = queue.Queue()
_log_lock = threading.Lock()


def validate(req) -> dict:
    if not isinstance(req, dict):
        raise ValueError("body must be a JSON object")
    for key in ("command", "request_id", "policy_id", "callback_url"):
        if not req.get(key):
            raise ValueError(f"{key} is required")
    if (urlparse(str(req["callback_url"])).hostname or "") not in _CALLBACK_HOSTS:
        raise ValueError("callback_url must be 127.0.0.1")
    ops = req.get("operations")
    if not isinstance(ops, list) or not 1 <= len(ops) <= MAX_OPERATIONS:
        raise ValueError(f"operations must be a list of 1..{MAX_OPERATIONS}")
    for op in ops:
        _validate_op(op)
    return req


def _validate_op(op) -> None:
    if not isinstance(op, dict) or not op.get("ref"):
        raise ValueError("each operation needs ref")
    kind = op.get("op")
    if kind in NAMESPACED_OPS and not op.get("namespace"):
        raise ValueError(f"{kind} needs namespace")
    if kind == "patch":
        if op.get("kind") not in PATCH_KINDS or not op.get("name") or op.get("body") is None:
            raise ValueError(f"patch supports {sorted(PATCH_KINDS)} with name and body")
    elif kind == "evict":
        if not op.get("pod"):
            raise ValueError("evict needs pod")
    elif kind == "create":
        body = op.get("body")
        if op.get("kind") not in CREATE_KINDS or not isinstance(body, dict) or not isinstance(body.get("metadata"), dict):
            raise ValueError(f"create supports {sorted(CREATE_KINDS)} with body.metadata")
        if op["kind"] == "DaemonSet" and op["namespace"] != config.IMAGE_PREPULL_NAMESPACE:
            raise ValueError(f"DaemonSet은 {config.IMAGE_PREPULL_NAMESPACE}에만 만든다")
    elif kind == "delete":
        if op.get("kind") not in DELETE_KINDS or not op.get("name"):
            raise ValueError(f"delete supports {sorted(DELETE_KINDS)} with name")
        if op["kind"] == "DaemonSet" and op["namespace"] != config.IMAGE_PREPULL_NAMESPACE:
            raise ValueError(f"DaemonSet은 {config.IMAGE_PREPULL_NAMESPACE}에서만 지운다")
        if op["kind"] == "StatefulSet" and op.get("propagation") != "Orphan":
            raise ValueError("StatefulSet은 propagation Orphan으로만 지운다(Pod·PVC 유지)")
    elif kind == "approve":
        if not op.get("name") or not node_commands.valid_node(op.get("node")):
            raise ValueError("approve needs CSR name and node")
    elif kind == "node_exec":
        if not node_commands.valid_node(op.get("node")):
            raise ValueError("node_exec needs node")
        node_commands.build(op.get("command_id"), op.get("params"))
    elif kind == "delegate":
        if not op.get("category") or not op.get("step"):
            raise ValueError("delegate needs category and step")
    elif kind == "node_scale":
        if not node_commands.valid_node(op.get("node")) or op.get("direction") not in ("out", "in"):
            raise ValueError("node_scale needs node and direction out|in")
    else:
        raise ValueError("op must be one of patch, evict, create, delete, approve, node_exec, delegate, node_scale")


def execute_op(op: dict, request_id: str = "") -> dict:
    out = {"ref": op["ref"], "op": op["op"], "applied": False}
    if op.get("doc_step"):
        out["doc_step"] = op["doc_step"]
    try:
        if op["op"] == "patch":
            workloads.patch(op["kind"], op["namespace"], op["name"], op["body"], json_patch=bool(op.get("json_patch")))
        elif op["op"] == "evict":
            k8s.evict_pod(op["pod"], op["namespace"], uid=op.get("uid") or None)
        elif op["op"] == "create":
            created = workloads.create(op["kind"], op["namespace"], op["body"])
            out["name"] = (created.get("metadata") or {}).get("name")
        elif op["op"] == "delete":
            workloads.delete(op["kind"], op["namespace"], op["name"], op.get("propagation") or "Background")
        elif op["op"] == "approve":
            k8s.approve_csr(op["name"], f"system:node:{op['node']}", CSR_SIGNERS, op.get("reason") or "AAE 승인 정책")
        elif op["op"] == "node_exec":
            result = node_exec.run(op["node"], op["command_id"], op.get("params"), request_id)
            out.update({k: v for k, v in result.items() if k not in ("node", "command_id")})
            out["applied"] = out["status"] in ("applied", "no_target")
            out["completed_at"] = utc_now_str()
            return out
        elif op["op"] == "node_scale":
            out.update(node_scale.run(op["node"], op["direction"]))
            out["applied"] = out["status"] in ("applied", "no_target")
            return out
        else:
            out.update(status="not_executed", category=op["category"], reason=DELEGATED, completed_at=utc_now_str())
            return out
        out["applied"] = True
        out["status"] = "applied"
    except Exception as exc:
        out["error"] = str(exc)
        out["status"] = "failed"
    out["completed_at"] = utc_now_str()
    return out


def run(req: dict) -> dict:
    started = utc_now_str()
    results = [execute_op(op, req["request_id"]) for op in req["operations"]]
    counts = {s: sum(1 for r in results if r["status"] == s) for s in ("applied", "no_target", "not_executed", "failed")}
    if counts["failed"]:
        status = "failed"
    elif counts["not_executed"] == len(results):
        status = "not_executed"
    else:
        status = "success"
    labels = (("applied", "실행"), ("no_target", "대상 없음"), ("not_executed", "미실행"), ("failed", "실패"))
    detail = f"{counts['applied']}/{len(results)}건 실행" + "".join(
        f", {name} {counts[key]}건" for key, name in labels[1:] if counts[key])
    return {
        "request_id": req["request_id"], "policy_id": req["policy_id"], "command": req["command"],
        "status": status, "started_at": started, "completed_at": utc_now_str(),
        "results": results, "executor": "aae-orchestrator-proxy", "detail": detail,
    }


def callback(url: str, feedback: dict) -> tuple[int | None, str]:
    data = json.dumps(feedback, ensure_ascii=False).encode()
    error = ""
    for delay in (0,) + _CALLBACK_RETRY_SECONDS:
        time.sleep(delay)
        try:
            with urlopen(Request(url, data=data, method="POST", headers={"Content-Type": "application/json"}), timeout=10) as resp:
                return resp.status, ""
        except URLError as exc:
            code = getattr(exc, "code", None)
            error = str(exc)
            if code is not None and code < 500:
                return code, error
    return None, error


def _summary(req: dict) -> dict:
    keep = ("command", "request_id", "policy_id", "episode_id", "target_node", "target_namespace", "requested_at", "approved_by")
    out = {k: req.get(k) for k in keep}
    out["operations"] = [{k: v for k, v in op.items() if k != "body"} for op in req["operations"]]
    return out


def record(entry: dict) -> None:
    with _log_lock:
        os.makedirs(os.path.dirname(config.ORCHESTRATOR_PROXY_LOG_PATH), exist_ok=True)
        with open(config.ORCHESTRATOR_PROXY_LOG_PATH, "a", encoding="utf-8") as fp:
            fp.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")


def recent(limit: int = 50) -> list[dict]:
    try:
        with _log_lock, open(config.ORCHESTRATOR_PROXY_LOG_PATH, encoding="utf-8") as fp:
            lines = fp.readlines()[-max(1, min(limit, 500)):]
    except FileNotFoundError:
        return []
    out = []
    for line in reversed(lines):
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def handle(req: dict) -> dict:
    received = req.pop("_received_at", utc_now_str())
    feedback = run(req)
    code, error = callback(req["callback_url"], feedback)
    entry = {"received_at": received, "request": _summary(req), "feedback": feedback,
             "callback": {"status": code, "error": error, "at": utc_now_str()}}
    record(entry)
    logger.warning("orchestrator_proxy_done request_id=%s command=%s status=%s callback=%s",
                   req["request_id"], req["command"], feedback["status"], code)
    return entry


def worker(stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            req = _queue.get(timeout=1)
        except queue.Empty:
            continue
        try:
            handle(req)
        except Exception as exc:
            logger.error("orchestrator_proxy_error request_id=%s err=%s", req.get("request_id"), exc)


class ProxyHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            return self._json(200, {"status": "ok", "queued": _queue.qsize()})
        if parsed.path == "/actions":
            limit = int((parse_qs(parsed.query).get("limit") or ["50"])[0])
            return self._json(200, {"actions": recent(limit), "queued": _queue.qsize()})
        self._json(404, {"error": "not found"})

    def do_POST(self):
        if urlparse(self.path).path != "/actions":
            return self._json(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= _MAX_BODY:
            return self._json(400, {"error": "body required"})
        try:
            req = validate(json.loads(self.rfile.read(length)))
        except ValueError as exc:
            return self._json(400, {"error": str(exc)})
        req["_received_at"] = utc_now_str()
        _queue.put(req)
        logger.info("orchestrator_proxy_accepted request_id=%s command=%s ops=%d",
                    req["request_id"], req["command"], len(req["operations"]))
        self._json(202, {"accepted": True, "request_id": req["request_id"], "queued": _queue.qsize()})

    def _json(self, code: int, data: dict):
        payload = json.dumps(data, ensure_ascii=False, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        pass


def serve(stop: threading.Event) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((config.ORCHESTRATOR_PROXY_HOST, config.ORCHESTRATOR_PROXY_PORT), ProxyHandler)
    for i in range(config.ORCHESTRATOR_PROXY_WORKERS):
        threading.Thread(target=worker, args=(stop,), daemon=True, name=f"proxy-worker-{i}").start()
    threading.Thread(target=node_exec.sweep, daemon=True, name="node-exec-sweep").start()
    logger.info("orchestrator_proxy_started host=%s port=%d k8s_token=%s", config.ORCHESTRATOR_PROXY_HOST,
                config.ORCHESTRATOR_PROXY_PORT, "present" if config.K8S_TOKEN else "absent")
    return server
