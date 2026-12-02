import hmac
import json
import logging
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from src import config
from src.dpe import state_evaluator
from src.dpe.event_handler import handle_event
from src.gateway import gateway
from src.gateway.gateway import InvalidTransition
from src.heal import orchestrated
from src.heal.executor import rollback_policy
from src.heal.flow import complete_orchestrated, run_policy_flow
from src.integration import labels, notifier
from src.k8s import client as k8s, virtual_state
from src.models import HealStatus, PolicyStatus

logger = logging.getLogger(__name__)

_POLICY_PATH_RE = re.compile(r"^/policies/(?P<policy_id>[A-Za-z0-9_\-\.]+)$")
_ACTION_PATH_RE = re.compile(
    r"^/policies/(?P<policy_id>[A-Za-z0-9_\-\.]+)/(?P<action>approve|reject|hold|rollback)$"
)

_HOLD_MAX_SECONDS = 86400

_executor_threads: list[threading.Thread] = []
_executor_lock = threading.Lock()


def _execute_async(policies: list):
    def _run():
        for policy in policies:
            try:
                result = run_policy_flow(policy)
                logger.info(
                    "api_policy_flow_done policy_id=%s status=%s",
                    policy.policy_id, result.status.value,
                )
            except Exception as exc:
                logger.error("api_policy_flow_error policy_id=%s err=%s", policy.policy_id, exc)

    if not policies:
        return
    thread = threading.Thread(target=_run, daemon=True, name="gateway-api-executor")
    with _executor_lock:
        _executor_threads[:] = [t for t in _executor_threads if t.is_alive()]
        _executor_threads.append(thread)
    thread.start()


def wait_for_executors(timeout: float) -> int:
    deadline = time.time() + max(0.0, timeout)
    with _executor_lock:
        threads = [t for t in _executor_threads if t.is_alive()]
    for t in threads:
        remaining = deadline - time.time()
        if remaining <= 0:
            break
        t.join(remaining)
    return sum(1 for t in threads if t.is_alive())


def _token_ok(headers) -> bool:
    if not config.GATEWAY_API_TOKEN:
        return True
    supplied = ""
    auth = headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        supplied = auth[7:].strip()
    if not supplied:
        supplied = headers.get("X-AAE-Token", "").strip()
    if not supplied:
        return False
    return hmac.compare_digest(supplied.encode("utf-8"), config.GATEWAY_API_TOKEN.encode("utf-8"))


class GatewayApiHandler(BaseHTTPRequestHandler):
    timeout = 10

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/healthz":
            self._reply_text(200, "ok")
            return
        if path == "/readyz":
            if k8s.ping():
                self._reply_text(200, "ready")
            else:
                self._reply_text(503, "k8s api unavailable")
            return
        if path == "/policies":
            self._handle_list_policies(parsed.query)
            return
        if path == "/policies/pending":
            pending = gateway.get_pending_approvals()
            self._reply_json(200, {"count": len(pending), "policies": [p.to_dict() for p in pending]})
            return
        if path in {"/audit", "/labels"}:
            try:
                limit = int((parse_qs(parsed.query).get("limit") or ["100"])[0])
            except ValueError:
                self._reply_json(400, {"error": "invalid limit"})
                return
            if path == "/audit":
                records = gateway.read_audit_log(limit)
                self._reply_json(200, {"count": len(records), "records": records})
            else:
                records = labels.read_labels(limit)
                self._reply_json(200, {"count": len(records), "labels": records})
            return
        if path == "/cluster/nodes":
            self._handle_cluster_nodes()
            return
        if path == "/cluster/state":
            self._reply_json(200, state_evaluator.last_state_summary())
            return
        if path == "/notifications":
            self._handle_notifications(parsed.query)
            return
        if path == "/virtual-state":
            self._reply_json(200, {"scenarios": virtual_state.SCENARIOS, "active": virtual_state.active()})
            return

        match = _POLICY_PATH_RE.match(path)
        if match:
            policy = gateway.get(match.group("policy_id"))
            if policy is None:
                self._reply_json(404, {"error": "policy not found"})
            else:
                self._reply_json(200, policy.to_dict())
            return

        self._reply_json(404, {"error": "not found"})

    def _handle_list_policies(self, query: str):
        params = parse_qs(query)
        status_param = (params.get("status") or [None])[0]
        status = None
        if status_param:
            try:
                status = PolicyStatus(status_param)
            except ValueError:
                self._reply_json(400, {"error": f"invalid status: {status_param}"})
                return
        policies = gateway.list_all(status)
        self._reply_json(200, {"count": len(policies), "policies": [p.to_dict() for p in policies]})

    def _handle_notifications(self, query: str):
        params = parse_qs(query)
        try:
            limit = min(max(int((params.get("limit") or ["100"])[0]), 1), 1000)
        except ValueError:
            self._reply_json(400, {"error": "invalid limit"})
            return
        level = (params.get("level") or [None])[0]
        records = notifier.read_outbox(limit, level)
        self._reply_json(200, {
            "count": len(records),
            "send_enabled": config.NOTIFY_SEND_ENABLED,
            "channels_configured": notifier.configured_channels(),
            "notifications": records,
        })

    def _handle_cluster_nodes(self):
        try:
            nodes = k8s.list_nodes()
            self._reply_json(200, {"count": len(nodes), "nodes": [n.to_dict() for n in nodes]})
        except Exception as exc:
            self._reply_json(503, {"error": str(exc)})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")

        if not _token_ok(self.headers):
            logger.warning("api_unauthorized path=%s from=%s", path, self.client_address[0])
            self._reply_json(401, {"error": "unauthorized"})
            return

        body = self._read_json_body()
        if body is None:
            return

        if path == "/events/anomaly":
            self._handle_anomaly_event(body)
            return
        if path == "/feedback/orchestrator":
            self._handle_orchestrator_feedback(body)
            return
        if path == "/virtual-state":
            try:
                self._reply_json(201, virtual_state.inject(body.get("scenario", ""), body.get("minutes")))
            except (TypeError, ValueError) as exc:
                self._reply_json(400, {"error": str(exc)})
            return
        if path == "/virtual-state/clear":
            self._reply_json(200, {"cleared": virtual_state.clear(str(body.get("id") or ""))})
            return

        match = _ACTION_PATH_RE.match(path)
        if match:
            handler = {
                "approve": self._handle_approve,
                "reject": self._handle_reject,
                "hold": self._handle_hold,
                "rollback": self._handle_rollback,
            }[match.group("action")]
            handler(match.group("policy_id"), body)
            return

        self._reply_json(404, {"error": "not found"})

    def _handle_anomaly_event(self, body: dict):
        try:
            submitted = handle_event(body)
        except ValueError as exc:
            self._reply_json(400, {"error": str(exc)})
            return
        except Exception as exc:
            logger.error("api_event_handle_error err=%s", exc)
            self._reply_json(500, {"error": "internal error"})
            return

        auto_approved = [p for p in submitted if p.status == PolicyStatus.AUTO_APPROVED]
        if config.GATEWAY_EXECUTE_ON_APPROVE:
            _execute_async(auto_approved)

        self._reply_json(202, {
            "accepted": True,
            "submitted_count": len(submitted),
            "policies": [
                {
                    "policy_id": p.policy_id,
                    "policy_type": p.policy_type.value,
                    "risk_level": p.risk_level.value,
                    "status": p.status.value,
                }
                for p in submitted
            ],
        })

    def _actor(self, body: dict, key: str) -> str | None:
        value = str(body.get(key, "") or "").strip()
        if not value:
            self._reply_json(400, {"error": f"{key} is required"})
            return None
        return value[:120]

    def _label(self, body: dict) -> str | None | bool:
        label = body.get("label")
        if label in (None, ""):
            return None
        label = str(label)
        if label not in labels.LABELS:
            self._reply_json(400, {"error": f"label must be one of {', '.join(labels.LABELS)}"})
            return False
        return label

    def _decide(self, action, policy_id: str, *args, **kwargs):
        try:
            policy = action(policy_id, *args, **kwargs)
        except InvalidTransition as exc:
            self._reply_json(409, {"error": str(exc)})
            return None
        if policy is None:
            self._reply_json(404, {"error": "policy not found"})
        return policy

    def _handle_approve(self, policy_id: str, body: dict):
        approved_by = self._actor(body, "approved_by")
        label = self._label(body) if approved_by else None
        if approved_by is None or label is False:
            return
        policy = self._decide(gateway.approve, policy_id, approved_by, label=label)
        if policy is None:
            return
        if config.GATEWAY_EXECUTE_ON_APPROVE:
            _execute_async([policy])
        self._reply_json(200, {
            "approved": True,
            "policy": policy.to_dict(),
            "execution": "started" if config.GATEWAY_EXECUTE_ON_APPROVE else "next_poll_cycle",
        })

    def _handle_reject(self, policy_id: str, body: dict):
        rejected_by = self._actor(body, "rejected_by")
        label = self._label(body) if rejected_by else None
        if rejected_by is None or label is False:
            return
        reason = str(body.get("reason", ""))
        policy = self._decide(gateway.reject, policy_id, reason, rejected_by, label=label)
        if policy is not None:
            self._reply_json(200, {"rejected": True, "policy": policy.to_dict()})

    def _handle_hold(self, policy_id: str, body: dict):
        held_by = self._actor(body, "held_by")
        label = self._label(body) if held_by else None
        if held_by is None or label is False:
            return
        try:
            extend = int(body.get("extend_seconds", config.GATEWAY_APPROVAL_TIMEOUT_SECONDS))
        except (TypeError, ValueError):
            self._reply_json(400, {"error": "extend_seconds must be an integer"})
            return
        if extend <= 0 or extend > _HOLD_MAX_SECONDS:
            self._reply_json(400, {"error": f"extend_seconds must be 1..{_HOLD_MAX_SECONDS}"})
            return
        note = str(body.get("note", ""))
        policy = self._decide(gateway.hold, policy_id, extend, held_by, note, label=label)
        if policy is not None:
            self._reply_json(200, {"held": True, "policy": policy.to_dict()})

    def _handle_rollback(self, policy_id: str, body: dict):
        requested_by = self._actor(body, "requested_by")
        if requested_by is None:
            return
        claimed = self._decide(gateway.begin_rollback, policy_id, requested_by)
        if claimed is None:
            return
        policy, previous = claimed
        result = rollback_policy(policy, requested_by, previous)
        if result.status != HealStatus.ROLLED_BACK:
            self._reply_json(502, {"error": result.error or "rollback failed", "result": result.to_dict()})
            return
        self._reply_json(200, {"rolled_back": True, "policy": policy.to_dict(), "result": result.to_dict()})

    def _handle_orchestrator_feedback(self, body: dict):
        policy_id = str(body.get("policy_id", "") or "")
        status = str(body.get("status", "") or "").lower()
        if not policy_id or status not in {"success", "failed", "not_executed"}:
            self._reply_json(400, {"error": "policy_id and status (success|failed|not_executed) are required"})
            return
        policy = gateway.get(policy_id)
        if policy is not None and policy.policy_type in orchestrated.TYPES:
            self._handle_orchestrated_completion(policy, body)
            return
        detail = body.get("detail", {})
        summary = json.dumps(detail, ensure_ascii=False)[:300] if detail else ""
        policy = self._decide(gateway.apply_feedback, policy_id, status == "success", summary)
        if policy is None:
            return
        logger.info(
            "api_orchestrator_feedback policy_id=%s request_id=%s status=%s",
            policy_id, body.get("request_id", ""), status,
        )
        self._reply_json(200, {"accepted": True, "policy": policy.to_dict()})

    def _handle_orchestrated_completion(self, policy, body: dict):
        request_id = str(body.get("request_id", "") or "")
        if not request_id:
            self._reply_json(400, {"error": "request_id is required"})
            return
        if policy.status not in (PolicyStatus.EXECUTING, PolicyStatus.EXECUTED) \
                or (policy.execution or {}).get("request_id") != request_id:
            self._reply_json(409, {"error": "no pending request", "policy_status": policy.status.value})
            return

        def _run():
            try:
                complete_orchestrated(policy.policy_id, body)
            except Exception as exc:
                logger.error("api_orchestrator_completion_error policy_id=%s err=%s", policy.policy_id, exc)

        thread = threading.Thread(target=_run, daemon=True, name=f"complete-{policy.policy_id}")
        thread.start()
        _executor_threads.append(thread)
        logger.info("api_orchestrator_completion policy_id=%s request_id=%s status=%s",
                    policy.policy_id, request_id, body.get("status"))
        self._reply_json(202, {"accepted": True, "policy_id": policy.policy_id, "verifying": True})

    def _read_json_body(self) -> dict | None:
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            self._reply_json(411, {"error": "content-length required"})
            return None
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            self._reply_json(400, {"error": "invalid content-length"})
            return None
        if length > config.GATEWAY_API_MAX_BODY_BYTES:
            self._reply_json(400, {"error": "body too large"})
            return None
        if length <= 0:
            return {}
        try:
            raw = self.rfile.read(length)
        except OSError:
            self._reply_json(408, {"error": "request body timeout"})
            return None
        try:
            data = json.loads(raw)
        except ValueError:
            self._reply_json(400, {"error": "invalid json"})
            return None
        if not isinstance(data, dict):
            self._reply_json(400, {"error": "body must be a JSON object"})
            return None
        return data

    def _reply_json(self, status: int, payload: dict):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _reply_text(self, status: int, message: str):
        data = (message + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        logger.debug("http " + fmt, *args)


def create_server(host: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(
        (host if host is not None else config.GATEWAY_API_HOST,
         port if port is not None else config.GATEWAY_API_PORT),
        GatewayApiHandler,
    )


def run_server():
    server = create_server()
    logger.info(
        "gateway_api_started host=%s port=%d execute_on_approve=%s auth=%s",
        config.GATEWAY_API_HOST, config.GATEWAY_API_PORT, config.GATEWAY_EXECUTE_ON_APPROVE,
        "on" if config.GATEWAY_API_TOKEN else "off",
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def start_in_thread() -> ThreadingHTTPServer:
    server = create_server()
    threading.Thread(target=server.serve_forever, daemon=True, name="gateway-api").start()
    logger.info(
        "gateway_api_started_in_thread host=%s port=%d auth=%s",
        config.GATEWAY_API_HOST, config.GATEWAY_API_PORT,
        "on" if config.GATEWAY_API_TOKEN else "off",
    )
    return server
