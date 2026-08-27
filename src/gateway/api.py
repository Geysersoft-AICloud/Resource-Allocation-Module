"""
Gateway HTTP API (:18082). 표준 라이브러리 http.server만 사용.

  GET  /policies                     전체 목록 (?status=awaiting_approval)
  GET  /policies/pending             승인 대기 목록
  GET  /policies/<policy_id>
  POST /policies/<policy_id>/approve {"approved_by": "..."}
  POST /policies/<policy_id>/reject  {"reason": "...", "rejected_by": "..."}
  POST /events/anomaly               탐지 모듈 AnomalyContext 수신 → 정책 생성
  GET  /healthz, /readyz, /cluster/nodes

관리자 포탈(나무기술)이 승인/반려를 이 API에 붙인다.
"""
import json
import logging
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from src import config
from src.dpe.event_handler import handle_event
from src.gateway import gateway
from src.heal.flow import run_policy_flow
from src.k8s import client as k8s
from src.models import PolicyStatus

logger = logging.getLogger(__name__)

_POLICY_PATH_RE = re.compile(r"^/policies/(?P<policy_id>[A-Za-z0-9_\-\.]+)$")
_ACTION_PATH_RE = re.compile(r"^/policies/(?P<policy_id>[A-Za-z0-9_\-\.]+)/(?P<action>approve|reject)$")


def _execute_async(policies: list):
    # HEAL 검증이 최대 120s 폴링이라 응답을 막으면 안 됨. 스레드로 뺀다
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

    if policies:
        threading.Thread(target=_run, daemon=True, name="gateway-api-executor").start()


class GatewayApiHandler(BaseHTTPRequestHandler):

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
        if path == "/cluster/nodes":
            self._handle_cluster_nodes()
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

    def _handle_cluster_nodes(self):
        try:
            nodes = k8s.list_nodes()
            self._reply_json(200, {"count": len(nodes), "nodes": [n.to_dict() for n in nodes]})
        except Exception as exc:
            self._reply_json(503, {"error": str(exc)})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")

        body = self._read_json_body()
        if body is None:  # 에러 응답은 이미 나감
            return

        if path == "/events/anomaly":
            self._handle_anomaly_event(body)
            return

        match = _ACTION_PATH_RE.match(path)
        if match:
            policy_id = match.group("policy_id")
            action = match.group("action")
            if action == "approve":
                self._handle_approve(policy_id, body)
            else:
                self._handle_reject(policy_id, body)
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

    def _handle_approve(self, policy_id: str, body: dict):
        approved_by = str(body.get("approved_by", "admin"))
        policy = gateway.approve(policy_id, approved_by)
        if policy is None:
            self._reply_json(409, {"error": "policy not found or not awaiting approval"})
            return
        if config.GATEWAY_EXECUTE_ON_APPROVE:
            _execute_async([policy])
        self._reply_json(200, {
            "approved": True,
            "policy": policy.to_dict(),
            "execution": "started" if config.GATEWAY_EXECUTE_ON_APPROVE else "next_poll_cycle",
        })

    def _handle_reject(self, policy_id: str, body: dict):
        reason = str(body.get("reason", ""))
        rejected_by = str(body.get("rejected_by", "admin"))
        policy = gateway.reject(policy_id, reason, rejected_by)
        if policy is None:
            self._reply_json(404, {"error": "policy not found"})
            return
        self._reply_json(200, {"rejected": True, "policy": policy.to_dict()})

    def _read_json_body(self) -> dict | None:
        """실패하면 에러 응답 보내고 None. 빈 본문은 {}."""
        length = int(self.headers.get("Content-Length", "0"))
        if length > config.GATEWAY_API_MAX_BODY_BYTES:
            self._reply_json(400, {"error": "body too large"})
            return None
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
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


def create_server() -> ThreadingHTTPServer:
    return ThreadingHTTPServer(
        (config.GATEWAY_API_HOST, config.GATEWAY_API_PORT),
        GatewayApiHandler,
    )


def run_server():
    """단독 실행 (blocking)."""
    server = create_server()
    logger.info(
        "gateway_api_started host=%s port=%d execute_on_approve=%s",
        config.GATEWAY_API_HOST, config.GATEWAY_API_PORT, config.GATEWAY_EXECUTE_ON_APPROVE,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def start_in_thread() -> ThreadingHTTPServer:
    """정책 엔진 데몬 안에서 백그라운드로 띄울 때."""
    server = create_server()
    threading.Thread(target=server.serve_forever, daemon=True, name="gateway-api").start()
    logger.info(
        "gateway_api_started_in_thread host=%s port=%d",
        config.GATEWAY_API_HOST, config.GATEWAY_API_PORT,
    )
    return server
