import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from src import config as _config
from src.dpe import active_anomalies as aa
from src.gateway import api as gateway_api
from src.gateway import gateway
from src.heal import reasons
from src.models import PolicyCandidate, PolicyStatus, PolicyType, RiskLevel


def _event(anomaly_id="RULE-GPU-XID-FATAL-a1b2c3d4", episode_id="ep-api-1", rule_id="RULE-GPU-XID-FATAL"):
    return {
        "anomaly_id": anomaly_id, "anomaly_type": "RULE-GPU-XID-FATAL", "severity": "critical",
        "node_id": "gpu-worker-01", "rule_id": rule_id, "description": "치명 Xid 79",
        "evidence": {}, "status": "firing", "episode_id": episode_id,
    }


class _Client:
    def __init__(self, base):
        self.base = base

    def call(self, method, path, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        hdrs = {"Content-Type": "application/json"}
        hdrs.update(headers or {})
        return self.raw(method, path, data, hdrs)

    def raw(self, method, path, data, headers):
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read().decode()
                return resp.status, (json.loads(raw) if raw.startswith("{") else raw)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode()
            return exc.code, (json.loads(raw) if raw.startswith("{") else raw)


class TestGatewayApi(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._patch = patch.object(_config, "GATEWAY_EXECUTE_ON_APPROVE", False)
        cls._patch.start()
        cls._server = gateway_api.create_server(host="127.0.0.1", port=0)
        threading.Thread(target=cls._server.serve_forever, daemon=True).start()
        cls.client = _Client(f"http://127.0.0.1:{cls._server.server_address[1]}")

    @classmethod
    def tearDownClass(cls):
        cls._server.shutdown()
        cls._server.server_close()
        cls._patch.stop()

    def setUp(self):
        gateway.clear_store()
        aa.clear()

    def _store(self, pid, ptype, status, node="gpu-worker-01", reason=None):
        p = PolicyCandidate(policy_id=pid, policy_type=ptype, risk_level=RiskLevel.MEDIUM,
                            trigger_rule="RULE-TEST", description="t", target_node=node)
        p.status = status
        p.status_reason = reason
        with gateway._store_lock:
            gateway._store[pid] = p
        return p

    def _pending_cordon(self):
        self.client.call("POST", "/events/anomaly", _event())
        pending = self.client.call("GET", "/policies/pending")[1]["policies"]
        return next(p["policy_id"] for p in pending if p["policy_type"] == "node_cordon")

    def test_anomaly_event_creates_policies(self):
        code, body = self.client.call("POST", "/events/anomaly", _event())
        self.assertEqual(code, 202)
        types = {p["policy_type"]: p["status"] for p in body["policies"]}
        self.assertEqual(types, {"node_cordon": "awaiting_approval", "monitor_only": "auto_approved",
                                 "node_drain": "awaiting_approval"})
        pending = self.client.call("GET", "/policies/pending")[1]
        self.assertEqual(sorted(p["policy_type"] for p in pending["policies"]), ["node_cordon", "node_drain"])

    def test_approve_reject_hold_transitions(self):
        pid = self._pending_cordon()
        self.assertEqual(self.client.call("POST", f"/policies/{pid}/approve", {})[0], 400)

        code, body = self.client.call("POST", f"/policies/{pid}/hold",
                                      {"held_by": "ops", "extend_seconds": 600, "note": "wait"})
        self.assertEqual(code, 200)
        self.assertTrue(body["held"])
        self.assertEqual(body["policy"]["status"], "awaiting_approval")

        code, body = self.client.call("POST", f"/policies/{pid}/approve", {"approved_by": "admin-1"})
        self.assertEqual(code, 200)
        self.assertEqual(body["policy"]["status"], "approved")
        self.assertEqual(body["execution"], "next_poll_cycle")

        self.assertEqual(self.client.call("POST", f"/policies/{pid}/approve", {"approved_by": "admin-2"})[0], 409)
        self.assertEqual(self.client.call("POST", f"/policies/{pid}/reject", {"rejected_by": "x"})[0], 409)
        self.assertEqual(self.client.call("POST", f"/policies/{pid}/hold", {"held_by": "x"})[0], 409)

        self.assertEqual(self.client.call("POST", "/policies/NOPE/approve", {"approved_by": "a"})[0], 404)
        self.assertEqual(self.client.call("POST", "/policies/NOPE/reject", {"rejected_by": "a"})[0], 404)

    def test_reject_records_reason(self):
        self._store("POL-RJ", PolicyType.POD_RESTART, PolicyStatus.AWAITING_APPROVAL)
        code, body = self.client.call("POST", "/policies/POL-RJ/reject", {"rejected_by": "admin", "reason": "not now"})
        self.assertEqual(code, 200)
        self.assertEqual(body["policy"]["status"], "rejected")
        self.assertEqual(body["policy"]["status_reason"], "not now")

    def test_hold_validation(self):
        self._store("POL-HV", PolicyType.POD_RESTART, PolicyStatus.AWAITING_APPROVAL)
        self.assertEqual(self.client.call("POST", "/policies/POL-HV/hold",
                                          {"held_by": "ops", "extend_seconds": "abc"})[0], 400)
        self.assertEqual(self.client.call("POST", "/policies/POL-HV/hold",
                                          {"held_by": "ops", "extend_seconds": 999999})[0], 400)

    def test_label_param_and_labels_endpoint(self):
        self.client.call("POST", "/events/anomaly", _event(rule_id="PROM-ALERT-RULE"))
        pid = self.client.call("GET", "/policies/pending")[1]["policies"][0]["policy_id"]
        code, body = self.client.call("POST", f"/policies/{pid}/reject", {"rejected_by": "ops", "label": "maybe"})
        self.assertEqual(code, 400)
        self.assertIn("label must be one of", body["error"])
        with patch.object(_config, "LABEL_FEEDBACK_ENABLED", True), \
                patch("src.integration.labels.anomaly_store.record_label", return_value=True):
            code, _ = self.client.call("POST", f"/policies/{pid}/reject",
                                       {"rejected_by": "ops", "reason": "keep running", "label": "true_positive"})
        self.assertEqual(code, 200)
        code, body = self.client.call("GET", "/labels?limit=5")
        self.assertEqual(code, 200)
        last = body["labels"][-1]
        self.assertEqual((last["policy_id"], last["label"]), (pid, "true_positive"))
        self.assertEqual(last["anomaly_id"], "RULE-GPU-XID-FATAL-a1b2c3d4")
        self.assertEqual(last["anomaly_type"], "RULE-GPU-XID-FATAL")
        self.assertEqual(self.client.call("GET", "/labels?limit=x")[0], 400)

    def test_audit_log(self):
        self._store("POL-AU", PolicyType.SCALE_IN, PolicyStatus.AWAITING_APPROVAL)
        self.client.call("POST", "/policies/POL-AU/reject", {"rejected_by": "admin", "reason": "r"})
        code, body = self.client.call("GET", "/audit?limit=5")
        self.assertEqual(code, 200)
        self.assertEqual((body["records"][-1]["policy_id"], body["records"][-1]["status"]), ("POL-AU", "rejected"))
        self.assertEqual(self.client.call("GET", "/audit?limit=x")[0], 400)

    def test_token_auth_protects_posts_only(self):
        self._store("POL-AUTH", PolicyType.POD_RESTART, PolicyStatus.AWAITING_APPROVAL)
        with patch.object(_config, "GATEWAY_API_TOKEN", "s3cret"):
            self.assertEqual(self.client.call("GET", "/policies")[0], 200)
            body = {"approved_by": "a"}
            self.assertEqual(self.client.call("POST", "/policies/POL-AUTH/approve", body)[0], 401)
            self.assertEqual(self.client.call("POST", "/policies/POL-AUTH/approve", body,
                                              headers={"Authorization": "Bearer wrong"})[0], 401)
            self.assertEqual(self.client.call("POST", "/events/anomaly", _event(),
                                              headers={"X-AAE-Token": "s3cret"})[0], 202)
            self.assertEqual(self.client.call("POST", "/policies/POL-AUTH/approve", body,
                                              headers={"Authorization": "Bearer s3cret"})[0], 200)
        self.assertEqual(gateway.get("POL-AUTH").status, PolicyStatus.APPROVED)

    def test_bad_bodies(self):
        hdrs = {"Content-Type": "application/json"}
        self.assertEqual(self.client.raw("POST", "/events/anomaly", b"not json", hdrs)[0], 400)
        self.assertEqual(self.client.raw("POST", "/events/anomaly", b"[1,2]", hdrs)[0], 400)
        self.assertEqual(self.client.raw("POST", "/events/anomaly", None,
                                         {**hdrs, "Content-Length": "abc"})[0], 400)

    def test_orchestrator_feedback(self):
        self._store("POL-FB", PolicyType.SCALE_OUT, PolicyStatus.EXECUTED)
        self.assertEqual(self.client.call("POST", "/feedback/orchestrator",
                                          {"request_id": "EXEC-1", "policy_id": "POL-FB", "status": "success"})[0], 200)
        self.assertEqual(gateway.get("POL-FB").status, PolicyStatus.VERIFIED)
        self.assertEqual(self.client.call("POST", "/feedback/orchestrator",
                                          {"policy_id": "POL-FB", "status": "failed"})[0], 409)
        self._store("POL-FB2", PolicyType.REBALANCE, PolicyStatus.EXECUTED)
        self.assertEqual(self.client.call("POST", "/feedback/orchestrator", {
            "policy_id": "POL-FB2", "status": "failed", "detail": {"reason": "no capacity"}})[0], 200)
        p = gateway.get("POL-FB2")
        self.assertEqual(p.status, PolicyStatus.FAILED)
        self.assertEqual(reasons.code_of(p.status_reason), reasons.ORCHESTRATOR_FAILED)
        self.assertIn("no capacity", p.status_reason)
        self.assertEqual(self.client.call("POST", "/feedback/orchestrator", {"policy_id": "x"})[0], 400)
        self.assertEqual(self.client.call("POST", "/feedback/orchestrator",
                                          {"policy_id": "NOPE", "status": "success"})[0], 404)

    @patch("src.heal.executor.k8s.uncordon_node")
    def test_manual_rollback_endpoint(self, mock_uncordon):
        self._store("POL-RB", PolicyType.NODE_CORDON, PolicyStatus.VERIFIED)
        self._store("POL-RB-MON", PolicyType.MONITOR_ONLY, PolicyStatus.VERIFIED, node="gpu-worker-02")
        self.assertEqual(self.client.call("POST", "/policies/POL-RB/rollback", {})[0], 400)
        self.assertEqual(self.client.call("POST", "/policies/POL-RB-MON/rollback", {"requested_by": "ops"})[0], 409)
        code, body = self.client.call("POST", "/policies/POL-RB/rollback", {"requested_by": "ops"})
        self.assertEqual(code, 200)
        self.assertTrue(body["rolled_back"])
        mock_uncordon.assert_called_once_with("gpu-worker-01")
        p = gateway.get("POL-RB")
        self.assertEqual(p.status, PolicyStatus.ROLLED_BACK)
        self.assertEqual(reasons.code_of(p.status_reason), reasons.MANUAL_ROLLBACK)
        self.assertEqual(self.client.call("POST", "/policies/POL-RB/rollback", {"requested_by": "ops"})[0], 409)

    @patch("src.heal.executor.k8s.uncordon_node", side_effect=RuntimeError("K8s API 500"))
    def test_manual_rollback_failure_restores_previous_status(self, _uncordon):
        reason = reasons.format_reason(reasons.VERIFY_TIMEOUT, "x")
        self._store("POL-RBF", PolicyType.NODE_CORDON, PolicyStatus.FAILED, reason=reason)
        code, body = self.client.call("POST", "/policies/POL-RBF/rollback", {"requested_by": "ops"})
        self.assertEqual(code, 502)
        self.assertEqual(reasons.code_of(body["error"]), reasons.ROLLBACK_FAILED)
        p = gateway.get("POL-RBF")
        self.assertEqual((p.status, p.status_reason), (PolicyStatus.FAILED, reason))

    def test_unknown_routes(self):
        self.assertEqual(self.client.call("GET", "/nope")[0], 404)
        self.assertEqual(self.client.call("POST", "/policies/x/explode", {})[0], 404)


class TestExecutorWait(unittest.TestCase):

    def test_waits_for_running_flow(self):
        import time
        done = []
        policy = PolicyCandidate(policy_id="POL-W", policy_type=PolicyType.MONITOR_ONLY, risk_level=RiskLevel.LOW,
                                 trigger_rule="T", description="t")
        with patch("src.gateway.api.run_policy_flow", side_effect=lambda p: (time.sleep(0.3), done.append(p))[1]):
            gateway_api._execute_async([policy])
            self.assertEqual(gateway_api.wait_for_executors(5), 0)
        self.assertEqual(len(done), 1)

    def test_gives_up_after_timeout(self):
        import threading as _t
        release = _t.Event()
        policy = PolicyCandidate(policy_id="POL-W2", policy_type=PolicyType.MONITOR_ONLY, risk_level=RiskLevel.LOW,
                                 trigger_rule="T", description="t")
        with patch("src.gateway.api.run_policy_flow", side_effect=lambda p: release.wait(5)):
            gateway_api._execute_async([policy])
            self.assertEqual(gateway_api.wait_for_executors(0.1), 1)
            release.set()


if __name__ == "__main__":
    unittest.main(verbosity=2)
