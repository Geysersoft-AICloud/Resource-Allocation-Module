#!/usr/bin/env python3
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import threading
import time
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from src import config
from src.gateway import api, gateway
from src.heal import orchestrated, reasons, validator
from src.heal.flow import complete_orchestrated, run_policy_flow
from src.integration import orchestrator, response_store
from src.k8s import client as k8s, workloads
from src.models import (
    ExecutionResult, HealStatus, NodeResource, PodInfo, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel,
)


def _pod(name, ns, phase="Running", owner=("ReplicaSet", "rs")):
    return PodInfo(name=name, namespace=ns, node_name="gpu-worker-01", phase=phase, uid=f"uid-{name}",
                   owner_kind=owner[0], owner_name=owner[1])


def _node(unschedulable=True):
    return NodeResource(name="gpu-worker-01", ready=True, cpu_allocatable="4", memory_allocatable="16Gi",
                        gpu_allocatable=1, gpu_requested=0, pod_count=0, unschedulable=unschedulable)


def _policy(ptype, ns="aae-test", pod=None, pid="POL-O", node="gpu-worker-01", params=None):
    return PolicyCandidate(policy_id=pid, policy_type=ptype, risk_level=RiskLevel.HIGH, trigger_rule="RULE-GPU-XID-FATAL",
                           description="정의문서 #1", target_node=node, target_pod=pod, target_namespace=ns,
                           rollback_possible=False, episode_id="ep-1", action_params=params or {},
                           evidence={"manual_items": "#1", "source_anomaly_id": "A-1"})


def _result(policy):
    return ExecutionResult(execution_id="EXEC-O", policy=policy)


_DEPLOY = {"spec": {"replicas": 1, "template": {"spec": {"containers": [
    {"name": "app", "resources": {"limits": {"memory": "40Mi"}}}]}}}}


class TestRequest(unittest.TestCase):

    def _drain(self, pods):
        with patch.object(k8s, "get_node", return_value=_node()), patch.object(k8s, "list_pods", return_value=pods), \
             patch.object(k8s, "evict_pod") as evict, \
             patch.object(orchestrator, "dispatch", return_value={"accepted": True}) as dispatch:
            r = orchestrated.request(_result(_policy(PolicyType.NODE_DRAIN)), _policy(PolicyType.NODE_DRAIN))
        evict.assert_not_called()
        return r, dispatch

    def test_drain_requests_evictions_and_waits_for_completion(self):
        r, dispatch = self._drain([_pod("app", "aae-test"), _pod("demo", "gpu-demo"),
                                   _pod("bare", "aae-test", owner=("", ""))])
        body, url = dispatch.call_args.args
        self.assertEqual(url, config.ORCHESTRATOR_PROXY_URL)
        self.assertEqual((body["command"], body["request_id"], body["policy_id"], body["episode_id"]),
                         ("node_drain", "EXEC-O", "POL-O", "ep-1"))
        self.assertEqual(body["operations"], [{"op": "evict", "ref": "aae-test/app", "namespace": "aae-test", "pod": "app",
                                               "uid": "uid-app", "node": "gpu-worker-01"}])
        self.assertEqual(body["callback_url"], config.ORCHESTRATOR_CALLBACK_URL)
        self.assertEqual(body["anomaly"], {"rule": "RULE-GPU-XID-FATAL", "items": "#1", "anomaly_id": "A-1"})
        self.assertEqual((r.status, r.result["mode"], r.result["awaiting_feedback"], r.result["orchestrator"]),
                         (HealStatus.SUCCESS, "requested", True, "대행"))
        self.assertEqual([(t["ref"], t["mode"], t["after"]) for t in r.result["targets"]],
                         [("aae-test/app", "requested", "evicted"), ("gpu-demo/demo", "dry_run", "not_evicted")])
        self.assertEqual(r.result["skipped_unmanaged"], ["aae-test/bare"])

    def test_all_namespaces_scope_requests_everything(self):
        with patch.object(config, "ACTION_LIVE_NAMESPACES", frozenset({"*"})):
            r, dispatch = self._drain([_pod("app", "aae-test"), _pod("demo", "gpu-demo"), _pod("dns", "kube-system")])
        self.assertEqual([o["ref"] for o in dispatch.call_args.args[0]["operations"]],
                         ["aae-test/app", "gpu-demo/demo", "kube-system/dns"])

    def test_nothing_in_scope_is_dry_run_without_request(self):
        r, dispatch = self._drain([_pod("demo", "gpu-demo")])
        dispatch.assert_not_called()
        self.assertEqual((r.result["mode"], reasons.code_of(r.result["reason"])), ("dry_run", reasons.DRY_RUN))

    def test_no_target_or_missing_pod(self):
        with patch.object(k8s, "get_node", return_value=_node(unschedulable=False)), \
             patch.object(orchestrator, "dispatch") as dispatch:
            r = orchestrated.request(_result(_policy(PolicyType.NODE_DRAIN)), _policy(PolicyType.NODE_DRAIN))
        dispatch.assert_not_called()
        self.assertEqual(reasons.code_of(r.result["reason"]), reasons.NO_CANDIDATES)
        with patch.object(workloads, "get", return_value=None):
            p = _policy(PolicyType.IDLE_POD_EVICT, pod="gone")
            r = orchestrated.request(_result(p), p)
        self.assertEqual((r.status, reasons.code_of(r.error)), (HealStatus.FAILED, reasons.POD_NOT_FOUND))

    def test_workload_change_is_requested_with_patch(self):
        p = _policy(PolicyType.MEMORY_LIMIT_RAISE, pod="oom-1", params={"container": "app"})
        with patch.object(workloads, "owner_workload", return_value=("Deployment", "oom", "oom-rs")), \
             patch.object(workloads, "get", return_value=json.loads(json.dumps(_DEPLOY))), \
             patch.object(workloads, "patch") as patch_call, \
             patch.object(orchestrator, "dispatch", return_value={}) as dispatch:
            r = orchestrated.request(_result(p), p)
        patch_call.assert_not_called()
        [op] = dispatch.call_args.args[0]["operations"]
        self.assertEqual((op["op"], op["ref"], op["field"], op["before"], op["after"], op["json_patch"]),
                         ("patch", "aae-test/Deployment/oom", "containers[app].resources.limits.memory", "40Mi", "60Mi", False))
        self.assertEqual(op["body"]["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"], "60Mi")
        self.assertNotIn("body", r.result["targets"][0])

    def test_dispatch_failure_fails_the_policy(self):
        p = _policy(PolicyType.NODE_DRAIN)
        with patch.object(k8s, "get_node", return_value=_node()), \
             patch.object(k8s, "list_pods", return_value=[_pod("app", "aae-test")]), \
             patch.object(orchestrator, "dispatch", side_effect=RuntimeError("connection refused")):
            r = orchestrated.request(_result(p), p)
        self.assertEqual((r.status, reasons.code_of(r.error)), (HealStatus.FAILED, reasons.ORCHESTRATOR_FAILED))
        self.assertIn("대행", r.error)

    def test_operational_defaults(self):
        import subprocess
        env = {k: v for k, v in os.environ.items() if k not in ("ACTION_LIVE_NAMESPACES", "ORCHESTRATOR_PROXY_URL",
                                                                 "ORCHESTRATOR_CALLBACK_URL", "KETI_ORCHESTRATOR_URL")}
        out = subprocess.run([sys.executable, "-c", "from src import config as c; print(sorted(c.ACTION_LIVE_NAMESPACES), "
                              "c.ORCHESTRATOR_PROXY_URL, c.ORCHESTRATOR_CALLBACK_URL, c.ORCHESTRATOR_FEEDBACK_TIMEOUT_SECONDS)"],
                             cwd=os.path.join(os.path.dirname(__file__), ".."), env=env, capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout.split(), ["['*']", "http://127.0.0.1:18086/actions",
                                              "http://127.0.0.1:18082/feedback/orchestrator", "600"])

    def test_keti_takes_over_when_configured(self):
        with patch.object(config, "KETI_ORCHESTRATOR_URL", "https://keti.example/api"):
            self.assertEqual(orchestrator.endpoint(), ("KETI", "https://keti.example/api"))
        self.assertEqual(orchestrator.endpoint(), ("대행", config.ORCHESTRATOR_PROXY_URL))


def _requested_policy(ptype=PolicyType.NODE_DRAIN, pid="POL-C"):
    p = _policy(ptype, pid=pid)
    target = {"namespace": "aae-test", "pod": "app", "uid": "uid-app", "node": "gpu-worker-01", "owner_kind": "ReplicaSet",
              "owner_name": "rs", "mode": "requested", "before": "Running", "after": "evicted", "ref": "aae-test/app"}
    p.status = PolicyStatus.EXECUTED
    p.execution = {"action": ptype.value, "mode": "requested", "request_id": "EXEC-C", "requested_at": "2026-10-12T08:00:00+00:00",
                   "targets": [target], "awaiting_feedback": True}
    return p


@patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0)
class TestCompletion(unittest.TestCase):

    def test_success_is_verified_by_reading_state_again(self):
        fb = {"request_id": "EXEC-C", "status": "success", "completed_at": "t",
              "results": [{"ref": "aae-test/app", "applied": True}]}
        with patch.object(k8s, "list_pods", return_value=[]):
            r = orchestrated.complete(_requested_policy(), fb)
        self.assertEqual((r.status, r.result["verified"], r.result["mode"]), (HealStatus.VERIFIED, True, "live"))
        self.assertEqual(r.result["targets"][0]["mode"], "live")
        self.assertEqual(r.result["orchestrator_feedback"]["status"], "success")

    def test_failure_or_missing_result_fails(self):
        for fb in ({"request_id": "EXEC-C", "status": "failed", "detail": "PDB", "results": []},
                   {"request_id": "EXEC-C", "status": "success", "results": []},
                   {"request_id": "EXEC-C", "status": "success",
                    "results": [{"ref": "aae-test/app", "applied": False, "error": "429 PDB"}]}):
            with self.subTest(fb=fb), patch.object(k8s, "list_pods") as list_pods:
                r = orchestrated.complete(_requested_policy(), fb)
                list_pods.assert_not_called()
                self.assertEqual((r.status, reasons.code_of(r.error)), (HealStatus.FAILED, reasons.ORCHESTRATOR_FAILED))

    def test_still_present_pod_fails_verification(self):
        fb = {"request_id": "EXEC-C", "status": "success", "results": [{"ref": "aae-test/app", "applied": True}]}
        with patch.object(k8s, "list_pods", return_value=[_pod("app", "aae-test")]):
            r = orchestrated.complete(_requested_policy(), fb)
        self.assertIs(r.result["verified"], False)


@patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0)
class TestFlow(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def test_request_then_completion_records_two_rows(self):
        p = _policy(PolicyType.NODE_DRAIN, pid="POL-F")
        gateway.submit(p)
        p = gateway.approve("POL-F", approved_by="tester")
        rows = []
        with patch.object(k8s, "get_node", return_value=_node()), \
             patch.object(k8s, "list_pods", return_value=[_pod("app", "aae-test")]), \
             patch.object(orchestrator, "dispatch", return_value={"accepted": True}), \
             patch.object(response_store, "record", side_effect=lambda r, s: rows.append((r.result.get("mode"), s))):
            r = run_policy_flow(p)
        stored = gateway.get("POL-F")
        self.assertEqual((stored.status, stored.execution["request_id"]), (PolicyStatus.EXECUTED, r.execution_id))
        deadline = gateway._parse_iso(stored.feedback_deadline)
        self.assertAlmostEqual(deadline - time.time(), config.ORCHESTRATOR_FEEDBACK_TIMEOUT_SECONDS, delta=5)
        fb = {"request_id": r.execution_id, "status": "success", "results": [{"ref": "aae-test/app", "applied": True}]}
        self.assertIsNone(complete_orchestrated("POL-F", {**fb, "request_id": "EXEC-OTHER"}))
        with patch.object(k8s, "list_pods", return_value=[]), \
             patch.object(response_store, "record", side_effect=lambda r, s: rows.append((r.result.get("mode"), s))):
            complete_orchestrated("POL-F", fb)
        stored = gateway.get("POL-F")
        self.assertEqual((stored.status, stored.feedback_deadline), (PolicyStatus.VERIFIED, None))
        self.assertEqual(rows, [("requested", "executed"), ("live", "verified")])
        self.assertIsNone(complete_orchestrated("POL-F", fb))

    def test_completion_arriving_before_the_flow_finishes(self):
        p = _policy(PolicyType.NODE_DRAIN, pid="POL-R")
        gateway.submit(p)
        p = gateway.approve("POL-R", approved_by="tester")
        rows, applied = [], []

        def dispatch(body, url):
            fb = {"request_id": body["request_id"], "status": "success", "results": [{"ref": "aae-test/app", "applied": True}]}
            stored = gateway.get("POL-R")
            applied.append((stored.status.value, stored.execution.get("request_id")))
            t = threading.Thread(target=lambda: applied.append(complete_orchestrated("POL-R", fb)))
            t.start()
            time.sleep(0.2)
            applied.append(len(rows))
            self.thread = t
            return {"accepted": True}
        with patch.object(k8s, "get_node", return_value=_node()), \
             patch.object(k8s, "list_pods", side_effect=[[_pod("app", "aae-test")], []]), \
             patch.object(orchestrator, "dispatch", side_effect=dispatch), \
             patch.object(response_store, "record", side_effect=lambda r, s: rows.append((r.result.get("mode"), s))):
            r = run_policy_flow(p)
            self.thread.join(5)
        self.assertEqual(applied[:2], [("executing", r.execution_id), 0])
        self.assertIsNotNone(applied[2])
        self.assertEqual(rows, [("requested", "executed"), ("live", "verified")])
        self.assertEqual(gateway.get("POL-R").status, PolicyStatus.VERIFIED)

    def test_feedback_timeout_fails_and_is_recorded(self):
        p = _requested_policy(pid="POL-T")
        p.feedback_deadline = "2026-01-01T00:00:00+00:00"
        gateway._store["POL-T"] = p
        with patch.object(response_store, "record_closed") as closed:
            gateway.escalate_expired()
        self.assertEqual((gateway.get("POL-T").status, reasons.code_of(gateway.get("POL-T").status_reason)),
                         (PolicyStatus.FAILED, reasons.FEEDBACK_TIMEOUT))
        closed.assert_called_once()
        self.assertEqual(closed.call_args.kwargs["decided_by"], "system:feedback_timeout")


class TestApi(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.GatewayApiHandler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        gateway.clear_store()

    def _post(self, body):
        req = urllib.request.Request(self.base + "/feedback/orchestrator", data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code

    def test_completion_is_accepted_and_verified_in_background(self):
        gateway._store["POL-A"] = _requested_policy(pid="POL-A")
        self.assertEqual(self._post({"policy_id": "POL-A", "status": "success"}), 400)
        self.assertEqual(self._post({"policy_id": "POL-A", "request_id": "EXEC-X", "status": "success"}), 409)
        gateway._store["POL-A"].status = PolicyStatus.EXECUTING
        done = threading.Event()
        with patch("src.gateway.api.complete_orchestrated", side_effect=lambda *a: done.set()) as complete:
            code = self._post({"policy_id": "POL-A", "request_id": "EXEC-C", "status": "success",
                               "results": [{"ref": "aae-test/app", "applied": True}]})
            self.assertTrue(done.wait(5))
        self.assertEqual(code, 202)
        self.assertEqual(complete.call_args.args[0], "POL-A")


if __name__ == "__main__":
    unittest.main(verbosity=2)
