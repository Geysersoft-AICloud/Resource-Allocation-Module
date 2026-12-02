#!/usr/bin/env python3
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from src import config
from src.gateway import api, gateway
from src.heal import orchestrated
from src.heal.flow import run_policy_flow
from src.integration import response_store
from src.k8s import client as k8s, workloads
from src.models import NodeResource, PodInfo, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel
from src.proxy import server as proxy

CB = "http://127.0.0.1:18082/feedback/orchestrator"


def _req(ops=None, **kw):
    return {"command": "node_drain", "request_id": "EXEC-P", "policy_id": "POL-P", "callback_url": CB,
            "operations": ops if ops is not None else [
                {"op": "evict", "ref": "aae-test/app", "namespace": "aae-test", "pod": "app", "uid": "u1"}], **kw}


class TestValidate(unittest.TestCase):

    def test_accepts_patch_and_evict_only(self):
        proxy.validate(_req())
        proxy.validate(_req([{"op": "patch", "ref": "ns/Deployment/d", "namespace": "ns", "kind": "Deployment", "name": "d",
                              "body": {"spec": {"replicas": 2}}}]))
        bad = [
            _req(callback_url="http://10.0.0.5:18082/feedback/orchestrator"),
            _req([{"op": "delete", "ref": "x", "namespace": "ns", "pod": "p"}]),
            _req([{"op": "patch", "ref": "x", "namespace": "ns", "kind": "Node", "name": "n", "body": {}}]),
            _req([{"op": "patch", "ref": "x", "namespace": "ns", "kind": "Secret", "name": "s", "body": {}}]),
            _req([{"op": "evict", "ref": "x", "namespace": "ns"}]),
            _req([]), _req([{"op": "evict", "ref": f"x{i}", "namespace": "ns", "pod": "p"} for i in range(51)]),
            {**_req(), "request_id": ""}, "not a dict"]
        for body in bad:
            with self.subTest(body=str(body)[:80]), self.assertRaises(ValueError):
                proxy.validate(body)


class TestRun(unittest.TestCase):

    def test_executes_each_operation_and_reports(self):
        ops = [{"op": "evict", "ref": "aae-test/app", "namespace": "aae-test", "pod": "app", "uid": "u1"},
               {"op": "patch", "ref": "gpu-demo/Deployment/d", "namespace": "gpu-demo", "kind": "Deployment", "name": "d",
                "body": [{"op": "replace"}], "json_patch": True}]
        with patch.object(k8s, "evict_pod") as evict, patch.object(workloads, "patch") as patch_call:
            fb = proxy.run(_req(ops))
        evict.assert_called_once_with("app", "aae-test", uid="u1")
        patch_call.assert_called_once_with("Deployment", "gpu-demo", "d", [{"op": "replace"}], json_patch=True)
        self.assertEqual((fb["status"], [r["applied"] for r in fb["results"]], fb["request_id"]), ("success", [True, True], "EXEC-P"))

    def test_one_failure_fails_the_request_but_runs_the_rest(self):
        ops = [{"op": "evict", "ref": "a", "namespace": "ns", "pod": "a"}, {"op": "evict", "ref": "b", "namespace": "ns", "pod": "b"}]
        with patch.object(k8s, "evict_pod", side_effect=[k8s.K8sApiError("K8s API 429 PDB", status=429), None]) as evict:
            fb = proxy.run(_req(ops))
        self.assertEqual(evict.call_count, 2)
        self.assertEqual((fb["status"], fb["results"][0]["applied"], fb["results"][1]["applied"]), ("failed", False, True))
        self.assertIn("429", fb["results"][0]["error"])

    def test_callback_retries_connection_errors_not_4xx(self):
        calls = []

        def fake(req, timeout):
            calls.append(req.full_url)
            raise urllib.error.HTTPError(req.full_url, 409, "conflict", {}, None) if len(calls) == 2 else urllib.error.URLError("refused")
        with patch.object(proxy, "urlopen", side_effect=fake), patch.object(proxy.time, "sleep"):
            self.assertEqual(proxy.callback(CB, {"x": 1})[0], 409)
        self.assertEqual(len(calls), 2)

    def test_record_keeps_request_without_patch_body(self):
        ops = [{"op": "patch", "ref": "ns/Deployment/d", "namespace": "ns", "kind": "Deployment", "name": "d", "body": {"spec": 1}}]
        with patch.object(workloads, "patch"), patch.object(proxy, "callback", return_value=(202, "")):
            proxy.handle(_req(ops))
        [entry] = proxy.recent(1)
        self.assertNotIn("body", entry["request"]["operations"][0])
        self.assertEqual((entry["feedback"]["status"], entry["callback"]["status"]), ("success", 202))


def _serve(handler):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


@patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0)
class TestEndToEnd(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()
        self.ra, ra_url = _serve(api.GatewayApiHandler)
        self.px, px_url = _serve(proxy.ProxyHandler)
        self.stop = threading.Event()
        threading.Thread(target=proxy.worker, args=(self.stop,), daemon=True).start()
        self.patches = [patch.object(config, "ORCHESTRATOR_PROXY_URL", px_url + "/actions"),
                        patch.object(config, "ORCHESTRATOR_CALLBACK_URL", ra_url + "/feedback/orchestrator")]
        for p in self.patches:
            p.start()

    def tearDown(self):
        self.stop.set()
        for p in self.patches:
            p.stop()
        for s in (self.ra, self.px):
            s.shutdown()
            s.server_close()

    def test_drain_request_execution_completion(self):
        node = NodeResource(name="gpu-worker-01", ready=True, cpu_allocatable="4", memory_allocatable="16Gi",
                            gpu_allocatable=1, gpu_requested=0, pod_count=0, unschedulable=True)
        pod = PodInfo(name="gpu-workload-x", namespace="aae-test", node_name="gpu-worker-01", phase="Running", uid="uid-x",
                      owner_kind="ReplicaSet", owner_name="rs")
        policy = PolicyCandidate(policy_id="POL-E2E", policy_type=PolicyType.NODE_DRAIN, risk_level=RiskLevel.HIGH,
                                 trigger_rule="RULE-GPU-XID-FATAL", description="#1", target_node="gpu-worker-01",
                                 rollback_possible=False, episode_id="ep-e2e")
        gateway.submit(policy)
        policy = gateway.approve("POL-E2E", approved_by="tester")
        evicted = threading.Event()
        rows = []
        with patch.object(k8s, "get_node", return_value=node), \
             patch.object(k8s, "list_pods", side_effect=lambda **kw: [] if evicted.is_set() else [pod]), \
             patch.object(k8s, "evict_pod", side_effect=lambda *a, **kw: evicted.set()) as evict, \
             patch.object(response_store, "record", side_effect=lambda r, s: rows.append((r.result.get("mode"), s))):
            run_policy_flow(policy)
            deadline = time.time() + 10
            while len(rows) < 2 and time.time() < deadline:
                time.sleep(0.05)
        evict.assert_called_once_with("gpu-workload-x", "aae-test", uid="uid-x")
        stored = gateway.get("POL-E2E")
        self.assertEqual(stored.status, PolicyStatus.VERIFIED)
        self.assertEqual(stored.execution["targets"][0]["mode"], "live")
        self.assertEqual(stored.execution["orchestrator_feedback"]["status"], "success")
        self.assertEqual(rows, [("requested", "executed"), ("live", "verified")])
        self.assertEqual(proxy.recent(1)[0]["callback"]["status"], 202)


if __name__ == "__main__":
    unittest.main(verbosity=2)
