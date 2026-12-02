#!/usr/bin/env python3
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from contextlib import ExitStack
from unittest.mock import patch

from src import config
from src.dpe import active_anomalies, event_handler, node_scaling, rules, state_rules
from src.gateway import gateway
from src.heal import flow, orchestrated, validator
from src.k8s import client as k8s
from src.k8s.state import ClusterState, NodeState
from src.models import ExecutionResult, HealStatus, NodeResource, PodInfo, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel

LABEL = {config.NODE_SCALE_POOL_LABEL: config.NODE_SCALE_POOL_VALUE}


def _node(name, state="", schedulable=True, ready=True, label=True, gpu="1", cp=False):
    labels = dict(LABEL) if label else {}
    if cp:
        labels["node-role.kubernetes.io/control-plane"] = ""
    return {"metadata": {"name": name, "labels": labels, "annotations": {k8s.SCALE_STATE_ANNOTATION: state} if state else {}},
            "spec": {} if schedulable else {"unschedulable": True},
            "status": {"allocatable": {"nvidia.com/gpu": gpu},
                       "conditions": [{"type": "Ready", "status": "True" if ready else "False"}]}}


def _pending(unschedulable=True):
    cond = {"type": "PodScheduled", "status": "False", "reason": "Unschedulable" if unschedulable else "SchedulingGated"}
    return {"metadata": {"namespace": "aae-test", "name": "gpu-job-x"}, "status": {"phase": "Pending", "conditions": [cond]}}


class Pool:

    def __init__(self, nodes, pending=(), pods=None, active=(), opposite=False):
        self.nodes, self.pending, self.pods, self.active, self.opposite = nodes, list(pending), pods or {}, set(active), opposite

    def list_all(self, path, params=None):
        if path == "/api/v1/nodes":
            return self.nodes
        return self.pending

    def __enter__(self):
        self.stack = ExitStack()
        self.stack.enter_context(patch.object(k8s, "list_all", side_effect=self.list_all))
        self.stack.enter_context(patch.object(k8s, "list_pods", side_effect=lambda namespace=None, node_name=None, **kw: self.pods.get(node_name, [])))
        self.stack.enter_context(patch.object(active_anomalies, "snapshot", side_effect=lambda node=None: (
            [{"anomaly_type": "RULE-GPU-XID-FATAL", "severity": "critical"}] if node in self.active else [])))
        self.stack.enter_context(patch.object(gateway, "has_active_policy", side_effect=lambda node, t: self.opposite))
        return self

    def __exit__(self, *a):
        self.stack.close()


COMMON = {"trigger_rule": "R", "priority": 5, "evidence": {}, "episode_id": "ep"}


def _ev(item):
    return {"manual_items": [item]}


def _gpu_pod(name="train"):
    return PodInfo(name=name, namespace="aae-test", node_name="gpu-worker-02", phase="Running", gpu_requested=1, owner_kind="ReplicaSet")


class TestScaleOut(unittest.TestCase):

    def test_job_not_starting_with_unschedulable_pending_scales_out_the_scaled_in_worker(self):
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02", "out-of-service", schedulable=False)], pending=[_pending()]):
            [p] = node_scaling.for_event("aae-test/Job/train", "Job 기동 지연", _ev("#54"), COMMON)
        self.assertEqual((p.policy_type, p.risk_level, p.target_node), (PolicyType.NODE_SCALE_OUT, RiskLevel.HIGH, "gpu-worker-02"))
        self.assertEqual((p.action_params["direction"], p.action_params["item"], p.action_params["pending"]),
                         ("out", "#54", ["aae-test/gpu-job-x"]))
        self.assertIn("정의문서 #54", p.description)

    def test_resource_shortage_items_need_unschedulable_pending(self):
        for pending in ([], [_pending(unschedulable=False)]):
            with self.subTest(pending=pending), \
                 Pool([_node("gpu-worker-01"), _node("gpu-worker-02", "out-of-service", schedulable=False)], pending=pending):
                self.assertEqual(node_scaling.for_event("x", "", _ev("#54"), COMMON), [])

    def test_capacity_items_do_not_need_pending(self):
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02", "stopped", schedulable=False, ready=False)]):
            [p] = node_scaling.for_event("gpu-worker-01", "", _ev("#31"), COMMON)
        self.assertEqual(p.target_node, "gpu-worker-02")

    def _no_worker(self, nodes, **kw):
        with Pool(nodes, pending=[_pending()], **kw), patch.object(node_scaling.notifier, "notify_async") as notify:
            [p] = node_scaling.for_event("x", "", _ev("#54"), COMMON)
        self.assertEqual((p.policy_type, p.risk_level, p.target_node), (PolicyType.MONITOR_ONLY, RiskLevel.LOW,
                                                                          node_scaling.NO_WORKER_TARGET))
        self.assertIn("미실행", p.description)
        self.assertEqual(notify.call_args.kwargs["level"], "warning")

    def test_no_scaled_in_worker_means_no_scale_out_but_a_record(self):
        self._no_worker([_node("gpu-worker-01"), _node("gpu-worker-02")])

    def test_fault_cordoned_or_anomalous_node_is_not_a_scale_out_target(self):
        self._no_worker([_node("gpu-worker-01"), _node("gpu-worker-02", schedulable=False)])
        self._no_worker([_node("gpu-worker-01"), _node("gpu-worker-02", "out-of-service", schedulable=False)],
                        active={"gpu-worker-02"})

    def test_unlabelled_or_control_plane_node_is_not_a_target(self):
        self._no_worker([_node("gpu-worker-01"), _node("gpu-worker-02", "out-of-service", schedulable=False, label=False),
                         _node("k3s-control", "out-of-service", schedulable=False, cp=True, gpu="0")])

    def test_pending_item_without_pending_pod_has_no_record(self):
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02")]), \
             patch.object(node_scaling.notifier, "notify_async") as notify:
            self.assertEqual(node_scaling.for_event("x", "", _ev("#54"), COMMON), [])
        notify.assert_not_called()

    def test_multi_item_events_are_ignored(self):
        with Pool([_node("gpu-worker-02", "out-of-service", schedulable=False)]), \
             patch.object(k8s, "list_all", side_effect=AssertionError("K8s를 부르면 안 된다")):
            self.assertEqual(node_scaling.for_event("x", "", {"manual_items": ["#11", "#12"]}, COMMON), [])
            self.assertEqual(node_scaling.for_event("x", "", {"manual_items": ["#42"]}, COMMON), [])

    def test_opposite_pending_policy_blocks(self):
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02", "out-of-service", schedulable=False)], opposite=True):
            self.assertEqual(node_scaling.for_event("x", "", _ev("#31"), COMMON), [])

    def test_k8s_error_is_swallowed(self):
        with patch.object(k8s, "list_all", side_effect=k8s.K8sApiError("down")):
            self.assertEqual(node_scaling.for_event("x", "", _ev("#31"), COMMON), [])


class TestFailover(unittest.TestCase):

    def test_fault_on_one_worker_brings_the_other_in_first(self):
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02", "out-of-service", schedulable=False)]):
            [p] = node_scaling.for_event("gpu-worker-01", "Xid 79", _ev("#1"), COMMON)
        self.assertEqual((p.policy_type, p.target_node, p.priority), (PolicyType.NODE_SCALE_OUT, "gpu-worker-02", 1))
        self.assertEqual((p.action_params["reason"], p.action_params["source_node"]), ("failover", "gpu-worker-01"))

    def test_nothing_when_the_other_is_already_in_service_or_fault_is_not_on_a_gpu_worker(self):
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02")]):
            self.assertEqual(node_scaling.for_event("gpu-worker-01", "", _ev("#1"), COMMON), [])
        with Pool([_node("k3s-control", gpu="0", cp=True), _node("gpu-worker-02", "out-of-service", schedulable=False)]):
            self.assertEqual(node_scaling.for_event("k3s-control", "", _ev("#27"), COMMON), [])


class TestScaleIn(unittest.TestCase):

    def test_idle_empty_gpu_worker_scales_in(self):
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02")]):
            [p] = node_scaling.for_event("gpu-worker-02", "GPU 저사용", _ev("#8"), COMMON)
        self.assertEqual((p.policy_type, p.target_node, p.action_params["direction"]), (PolicyType.NODE_SCALE_IN, "gpu-worker-02", "in"))

    def test_running_gpu_pod_blocks_8_but_not_16(self):
        pods = {"gpu-worker-02": [_gpu_pod()]}
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02")], pods=pods):
            self.assertEqual(node_scaling.for_event("gpu-worker-02", "", _ev("#8"), COMMON), [])
            [p] = node_scaling.for_event("gpu-worker-02", "", _ev("#16"), COMMON)
        self.assertEqual(p.policy_type, PolicyType.NODE_SCALE_IN)

    def test_last_worker_in_service_is_kept(self):
        with Pool([_node("gpu-worker-01", "out-of-service", schedulable=False), _node("gpu-worker-02")]):
            self.assertEqual(node_scaling.for_event("gpu-worker-02", "", _ev("#8"), COMMON), [])
        with Pool([_node("gpu-worker-01", "stopping"), _node("gpu-worker-02")]):
            self.assertEqual(node_scaling.for_event("gpu-worker-02", "", _ev("#8"), COMMON), [])

    def test_unlabelled_or_already_scaled_in_node_is_not_scaled_in(self):
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02", label=False)]):
            self.assertEqual(node_scaling.for_event("gpu-worker-02", "", _ev("#8"), COMMON), [])
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02", "out-of-service", schedulable=False)]):
            self.assertEqual(node_scaling.for_event("gpu-worker-02", "", _ev("#8"), COMMON), [])


class TestPolling(unittest.TestCase):

    def _scale_out(self):
        return PolicyCandidate(policy_id="POL-SO", policy_type=PolicyType.SCALE_OUT, risk_level=RiskLevel.MEDIUM,
                               trigger_rule="RULE-RES-GPU-SCALEOUT", description="GPU 사용률 높음", target_node="gpu-worker-01")

    def test_polling_scale_out_becomes_node_scale_out_when_a_worker_is_scaled_in(self):
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02", "out-of-service", schedulable=False)]):
            p = node_scaling.from_polling(self._scale_out())
        self.assertEqual((p.policy_type, p.target_node, p.trigger_rule), (PolicyType.NODE_SCALE_OUT, "gpu-worker-02", "RULE-RES-GPU-SCALEOUT"))

    def test_evaluator_applies_the_conversion(self):
        from src.dpe import evaluator
        node = NodeResource(name="gpu-worker-01", ready=True, cpu_allocatable="4", memory_allocatable="16Gi", gpu_allocatable=1)
        converted = PolicyCandidate(policy_id="POL-X", policy_type=PolicyType.NODE_SCALE_OUT, risk_level=RiskLevel.HIGH,
                                    trigger_rule="RULE-RES-GPU-SCALEOUT", description="d", target_node="gpu-worker-02")
        evaluator.reset_streaks()
        with patch.object(k8s, "list_nodes", return_value=[node]), patch.object(evaluator, "_enrich_gpu_requested", return_value={}), \
             patch.object(k8s, "get_latest_gpu_utilization", return_value=99.0), \
             patch.object(evaluator, "evaluate_node", return_value=[self._scale_out()]), \
             patch.object(evaluator, "_update_streaks", return_value={"RULE-RES-GPU-SCALEOUT"}), \
             patch.object(active_anomalies, "snapshot", return_value=[]), \
             patch.object(node_scaling, "from_polling", return_value=converted) as conv:
            out = evaluator.evaluate_cluster()
        conv.assert_called_once()
        self.assertEqual(out, [converted])

    def test_otherwise_unchanged(self):
        c = self._scale_out()
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02")]):
            self.assertIs(node_scaling.from_polling(c), c)


class TestEventHandler(unittest.TestCase):

    def test_build_policies_adds_scaling_next_to_the_handling_table_policy(self):
        event = {"anomaly_id": "a", "anomaly_type": "RULE-K8S-JOB-NOT-STARTING", "severity": "warning",
                 "node_id": "aae-test/Job/train", "evidence": {"manual_items": ["#54"]}, "episode_id": "ep1"}
        with Pool([_node("gpu-worker-01"), _node("gpu-worker-02", "out-of-service", schedulable=False)], pending=[_pending()]):
            types = [p.policy_type for p in event_handler.build_policies(event) if p.policy_type != PolicyType.DIAGNOSE]
        self.assertEqual(types, [PolicyType.MONITOR_ONLY, PolicyType.NODE_SCALE_OUT])


class TestOrchestrated(unittest.TestCase):

    def _policy(self, ptype=PolicyType.NODE_SCALE_OUT):
        return PolicyCandidate(policy_id="POL-S", policy_type=ptype, risk_level=RiskLevel.HIGH, trigger_rule="R",
                               description="d", target_node="gpu-worker-02", episode_id="ep", rollback_possible=False)

    def test_request_is_node_scale_op_regardless_of_live_namespaces(self):
        sent = []
        result = ExecutionResult(execution_id="EXEC-1", policy=self._policy())
        with patch.object(config, "ACTION_LIVE_NAMESPACES", frozenset({"aae-test"})), \
             patch.object(orchestrated.orchestrator, "dispatch", side_effect=lambda body, url: sent.append(body) or {"accepted": True}), \
             patch.object(gateway, "note_request"):
            r = orchestrated.request(result, self._policy())
        self.assertEqual(r.result["targets"][0]["mode"], "requested")
        self.assertEqual(sent[0]["operations"], [{"op": "node_scale", "ref": "gpu-worker-02/out", "node": "gpu-worker-02", "direction": "out"}])
        self.assertEqual(sent[0]["command"], "node_scale_out")

    def test_complete_keeps_scale_details_and_verifies_node(self):
        policy = self._policy(PolicyType.NODE_SCALE_IN)
        policy.execution = {"targets": [{"ref": "gpu-worker-02/in", "kind": "Node", "name": "gpu-worker-02", "namespace": "",
                                         "mode": "requested", "applied": False}], "requested_at": "t"}
        fb = {"request_id": "EXEC-1", "status": "success", "results": [
            {"ref": "gpu-worker-02/in", "applied": True, "status": "applied", "mode": "logical", "steps": ["cordon", "축출 1개"]}]}
        node = NodeResource(name="gpu-worker-02", ready=True, cpu_allocatable="4", memory_allocatable="16Gi", gpu_allocatable=1,
                            unschedulable=True)
        with patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0), patch.object(k8s, "get_node", return_value=node):
            r = orchestrated.complete(policy, fb)
        t = r.result["targets"][0]
        self.assertEqual((r.status, t["scale_mode"], t["scale_steps"], t["mode"]), (HealStatus.VERIFIED, "logical", ["cordon", "축출 1개"], "live"))

    def test_verify_fails_when_node_did_not_change(self):
        policy = self._policy(PolicyType.NODE_SCALE_OUT)
        result = ExecutionResult(execution_id="E", policy=policy, status=HealStatus.SUCCESS, result={})
        still_out = NodeResource(name="gpu-worker-02", ready=True, cpu_allocatable="4", memory_allocatable="1Gi", gpu_allocatable=1,
                                 unschedulable=True)
        with patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0), patch.object(k8s, "get_node", return_value=still_out):
            r = validator.verify(result)
        self.assertFalse(r.result["verified"])
        self.assertIn("서비스 투입", r.result["verify_warning"])

    def test_feedback_deadline_is_longer_for_node_scaling(self):
        for ptype, timeout in ((PolicyType.NODE_SCALE_OUT, config.NODE_SCALE_FEEDBACK_TIMEOUT_SECONDS),
                               (PolicyType.NODE_DRAIN, config.ORCHESTRATOR_FEEDBACK_TIMEOUT_SECONDS)):
            policy = self._policy(ptype)
            result = ExecutionResult(execution_id="E", policy=policy, status=HealStatus.SUCCESS, result={"awaiting_feedback": True})
            with self.subTest(ptype=ptype), patch.object(flow, "_cancel_if_resolved", return_value=None), \
                 patch.object(flow, "execute", return_value=result), patch.object(flow.gateway, "mark_awaiting_feedback") as mark:
                flow._run(policy)
            self.assertEqual(mark.call_args[0][1], timeout)
        self.assertGreater(config.NODE_SCALE_FEEDBACK_TIMEOUT_SECONDS, config.ORCHESTRATOR_FEEDBACK_TIMEOUT_SECONDS)


@patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0)
class TestEndToEnd(unittest.TestCase):

    def test_scale_in_request_to_verified(self):
        import threading, time
        from http.server import ThreadingHTTPServer
        from src.gateway import api
        from src.heal.flow import run_policy_flow
        from src.integration import response_store
        from src.proxy import node_scale, server as proxy

        def serve(handler):
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"
        gateway.clear_store()
        ra, ra_url = serve(api.GatewayApiHandler)
        px, px_url = serve(proxy.ProxyHandler)
        stop = threading.Event()
        threading.Thread(target=proxy.worker, args=(stop,), daemon=True).start()
        policy = PolicyCandidate(policy_id="POL-SCALEIN-e2e", policy_type=PolicyType.NODE_SCALE_IN, risk_level=RiskLevel.HIGH,
                                 trigger_rule="RULE-HOST-UNDERUTILIZED", description="#16", target_node="gpu-worker-02",
                                 rollback_possible=False, episode_id="ep-e2e")
        cordoned = NodeResource(name="gpu-worker-02", ready=True, cpu_allocatable="4", memory_allocatable="16Gi",
                                gpu_allocatable=1, unschedulable=True)
        rows = []
        try:
            with patch.object(config, "ORCHESTRATOR_PROXY_URL", px_url + "/actions"), \
                 patch.object(config, "ORCHESTRATOR_CALLBACK_URL", ra_url + "/feedback/orchestrator"), \
                 patch.object(node_scale, "run", return_value={"status": "applied", "mode": "logical", "steps": ["cordon"]}) as run, \
                 patch.object(k8s, "get_node", return_value=cordoned), \
                 patch.object(response_store, "record", side_effect=lambda r, s: rows.append(s)):
                gateway.submit(policy)
                run_policy_flow(gateway.approve("POL-SCALEIN-e2e", approved_by="tester"))
                deadline = time.time() + 10
                while len(rows) < 2 and time.time() < deadline:
                    time.sleep(0.05)
            run.assert_called_once_with("gpu-worker-02", "in")
            stored = gateway.get("POL-SCALEIN-e2e")
            self.assertEqual(stored.status, PolicyStatus.VERIFIED)
            self.assertEqual(stored.execution["targets"][0]["scale_mode"], "logical")
            self.assertEqual(rows, ["executed", "verified"])
        finally:
            stop.set()
            for srv in (ra, px):
                srv.shutdown()
                srv.server_close()


class TestPoweredOffNodesAreNotJudged(unittest.TestCase):

    def test_state_rules_skip_powered_off_but_judge_logically_scaled_in(self):
        state_rules._last_ready.clear()
        nodes = [NodeState(name="gpu-worker-02", ready="Unknown", scale_state="stopped"),
                 NodeState(name="gpu-worker-01", ready="False", scale_state="out-of-service")]
        out = state_rules._node_rules(ClusterState(collected_at=0, nodes=nodes), 0)
        self.assertEqual({(c.finding.rule_id, c.finding.node) for c in out}, {("RULE-K8S-NODE-NOTREADY", "gpu-worker-01")})

    def test_all_nodes_down_counts_only_powered_nodes(self):
        def all_down(nodes):
            state_rules._last_ready.clear()
            out = state_rules._node_rules(ClusterState(collected_at=0, nodes=nodes), 0)
            return any(c.finding.entity_name == "all-nodes" for c in out)
        self.assertFalse(all_down([NodeState(name="a", ready="Unknown", scale_state="stopped"), NodeState(name="b", ready="True")]))
        self.assertTrue(all_down([NodeState(name="a", ready="Unknown", scale_state="stopped"), NodeState(name="b", ready="Unknown")]))

    def test_polling_not_ready_skips_powered_off(self):
        n = NodeResource(name="gpu-worker-02", ready=False, cpu_allocatable="4", memory_allocatable="1Gi", gpu_allocatable=1)
        self.assertTrue(rules._node_not_ready(n, None))
        n.scale_state = "stopped"
        self.assertFalse(rules._node_not_ready(n, None))

    def test_client_reads_scale_state_annotation(self):
        with patch.object(k8s, "list_all", return_value=[_node("gpu-worker-02", "stopped")]):
            [n] = k8s.list_nodes()
        self.assertEqual(n.scale_state, "stopped")


if __name__ == "__main__":
    unittest.main(verbosity=2)
