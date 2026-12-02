import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from unittest.mock import patch

from src import config
from src.gateway import gateway
from src.heal import pod_actions, reasons, validator
from src.heal.flow import run_policy_flow
from src.k8s import client as k8s, workloads
from src.models import (
    ExecutionResult, HealStatus, NodeResource, PodInfo, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel,
)


def _pod(name, namespace, phase="Failed", node="gpu-worker-01", uid=None, owner=("ReplicaSet", "rs"),
         ready=False, deleting=False):
    return PodInfo(name=name, namespace=namespace, node_name=node, phase=phase, uid=uid or f"uid-{name}",
                   owner_kind=owner[0], owner_name=owner[1], ready=ready, deleting=deleting)


def _policy(ptype, node="gpu-worker-01", pod=None, namespace="default", params=None, pid="POL-T"):
    return PolicyCandidate(policy_id=pid, policy_type=ptype, risk_level=RiskLevel.MEDIUM,
                           trigger_rule="RULE-TEST", description="t", target_node=node, target_pod=pod,
                           target_namespace=namespace, rollback_possible=False, action_params=params or {})


def _run(policy):
    return pod_actions.execute(ExecutionResult(execution_id="EXEC-T", policy=policy), policy)


_DAEMON = {"namespace": "kube-system", "label_selector": "k8s-app=cilium", "daemon": "CNI 에이전트"}


@patch.object(config, "ACTION_LIVE_NAMESPACES", frozenset({"aae-test"}))
class TestExecutionScope(unittest.TestCase):

    def test_force_delete_outside_scope_is_dry_run(self):
        with patch.object(k8s, "get_pod", return_value=_pod("a", "gpu-demo")), \
             patch.object(k8s, "delete_pod") as delete:
            r = _run(_policy(PolicyType.POD_FORCE_DELETE, pod="a", namespace="gpu-demo"))
        delete.assert_not_called()
        self.assertEqual(r.status, HealStatus.SUCCESS)
        self.assertEqual(r.result["mode"], "dry_run")
        self.assertEqual(r.result["targets"][0]["after"], "not_deleted")
        self.assertEqual(reasons.code_of(r.result["reason"]), reasons.DRY_RUN)
        self.assertIn("gpu-demo/a", r.result["reason"])

    def test_force_delete_inside_scope_uses_uid_and_grace_0(self):
        with patch.object(k8s, "get_pod", return_value=_pod("a", "aae-test", phase="Unknown")), \
             patch.object(k8s, "delete_pod") as delete:
            r = _run(_policy(PolicyType.POD_FORCE_DELETE, pod="a", namespace="aae-test"))
        delete.assert_called_once_with("a", "aae-test", uid="uid-a", grace_period_seconds=0)
        self.assertEqual((r.result["mode"], r.result["targets"][0]["before"], r.result["targets"][0]["after"]),
                         ("live", "Unknown", "deleted"))
        self.assertEqual(r.result["reason"], "")

    def test_force_delete_skips_pod_that_is_no_longer_failed(self):
        for pod in (_pod("a", "aae-test", phase="Running"), _pod("a", "aae-test", deleting=True)):
            with self.subTest(pod=pod), patch.object(k8s, "get_pod", return_value=pod), \
                 patch.object(k8s, "delete_pod") as delete:
                r = _run(_policy(PolicyType.POD_FORCE_DELETE, pod="a", namespace="aae-test"))
            delete.assert_not_called()
            self.assertEqual((r.status, r.result["mode"]), (HealStatus.SUCCESS, "none"))
            self.assertEqual(reasons.code_of(r.result["reason"]), reasons.NO_CANDIDATES)

    def test_force_delete_missing_pod_fails(self):
        with patch.object(k8s, "get_pod", return_value=None):
            r = _run(_policy(PolicyType.POD_FORCE_DELETE, pod="gone", namespace="aae-test"))
        self.assertEqual(r.status, HealStatus.FAILED)
        self.assertEqual(reasons.code_of(r.error), reasons.POD_NOT_FOUND)

    def test_cleanup_deletes_only_succeeded_pods_inside_scope(self):
        pods = [_pod("done-1", "aae-test", phase="Succeeded"), _pod("done-2", "gpu-demo", phase="Succeeded"),
                _pod("run", "aae-test", phase="Running"), _pod("bye", "aae-test", phase="Succeeded", deleting=True)]
        with patch.object(k8s, "list_pods", return_value=pods) as list_pods, \
             patch.object(k8s, "delete_pod") as delete:
            r = _run(_policy(PolicyType.POD_CLEANUP))
        list_pods.assert_called_once_with(namespace=None, node_name="gpu-worker-01")
        delete.assert_called_once_with("done-1", "aae-test", uid="uid-done-1", grace_period_seconds=None)
        self.assertEqual(r.result["mode"], "mixed")
        self.assertEqual([(t["pod"], t["mode"]) for t in r.result["targets"]],
                         [("done-1", "live"), ("done-2", "dry_run")])
        self.assertIn("gpu-demo/done-2", r.result["reason"])

    def test_cleanup_without_succeeded_pods(self):
        with patch.object(k8s, "list_pods", return_value=[_pod("run", "aae-test", phase="Running")]), \
             patch.object(k8s, "delete_pod") as delete:
            r = _run(_policy(PolicyType.POD_CLEANUP))
        delete.assert_not_called()
        self.assertEqual((r.result["mode"], reasons.code_of(r.result["reason"])), ("none", reasons.NO_CANDIDATES))

    def test_daemon_restart_in_kube_system_is_dry_run(self):
        agent = _pod("cilium-x", "kube-system", phase="Running", owner=("DaemonSet", "cilium"), ready=True)
        with patch.object(k8s, "list_pods", return_value=[agent]) as list_pods, \
             patch.object(k8s, "delete_pod") as delete:
            r = _run(_policy(PolicyType.DAEMON_POD_RESTART, params=_DAEMON))
        list_pods.assert_called_once_with(namespace="kube-system", node_name="gpu-worker-01",
                                          label_selector="k8s-app=cilium")
        delete.assert_not_called()
        self.assertEqual(r.result["mode"], "dry_run")

    def test_daemon_restart_inside_scope_deletes(self):
        params = dict(_DAEMON, namespace="aae-test")
        agent = _pod("agent-x", "aae-test", phase="Running", owner=("DaemonSet", "agent"), ready=True)
        with patch.object(k8s, "list_pods", return_value=[agent]), patch.object(k8s, "delete_pod") as delete:
            r = _run(_policy(PolicyType.DAEMON_POD_RESTART, params=params))
        delete.assert_called_once_with("agent-x", "aae-test", uid="uid-agent-x", grace_period_seconds=None)
        self.assertEqual(r.result["mode"], "live")

    def test_daemon_restart_without_agent_on_node(self):
        with patch.object(k8s, "list_pods", return_value=[]), patch.object(k8s, "delete_pod") as delete:
            r = _run(_policy(PolicyType.DAEMON_POD_RESTART, node="verify-node-01", params=_DAEMON))
        delete.assert_not_called()
        self.assertEqual(reasons.code_of(r.result["reason"]), reasons.NO_CANDIDATES)

    def test_one_delete_error_fails_but_keeps_other_results(self):
        pods = [_pod("ok", "aae-test", phase="Succeeded"), _pod("bad", "aae-test", phase="Succeeded")]

        def delete(name, *a, **kw):
            if name == "bad":
                raise k8s.K8sApiError("K8s API 409", status=409)
        with patch.object(k8s, "list_pods", return_value=pods), patch.object(k8s, "delete_pod", side_effect=delete):
            r = _run(_policy(PolicyType.POD_CLEANUP))
        self.assertEqual(r.status, HealStatus.FAILED)
        self.assertEqual(reasons.code_of(r.error), reasons.K8S_ERROR)
        self.assertEqual([t["after"] for t in r.result["targets"]], ["deleted", "error"])

    def test_live_namespaces_come_from_config(self):
        with patch.object(config, "ACTION_LIVE_NAMESPACES", frozenset({"aae-test", "gpu-demo"})), \
             patch.object(k8s, "get_pod", return_value=_pod("a", "gpu-demo")), \
             patch.object(k8s, "delete_pod") as delete:
            _run(_policy(PolicyType.POD_FORCE_DELETE, pod="a", namespace="gpu-demo"))
        delete.assert_called_once()


def _node(unschedulable=True):
    return NodeResource(name="gpu-worker-01", ready=True, cpu_allocatable="4", memory_allocatable="16Gi",
                        gpu_allocatable=1, unschedulable=unschedulable)


@patch.object(config, "ACTION_LIVE_NAMESPACES", frozenset({"aae-test"}))
class TestNodeActions(unittest.TestCase):

    def test_drain_plan_picks_managed_running_pods(self):
        pods = [_pod("app", "aae-test", phase="Running"),
                _pod("demo", "gpu-demo", phase="Running"),
                _pod("dcgm", "kube-system", phase="Running", owner=("DaemonSet", "dcgm")),
                _pod("static", "kube-system", phase="Running", owner=("Node", "gpu-worker-01")),
                _pod("bare", "aae-test", phase="Running", owner=("", "")),
                _pod("done", "aae-test", phase="Succeeded"),
                _pod("bye", "aae-test", phase="Running", deleting=True)]
        with patch.object(k8s, "get_node", return_value=_node()), patch.object(k8s, "list_pods", return_value=pods):
            managed, unmanaged = pod_actions.drain_plan(_policy(PolicyType.NODE_DRAIN))
        self.assertEqual([p.name for p in managed], ["app", "demo"])
        self.assertEqual(unmanaged, ["aae-test/bare"])

    def test_drain_plan_requires_cordon_first(self):
        for node in (_node(unschedulable=False), None):
            with self.subTest(node=node), patch.object(k8s, "get_node", return_value=node), \
                    self.assertRaises(pod_actions.NoTarget):
                pod_actions.drain_plan(_policy(PolicyType.NODE_DRAIN))

    def _idle(self, idle_ns, idle_priority, pending):
        raw = {"spec": {"priority": idle_priority}}
        with patch.object(workloads, "get", return_value=raw), \
             patch.object(k8s, "get_pod", return_value=_pod("idle", idle_ns, phase="Running")), \
             patch.object(k8s, "list_all", return_value=pending) as list_all:
            out = pod_actions.idle_plan(_policy(PolicyType.IDLE_POD_EVICT, pod="idle", namespace=idle_ns))
        list_all.assert_called_once_with("/api/v1/pods", {"fieldSelector": "status.phase=Pending"})
        return out

    @staticmethod
    def _pending(name, priority, gpu=1):
        res = {"limits": {"nvidia.com/gpu": str(gpu)}} if gpu else {}
        return {"metadata": {"name": name, "namespace": "ml"},
                "spec": {"priority": priority, "containers": [{"name": "c", "resources": res}]}}

    def test_idle_plan_only_when_higher_priority_gpu_pod_waits(self):
        pod, waiting = self._idle("aae-test", 0, [self._pending("train", 1000)])
        self.assertEqual((pod.name, waiting), ("idle", ["ml/train(priority 1000)"]))
        for pending in ([self._pending("low", 0)],
                        [self._pending("cpu-only", 1000, gpu=0)],
                        []):
            with self.subTest(pending=pending), self.assertRaises(pod_actions.NoTarget):
                self._idle("aae-test", 0, pending)

    def test_idle_pod_missing(self):
        with patch.object(workloads, "get", return_value=None), self.assertRaises(pod_actions.PodMissing):
            pod_actions.idle_plan(_policy(PolicyType.IDLE_POD_EVICT, pod="gone", namespace="aae-test"))

    def test_all_namespaces_scope(self):
        with patch.object(config, "ACTION_LIVE_NAMESPACES", frozenset({"*"})):
            self.assertTrue(all(pod_actions.is_live(ns) for ns in ("gpu-demo", "kube-system", "gpu-actuation")))
        self.assertFalse(pod_actions.is_live("gpu-demo"))

    def test_evicted_pod_verification_uses_uid(self):
        target = {"namespace": "aae-test", "pod": "app", "uid": "uid-app", "node": "gpu-worker-01",
                  "owner_kind": "ReplicaSet", "owner_name": "rs", "mode": "live"}
        result = ExecutionResult(execution_id="EXEC-D", policy=_policy(PolicyType.NODE_DRAIN),
                                 status=HealStatus.SUCCESS, result={"targets": [target]})
        with patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0), patch.object(k8s, "list_pods", return_value=[]):
            self.assertTrue(validator.verify(result).result["verified"])


@patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0)
class TestVerify(unittest.TestCase):

    def _result(self, ptype, targets):
        return ExecutionResult(execution_id="EXEC-V", policy=_policy(ptype), status=HealStatus.SUCCESS,
                               result={"targets": targets})

    def _target(self, mode="live", uid="uid-a", owner=("DaemonSet", "agent")):
        return {"namespace": "aae-test", "pod": "a", "uid": uid, "node": "gpu-worker-01",
                "owner_kind": owner[0], "owner_name": owner[1], "mode": mode}

    def test_dry_run_only_is_verified_without_reading_k8s(self):
        with patch.object(k8s, "list_pods") as list_pods:
            r = validator.verify(self._result(PolicyType.POD_FORCE_DELETE, [self._target(mode="dry_run")]))
        list_pods.assert_not_called()
        self.assertEqual((r.status, r.result["verified"]), (HealStatus.VERIFIED, True))

    def test_deleted_uid_gone(self):
        with patch.object(k8s, "list_pods", return_value=[]):
            r = validator.verify(self._result(PolicyType.POD_FORCE_DELETE, [self._target()]))
        self.assertTrue(r.result["verified"])

    def test_deleted_uid_still_present(self):
        with patch.object(k8s, "list_pods", return_value=[_pod("a", "aae-test", uid="uid-a")]):
            r = validator.verify(self._result(PolicyType.POD_CLEANUP, [self._target()]))
        self.assertIs(r.result["verified"], False)
        self.assertEqual(reasons.code_of(r.result["verify_warning"]), reasons.VERIFY_TIMEOUT)

    def test_restart_needs_ready_replacement_on_same_node(self):
        cases = [
            ([], False),
            ([_pod("b", "aae-test", phase="Running", owner=("DaemonSet", "agent"), ready=False)], False),
            ([_pod("b", "aae-test", phase="Running", owner=("DaemonSet", "agent"), ready=True, node="other")], False),
            ([_pod("b", "aae-test", phase="Running", owner=("DaemonSet", "agent"), ready=True)], True),
        ]
        for pods, ok in cases:
            with self.subTest(pods=pods), patch.object(k8s, "list_pods", return_value=pods):
                r = validator.verify(self._result(PolicyType.DAEMON_POD_RESTART, [self._target()]))
            self.assertIs(r.result["verified"], ok)

    def test_unreadable_k8s_is_inconclusive(self):
        with patch.object(k8s, "list_pods", side_effect=k8s.K8sApiError("down")):
            r = validator.verify(self._result(PolicyType.POD_FORCE_DELETE, [self._target()]))
        self.assertIsNone(r.result["verified"])


@patch.object(config, "ACTION_LIVE_NAMESPACES", frozenset({"aae-test"}))
class TestFlowRecordsExecution(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def _approved(self, policy):
        gateway.submit(policy)
        return gateway.approve(policy.policy_id, approved_by="tester")

    def test_dry_run_policy_ends_verified_with_dry_run_reason(self):
        policy = self._approved(_policy(PolicyType.POD_FORCE_DELETE, pod="a", namespace="gpu-demo", pid="POL-D1"))
        with patch.object(k8s, "get_pod", return_value=_pod("a", "gpu-demo")), \
             patch.object(k8s, "delete_pod") as delete:
            run_policy_flow(policy)
        delete.assert_not_called()
        stored = gateway.get("POL-D1")
        self.assertEqual(stored.status, PolicyStatus.VERIFIED)
        self.assertEqual(reasons.code_of(stored.status_reason), reasons.DRY_RUN)
        self.assertEqual(stored.execution["mode"], "dry_run")
        self.assertTrue(stored.execution["verified"])

    def test_live_policy_records_before_after(self):
        policy = self._approved(_policy(PolicyType.POD_FORCE_DELETE, pod="a", namespace="aae-test", pid="POL-D2"))
        with patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0), \
             patch.object(k8s, "get_pod", return_value=_pod("a", "aae-test")), \
             patch.object(k8s, "delete_pod"), patch.object(k8s, "list_pods", return_value=[]):
            run_policy_flow(policy)
        stored = gateway.get("POL-D2")
        self.assertEqual((stored.status, stored.status_reason), (PolicyStatus.VERIFIED, None))
        self.assertEqual([(t["before"], t["after"]) for t in stored.execution["targets"]], [("Failed", "deleted")])

    def test_failed_execution_is_recorded_too(self):
        policy = self._approved(_policy(PolicyType.POD_FORCE_DELETE, pod="gone", namespace="aae-test", pid="POL-D3"))
        with patch.object(k8s, "get_pod", return_value=None):
            run_policy_flow(policy)
        self.assertEqual(gateway.get("POL-D3").status, PolicyStatus.FAILED)


class TestModelFields(unittest.TestCase):

    def test_round_trip_and_old_records(self):
        p = _policy(PolicyType.DAEMON_POD_RESTART, params=_DAEMON)
        p.execution = {"mode": "dry_run"}
        back = PolicyCandidate.from_dict(p.to_dict())
        self.assertEqual((back.policy_type, back.action_params, back.execution),
                         (PolicyType.DAEMON_POD_RESTART, _DAEMON, {"mode": "dry_run"}))
        old = _policy(PolicyType.NODE_CORDON).to_dict()
        del old["action_params"], old["execution"]
        back = PolicyCandidate.from_dict(old)
        self.assertEqual((back.action_params, back.execution), ({}, {}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
