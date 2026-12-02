import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from unittest.mock import patch

from src import config
from src.dpe import active_anomalies as aa, node_scaling, step_policies
from src.dpe.event_handler import build_policies
from src.gateway import gateway
from src.heal import executor, orchestrated, pod_actions, validator, workload_actions
from src.k8s import client as k8s, workloads
from src.models import (
    ExecutionResult, HealStatus, NodeResource, PodInfo, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel,
)


def _event(anomaly_type, evidence=None, node_id="gpu-worker-01", severity="warning", episode="ep-1"):
    return {"anomaly_id": f"{anomaly_type}-x", "anomaly_type": anomaly_type, "severity": severity, "node_id": node_id,
            "rule_id": anomaly_type, "description": "테스트", "evidence": evidence or {}, "status": "firing",
            "episode_id": episode}


def _quota_event(item, ns="aae-test", **extra):
    rule = {"#61": "RULE-K8S-QUOTA-EXCEEDED", "#68": "RULE-K8S-QUOTA-FULL", "#69": "RULE-K8S-QUOTA-ALMOST-FULL"}[item]
    ev = {"entity_kind": "ResourceQuota", "entity_name": "q", "namespace": ns, "manual_items": [item], **extra}
    return _event(rule, ev, node_id=f"{ns}/ResourceQuota/q")


def _pod(name, phase, ns="aae-test", uid=None, deleting=False, gpu=0, owner=("Job", "j"), node="gpu-worker-02"):
    return PodInfo(name=name, namespace=ns, node_name=node, phase=phase, uid=uid or f"uid-{name}", deleting=deleting,
                   gpu_requested=gpu, owner_kind=owner[0], owner_name=owner[1])


def _job(name, cond=None, uid=None, owner=None, deleting=False, status="True"):
    meta = {"name": name, "uid": uid or f"uid-{name}"}
    if owner:
        meta["ownerReferences"] = [{"kind": owner, "name": "c", "controller": True}]
    if deleting:
        meta["deletionTimestamp"] = "2026-10-17T00:00:00Z"
    st = {"conditions": [{"type": cond, "status": status}]} if cond else {"active": 1}
    return {"metadata": meta, "status": st}


def _node(unschedulable=False):
    return NodeResource(name="gpu-worker-01", cpu_allocatable="4", memory_allocatable="16Gi", gpu_allocatable=1,
                        ready=True, unschedulable=unschedulable)


def _types(policies):
    return [(p.policy_type, p.risk_level, p.target_node) for p in policies
            if p.policy_type not in (PolicyType.MONITOR_ONLY, PolicyType.DIAGNOSE, PolicyType.GUIDE_NOTICE)]


def _extra(policies, ptype):
    return next(p for p in policies if p.policy_type == ptype)


PODS = [_pod("done", "Succeeded"), _pod("bad", "Failed"), _pod("lost", "Unknown"), _pod("run", "Running"),
        _pod("going", "Failed", deleting=True)]
JOBS = [_job("j-ok", "Complete"), _job("j-fail", "Failed"), _job("j-run"), _job("j-cron", "Complete", owner="CronJob"),
        _job("j-del", "Complete", deleting=True), _job("j-false", "Complete", status="False")]


class TestStepPolicies(unittest.TestCase):

    def _build(self, event, pods=PODS, jobs=JOBS):
        with patch.object(k8s, "list_pods", return_value=list(pods)) as lp, patch.object(k8s, "list_all", return_value=list(jobs)):
            policies = build_policies(event)
        return policies, lp

    def test_68_quota_raise_plus_pod_and_job_cleanup(self):
        policies, lp = self._build(_quota_event("#68"))
        self.assertEqual(_types(policies), [
            (PolicyType.QUOTA_RAISE, RiskLevel.HIGH, "aae-test/ResourceQuota/q"),
            (PolicyType.POD_CLEANUP, RiskLevel.MEDIUM, "aae-test/Pod/finished"),
            (PolicyType.JOB_CLEANUP, RiskLevel.MEDIUM, "aae-test/Job/finished"),
        ])
        lp.assert_called_with(namespace="aae-test")
        pods = _extra(policies, PolicyType.POD_CLEANUP).action_params
        self.assertEqual((pods["scope"], pods["item"], pods["step"], pods["phases"]), ("namespace", "#68", "2a", ["Succeeded", "Failed"]))
        self.assertEqual([t["name"] for t in pods["pods"]], ["bad", "done"])
        self.assertEqual(pods["pods"][0], {"name": "bad", "uid": "uid-bad", "phase": "Failed"})
        jobs = _extra(policies, PolicyType.JOB_CLEANUP).action_params
        self.assertEqual((jobs["item"], jobs["step"]), ("#68", "2b"))
        self.assertEqual(jobs["jobs"], [{"name": "j-ok", "uid": "uid-j-ok", "status": "Complete"}])

    def test_61_cleans_unknown_too_and_no_job_step(self):
        policies, _ = self._build(_quota_event("#61"))
        self.assertEqual([t for t, *_ in _types(policies)], [PolicyType.QUOTA_RAISE, PolicyType.POD_CLEANUP])
        params = _extra(policies, PolicyType.POD_CLEANUP).action_params
        self.assertEqual((params["item"], params["step"]), ("#61", "2"))
        self.assertEqual([t["name"] for t in params["pods"]], ["bad", "done", "lost"])

    def test_69_has_no_cleanup_step(self):
        policies, lp = self._build(_quota_event("#69"))
        self.assertEqual([t for t, *_ in _types(policies)], [PolicyType.QUOTA_RAISE])
        lp.assert_not_called()

    def test_no_finished_objects_no_step_policies(self):
        policies, _ = self._build(_quota_event("#68"), pods=[_pod("run", "Running")], jobs=[_job("j-run")])
        self.assertEqual([t for t, *_ in _types(policies)], [PolicyType.QUOTA_RAISE])

    def test_k8s_error_skips_steps_but_keeps_base_policy(self):
        with patch.object(k8s, "list_pods", side_effect=k8s.K8sApiError("down")), \
             patch.object(k8s, "list_all", side_effect=k8s.K8sApiError("down")):
            policies = build_policies(_quota_event("#68"))
        self.assertEqual([t for t, *_ in _types(policies)], [PolicyType.QUOTA_RAISE])

    def test_needs_exactly_one_item_and_a_real_object(self):
        for ev in (_quota_event("#68", manual_items=["#68", "#61"]), _quota_event("#68", virtual=True)):
            with self.subTest(ev=ev["evidence"]):
                policies, lp = self._build(ev)
                self.assertNotIn(PolicyType.POD_CLEANUP, [t for t, *_ in _types(policies)])
                lp.assert_not_called()

    def test_cap_on_targets(self):
        with patch.object(config, "ACTION_CLEANUP_MAX_TARGETS", 2):
            policies, _ = self._build(_quota_event("#61"))
        p = _extra(policies, PolicyType.POD_CLEANUP)
        self.assertEqual([t["name"] for t in p.action_params["pods"]], ["bad", "done"])
        self.assertIn("나머지 1개", p.description)

    def _item4(self, node=None, busy=()):
        ev = _event("RULE-GPU-XID-WARNING", {"manual_items": ["#4"], "xid_code": 31})
        with patch.object(k8s, "get_node", return_value=node), \
             patch.object(node_scaling, "running_gpu_pods", return_value=list(busy)) as rg:
            return build_policies(ev), rg

    def test_4_maintenance_cordon_only_without_running_gpu_pods(self):
        policies, rg = self._item4(_node())
        cordon = _extra(policies, PolicyType.NODE_CORDON)
        self.assertEqual((cordon.risk_level, cordon.target_node), (RiskLevel.HIGH, "gpu-worker-01"))
        self.assertEqual(cordon.action_params, {"item": "#4", "step": "3a", "require_no_gpu_pods": True})
        self.assertTrue(cordon.rollback_possible)
        rg.assert_called_once_with("gpu-worker-01")
        self.assertIn(PolicyType.MONITOR_ONLY, [p.policy_type for p in policies])
        for node, busy in ((_node(), ["ml/train-0"]), (_node(unschedulable=True), []), (None, [])):
            with self.subTest(node=node, busy=busy):
                policies, _ = self._item4(node, busy)
                self.assertNotIn(PolicyType.NODE_CORDON, [p.policy_type for p in policies])

    def test_alert_path_without_item_number_has_no_step(self):
        with patch.object(k8s, "get_node") as get_node:
            policies = build_policies(_event("ALERT-GPU-XID-WARNING", {}))
        get_node.assert_not_called()
        self.assertEqual(_types(policies), [])


def _policy(ptype, params, ns="aae-test", node="aae-test/Pod/finished", pid="POL-X"):
    return PolicyCandidate(policy_id=pid, policy_type=ptype, risk_level=RiskLevel.MEDIUM, trigger_rule="RULE-TEST",
                           description="t", target_node=node, target_namespace=ns, rollback_possible=False,
                           action_params=params)


class TestNamespaceCleanup(unittest.TestCase):

    PARAMS = {"scope": "namespace", "item": "#68", "step": "2a", "phases": ["Succeeded", "Failed"],
              "pods": [{"name": "done", "uid": "uid-done"}, {"name": "bad", "uid": "uid-bad"}, {"name": "back", "uid": "uid-back"}]}

    def _run(self, pods):
        policy = _policy(PolicyType.POD_CLEANUP, self.PARAMS)
        with patch.object(k8s, "list_pods", return_value=pods) as lp, patch.object(k8s, "delete_pod") as delete:
            r = pod_actions.execute(ExecutionResult(execution_id="E", policy=policy), policy)
        return r, delete, lp

    def test_deletes_only_approved_still_finished(self):
        pods = [_pod("done", "Succeeded"), _pod("bad", "Failed"),
                _pod("back", "Running"),
                _pod("new", "Failed"),
                _pod("bad2", "Failed", uid="uid-bad", deleting=True)]
        r, delete, lp = self._run(pods)
        lp.assert_called_once_with(namespace="aae-test")
        self.assertEqual(sorted(c.args[0] for c in delete.call_args_list), ["bad", "done"])
        self.assertEqual({c.kwargs["uid"] for c in delete.call_args_list}, {"uid-done", "uid-bad"})
        self.assertEqual((r.status, r.result["action"], r.result["mode"]), (HealStatus.SUCCESS, "pod_cleanup", "live"))

    def test_recreated_name_with_new_uid_is_not_deleted(self):
        r, delete, _ = self._run([_pod("done", "Succeeded", uid="uid-other")])
        delete.assert_not_called()
        self.assertIn("NO_CANDIDATES", r.result["reason"])

    def test_node_scope_unchanged(self):
        policy = _policy(PolicyType.POD_CLEANUP, {}, node="gpu-worker-01")
        with patch.object(k8s, "list_pods", return_value=[_pod("s", "Succeeded"), _pod("f", "Failed")]) as lp, \
             patch.object(k8s, "delete_pod") as delete:
            pod_actions.execute(ExecutionResult(execution_id="E", policy=policy), policy)
        lp.assert_called_once_with(namespace=None, node_name="gpu-worker-01")
        self.assertEqual([c.args[0] for c in delete.call_args_list], ["s"])


class TestJobCleanup(unittest.TestCase):

    PARAMS = {"item": "#68", "step": "2b", "jobs": [{"name": "j-ok", "uid": "uid-j-ok"}, {"name": "j-fail", "uid": "uid-j-fail"},
                                                     {"name": "j-gone", "uid": "uid-j-gone"}, {"name": "j-re", "uid": "uid-j-re"},
                                                     {"name": "j-run", "uid": "uid-j-run"}, {"name": "j-del", "uid": "uid-j-del"}]}
    OBJS = {"j-ok": _job("j-ok", "Complete"), "j-fail": _job("j-fail", "Failed"), "j-gone": None,
            "j-re": _job("j-re", "Complete", uid="uid-other"),
            "j-run": _job("j-run"), "j-del": _job("j-del", "Complete", deleting=True)}

    def _get(self, kind, ns, name):
        return self.OBJS.get(name)

    def test_plan_keeps_only_approved_uids_still_finished(self):
        policy = _policy(PolicyType.JOB_CLEANUP, self.PARAMS, node="aae-test/Job/finished")
        with patch.object(workloads, "get", side_effect=self._get):
            ops, targets, extra = orchestrated._plan(policy)
        self.assertEqual([(o["op"], o["kind"], o["name"], o["propagation"]) for o in ops], [("delete", "Job", "j-ok", "Background")])
        self.assertEqual([(t["ref"], t["field"], t["before"], t["after"], t["uid"]) for t in targets],
                         [("aae-test/Job/j-ok", "deleted", {"status": "Complete"}, "deleted", "uid-j-ok")])
        self.assertEqual(extra, {})

    def test_nothing_left_is_no_candidates(self):
        policy = _policy(PolicyType.JOB_CLEANUP, {"jobs": [{"name": "j-gone", "uid": "uid-j-gone"}]}, node="aae-test/Job/finished")
        with patch.object(workloads, "get", side_effect=self._get):
            r = orchestrated.request(ExecutionResult(execution_id="E", policy=policy), policy)
        self.assertEqual((r.status, r.result["mode"]), (HealStatus.SUCCESS, "none"))
        self.assertIn("NO_CANDIDATES", r.result["reason"])

    def test_check_deleted(self):
        t = {"kind": "Job", "namespace": "aae-test", "name": "j-ok", "uid": "uid-j-ok", "field": "deleted", "after": "deleted"}
        for obj, ok in ((None, True), (_job("j-ok", "Complete"), False), (_job("j-ok", uid="uid-new"), True)):
            with self.subTest(obj=obj):
                with patch.object(workloads, "get", return_value=obj):
                    self.assertEqual(workload_actions.check(t), ok)

    def test_registered_as_orchestrated_and_verified_as_workload(self):
        self.assertIn(PolicyType.JOB_CLEANUP, orchestrated.TYPES)
        self.assertIn(PolicyType.JOB_CLEANUP, workload_actions.TYPES)
        self.assertNotIn(PolicyType.JOB_CLEANUP, workload_actions.DIRECT)


class TestMaintenanceCordon(unittest.TestCase):

    def setUp(self):
        aa.clear(); gateway.clear_store()

    def tearDown(self):
        aa.clear(); gateway.clear_store()

    def _run(self, busy, params=None):
        policy = PolicyCandidate(policy_id="POL-M", policy_type=PolicyType.NODE_CORDON, risk_level=RiskLevel.HIGH,
                                 trigger_rule="RULE-GPU-XID-WARNING", description="t", target_node="gpu-worker-01",
                                 action_params={"item": "#4", "step": "3a", "require_no_gpu_pods": True} if params is None else params)
        gateway.submit(policy)
        gateway.approve("POL-M", approved_by="t")
        with patch.object(node_scaling, "running_gpu_pods", return_value=list(busy)) as rg, \
             patch.object(k8s, "cordon_node") as cordon:
            r = executor.execute(gateway.get("POL-M"))
        return r, cordon, rg

    def test_cordons_when_no_gpu_work(self):
        r, cordon, rg = self._run([])
        cordon.assert_called_once_with("gpu-worker-01")
        rg.assert_called_once_with("gpu-worker-01")
        self.assertEqual(r.result["cordoned_node"], "gpu-worker-01")

    def test_skips_when_gpu_work_started(self):
        r, cordon, _ = self._run(["ml/train-0"])
        cordon.assert_not_called()
        self.assertEqual((r.status, r.result["mode"]), (HealStatus.SUCCESS, "none"))
        self.assertIn("ml/train-0", r.result["reason"])
        with patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0), patch.object(k8s, "get_node", return_value=None):
            v = validator._verify_node_cordon(r, "gpu-worker-01")
        self.assertEqual((v.status, v.result["verify_note"]), (HealStatus.VERIFIED, "no_state_change_expected"))

    def test_plain_cordon_does_not_check_gpu_work(self):
        _, cordon, rg = self._run(["ml/train-0"], params={})
        rg.assert_not_called()
        cordon.assert_called_once_with("gpu-worker-01")

    def test_manual_rollback_refused_when_it_did_not_cordon(self):
        policy = PolicyCandidate(policy_id="POL-R", policy_type=PolicyType.NODE_CORDON, risk_level=RiskLevel.HIGH,
                                 trigger_rule="t", description="t", target_node="gpu-worker-01",
                                 execution={"action": "node_cordon", "mode": "none"})
        gateway.submit(policy)
        with patch.object(k8s, "uncordon_node") as uncordon:
            r = executor.rollback_policy(policy, "t", PolicyStatus.VERIFIED)
        uncordon.assert_not_called()
        self.assertEqual(r.status, HealStatus.FAILED)
        self.assertIn("cordon하지 않았다", r.error)


if __name__ == "__main__":
    unittest.main()
