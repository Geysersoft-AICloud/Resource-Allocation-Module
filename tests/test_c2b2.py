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
from src.heal import executor, validator
from src.k8s import client as k8s, workloads
from src.models import (
    ExecutionResult, HealStatus, NodeResource, PodInfo, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel,
)


def _fire(node, items, anomaly_type="RULE-GPU-XID-FATAL", episode=None, virtual=False):
    ev = {"manual_items": list(items)}
    if virtual:
        ev["virtual"] = True
    aa.observe({"anomaly_id": f"{anomaly_type}-{node}", "anomaly_type": anomaly_type, "severity": "critical", "node_id": node,
                "episode_id": episode or f"ep-{node}-{anomaly_type}", "status": "firing", "evidence": ev})


def _node(name="gpu-worker-01", unschedulable=False):
    return NodeResource(name=name, cpu_allocatable="4", memory_allocatable="16Gi", gpu_allocatable=1, ready=True,
                        unschedulable=unschedulable)


def _pod(name, node="gpu-worker-01", ready=False, owner=("StatefulSet", "db"), uid=None, phase="Running", deleting=False):
    return PodInfo(name=name, namespace="aae-test", node_name=node, phase=phase, uid=uid or f"uid-{name}", ready=ready,
                   owner_kind=owner[0], owner_name=owner[1], deleting=deleting)


def _event(rule, items, node_id, **ev):
    return {"anomaly_id": f"{rule}-x", "anomaly_type": rule, "severity": "warning", "node_id": node_id, "rule_id": rule,
            "description": "테스트", "evidence": {"manual_items": list(items), **ev}, "status": "firing", "episode_id": "ep-main"}


def _sts_event():
    return _event("RULE-K8S-REPLICAS-MISMATCH", ["#46"], "aae-test/StatefulSet/db",
                  entity_kind="StatefulSet", entity_name="db", namespace="aae-test")


def _only(policies, ptype):
    return [p for p in policies if p.policy_type == ptype]


class _Clean(unittest.TestCase):
    def setUp(self):
        aa.clear(); gateway.clear_store()

    def tearDown(self):
        aa.clear(); gateway.clear_store()


class TestNodeFaults(_Clean):

    def test_items_recorded_and_fault_items_only(self):
        _fire("gpu-worker-01", ["#1"])
        _fire("gpu-worker-01", ["#8"], "ALERT-GPU-LOW-UTIL")
        _fire("gpu-worker-01", ["#6"], "RULE-GPU-THROTTLE")
        _fire("gpu-worker-01", [], "ALERT-GPU-XID-CRITICAL")
        _fire("gpu-worker-01", ["#27"], "RULE-K8S-NODE-NOTREADY", virtual=True)
        _fire("gpu-worker-02", ["#28"], "RULE-K8S-NODE-NETWORK-UNAVAILABLE")
        self.assertEqual(aa.snapshot("gpu-worker-01")[0]["items"], ["#1"])
        self.assertEqual(step_policies.node_faults("gpu-worker-01"), ["#1 RULE-GPU-XID-FATAL"])
        self.assertEqual(step_policies.node_faults("gpu-worker-02"), ["#28 RULE-K8S-NODE-NETWORK-UNAVAILABLE"])

    def test_items_from_comma_string(self):
        aa.observe({"anomaly_id": "a", "anomaly_type": "RULE-HW-EVENT", "severity": "warning", "node_id": "n", "episode_id": "e",
                    "status": "firing", "evidence": {"manual_items": "#24, #4"}})
        self.assertEqual(aa.snapshot("n")[0]["items"], ["#24", "#4"])

    def test_fault_item_set(self):
        self.assertEqual(sorted(step_policies.NODE_FAULT_ITEMS, key=lambda i: int(i[1:])),
                         ["#1", "#2", "#4", "#5", "#20", "#24", "#27", "#28", "#30", "#33"])


class TestStatefulSetPolicies(_Clean):

    PODS = [_pod("db-0", ready=True), _pod("db-1"),
            _pod("db-2", node="gpu-worker-02"),
            _pod("db-3", node=""), _pod("other-0", owner=("StatefulSet", "other")),
            _pod("db-4", deleting=True), _pod("db-5")]

    def _build(self, event=None, node=None, pods=None):
        with patch.object(k8s, "list_pods", return_value=list(self.PODS if pods is None else pods)) as lp, \
             patch.object(k8s, "get_node", return_value=node or _node()), \
             patch.object(node_scaling, "for_event", return_value=[]):
            policies = build_policies(event or _sts_event())
        return policies, lp

    def test_cordon_and_recreate(self):
        _fire("gpu-worker-01", ["#4"], "RULE-GPU-XID-WARNING")
        policies, lp = self._build()
        lp.assert_called_with(namespace="aae-test")
        [cordon] = _only(policies, PolicyType.NODE_CORDON)
        self.assertEqual((cordon.risk_level, cordon.target_node, cordon.rollback_possible), (RiskLevel.HIGH, "gpu-worker-01", True))
        self.assertEqual(cordon.action_params, {"item": "#46", "step": "3a", "statefulset": "aae-test/db",
                                                "faults": ["#4 RULE-GPU-XID-WARNING"], "recheck": "node_fault"})
        self.assertEqual([p.target_pod for p in _only(policies, PolicyType.POD_RESTART)], ["db-1", "db-5"])
        restart = _only(policies, PolicyType.POD_RESTART)[0]
        self.assertEqual((restart.risk_level, restart.target_node, restart.target_pod, restart.target_namespace),
                         (RiskLevel.MEDIUM, "aae-test/Pod/db-1", "db-1", "aae-test"))
        self.assertEqual(restart.action_params, {"item": "#46", "step": "3b", "node": "gpu-worker-01", "uid": "uid-db-1",
                                                 "faults": ["#4 RULE-GPU-XID-WARNING"], "recheck": "stuck_pod"})
        self.assertIn("3a를 먼저 승인", restart.description)
        self.assertIn(PolicyType.MONITOR_ONLY, [p.policy_type for p in policies])

    def test_already_cordoned_node_gets_only_recreate(self):
        _fire("gpu-worker-01", ["#27"], "RULE-K8S-NODE-NOTREADY")
        policies, _ = self._build(node=_node(unschedulable=True))
        self.assertEqual(_only(policies, PolicyType.NODE_CORDON), [])
        self.assertEqual([p.target_pod for p in _only(policies, PolicyType.POD_RESTART)], ["db-1", "db-5"])

    def test_no_fault_no_step_policies(self):
        _fire("gpu-worker-01", ["#8"], "ALERT-GPU-LOW-UTIL")
        _fire("gpu-worker-01", ["#1"], virtual=True)
        policies, _ = self._build()
        self.assertEqual(_only(policies, PolicyType.NODE_CORDON) + _only(policies, PolicyType.POD_RESTART), [])

    def test_alert_path_uses_statefulset_label(self):
        _fire("gpu-worker-01", ["#2"], "RULE-GPU-DRIVER-RECOVERY")
        ev = _event("RULE-REPLICAS-MISMATCH", ["#46"], "aae-test", labels={"namespace": "aae-test", "statefulset": "db"})
        policies, _ = self._build(event=ev)
        self.assertEqual([p.target_node for p in _only(policies, PolicyType.NODE_CORDON)], ["gpu-worker-01"])
        policies, _ = self._build(event=_event("RULE-REPLICAS-MISMATCH", ["#46"], "aae-test"))
        self.assertEqual(_only(policies, PolicyType.NODE_CORDON), [])


def _rawnode(name, taints=()):
    return {"metadata": {"name": name, "labels": {}}, "spec": {"taints": [{"key": "k", "effect": t} for t in taints]}}


def _rawpod(node, ready=True, scheduled_msg=None, waiting=None, pending_node=None, owner="ds", deleting=False):
    meta = {"name": f"{owner}-{node or pending_node}", "ownerReferences": [{"kind": "DaemonSet", "name": owner, "controller": True}]}
    if deleting:
        meta["deletionTimestamp"] = "x"
    spec = {"nodeName": node} if node else {"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
        "nodeSelectorTerms": [{"matchFields": [{"key": "metadata.name", "operator": "In", "values": [pending_node]}]}]}}}}
    conds = [{"type": "Ready", "status": "True" if ready else "False"}]
    if scheduled_msg:
        conds.append({"type": "PodScheduled", "status": "False", "message": scheduled_msg})
    status = {"phase": "Pending" if scheduled_msg else "Running", "conditions": conds}
    if waiting:
        status["containerStatuses"] = [{"state": {"waiting": {"reason": waiting}}}]
    return {"metadata": meta, "spec": spec, "status": status}


DS = {"metadata": {"name": "ds", "namespace": "aae-test"}, "spec": {"template": {"spec": {}}}}
NODES = [_rawnode("w1"), _rawnode("w2"), _rawnode("w3"), _rawnode("w4"), _rawnode("w5"), _rawnode("cp", taints=("NoSchedule",))]
PODS = [_rawpod("w1"),
        _rawpod("w2", ready=False, waiting="CrashLoopBackOff"),
        _rawpod(None, ready=False, scheduled_msg="0/5 nodes are available: 1 Insufficient cpu.", pending_node="w3"),
        _rawpod(None, ready=False, scheduled_msg="0/5 nodes are available: 1 node(s) didn't have free ports for the requested pod ports.",
                pending_node="w5"),
        _rawpod("w4", owner="other")]


def _fake(nodes=NODES, pods=PODS):
    def fake(path, params=None):
        return list(nodes) if path == "/api/v1/nodes" else list(pods)
    return fake


class TestDaemonSetPolicies(_Clean):

    def _rows(self, **kw):
        with patch.object(workloads, "get", return_value=DS), patch.object(k8s, "list_all", side_effect=_fake(**kw)):
            return step_policies.daemonset_nodes("aae-test", "ds")

    def test_cause_classification(self):
        rows, total = self._rows()
        self.assertEqual(total, 5)
        self.assertEqual([(r["node"], r["shortage"], r["reason"]) for r in rows], [
            ("w2", False, "CrashLoopBackOff"),
            ("w3", True, "0/5 nodes are available: 1 Insufficient cpu."),
            ("w4", None, "Pod 없음"),
            ("w5", False, "0/5 nodes are available: 1 node(s) didn't have free ports for the requested pod ports.")])

    def _build(self, event, cordoned=(), **kw):
        with patch.object(workloads, "get", return_value=DS), patch.object(k8s, "list_all", side_effect=_fake(**kw)), \
             patch.object(k8s, "get_node", side_effect=lambda n: _node(n, unschedulable=n in cordoned)), \
             patch.object(node_scaling, "for_event", return_value=[]):
            return build_policies(event)

    def test_cordon_only_non_shortage_node(self):
        ev = _event("RULE-K8S-ROLLOUT-STUCK", ["#51"], "aae-test/DaemonSet/ds", entity_kind="DaemonSet", entity_name="ds", namespace="aae-test")
        self.assertEqual([p.target_node for p in _only(self._build(ev), PolicyType.NODE_CORDON)], ["w2", "w5"])
        self.assertEqual([p.target_node for p in _only(self._build(ev, cordoned=("w2",)), PolicyType.NODE_CORDON)], ["w5"])
        p = _only(self._build(ev), PolicyType.NODE_CORDON)[0]
        self.assertEqual((p.risk_level, p.target_node), (RiskLevel.HIGH, "w2"))
        self.assertEqual(p.action_params, {"item": "#51", "step": "3b", "daemonset": "aae-test/ds", "pod": "ds-w2",
                                           "reason": "CrashLoopBackOff", "recheck": "daemonset_node"})
        self.assertIn("다른 노드 1곳은 준비됨", p.description)

    def test_failing_everywhere_is_not_a_node_problem(self):
        bad = [_rawpod(n, ready=False, waiting="ImagePullBackOff") for n in ("w1", "w2", "w3", "w4", "w5")]
        ev = _event("RULE-K8S-ROLLOUT-STUCK", ["#51"], "aae-test/DaemonSet/ds", entity_kind="DaemonSet", entity_name="ds", namespace="aae-test")
        self.assertEqual(_only(self._build(ev, pods=bad), PolicyType.NODE_CORDON), [])

    def test_alert_path_label_and_statefulset_rollout_untouched(self):
        ev = _event("RULE-ROLLOUT-STUCK", ["#51"], "aae-test", labels={"namespace": "aae-test", "daemonset": "ds"})
        self.assertEqual([p.target_node for p in _only(self._build(ev), PolicyType.NODE_CORDON)], ["w2", "w5"])
        sts = _event("RULE-K8S-ROLLOUT-STUCK", ["#50"], "aae-test/StatefulSet/db", entity_kind="StatefulSet", entity_name="db")
        self.assertEqual(_only(self._build(sts), PolicyType.NODE_CORDON), [])


def _policy(ptype, target, params, pod=None):
    return PolicyCandidate(policy_id="POL-T", policy_type=ptype, risk_level=RiskLevel.HIGH, trigger_rule="t", description="t",
                           target_node=target, target_pod=pod, target_namespace="aae-test", action_params=params)


class TestRecheck(_Clean):

    def test_node_fault(self):
        p = _policy(PolicyType.NODE_CORDON, "gpu-worker-01", {"recheck": "node_fault"})
        self.assertIn("더는 활성이 아니다", step_policies.recheck(p))
        _fire("gpu-worker-01", ["#30"], "RULE-K8S-KUBELET-DOWN")
        self.assertEqual(step_policies.recheck(p), "")

    def test_stuck_pod(self):
        p = _policy(PolicyType.POD_RESTART, "aae-test/Pod/db-1", {"recheck": "stuck_pod", "uid": "uid-db-1", "node": "gpu-worker-01"}, pod="db-1")
        for pod, node, want in ((None, _node(unschedulable=True), "없다"),
                                (_pod("db-1", uid="uid-new"), _node(unschedulable=True), "없다"),
                                (_pod("db-1", ready=True), _node(unschedulable=True), "준비됐다"),
                                (_pod("db-1"), _node(), "3a cordon을 먼저"),
                                (_pod("db-1"), _node(unschedulable=True), "")):
            with self.subTest(want=want):
                with patch.object(k8s, "get_pod", return_value=pod), patch.object(k8s, "get_node", return_value=node):
                    got = step_policies.recheck(p)
                self.assertTrue(got == "" if want == "" else want in got, got)

    def test_daemonset_node(self):
        def run(target, pods=PODS):
            p = _policy(PolicyType.NODE_CORDON, target, {"recheck": "daemonset_node", "daemonset": "aae-test/ds"})
            with patch.object(workloads, "get", return_value=DS), patch.object(k8s, "list_all", side_effect=_fake(pods=pods)):
                return step_policies.recheck(p)
        self.assertEqual(run("w2"), "")
        self.assertIn("이제 준비됐다", run("w1"))
        self.assertIn("자원 부족이거나 알 수 없다", run("w3"))
        self.assertIn("자원 부족이거나 알 수 없다", run("w4"))
        self.assertIn("모든 노드에서", run("w2", pods=[_rawpod(n, ready=False, waiting="X") for n in ("w1", "w2", "w3", "w4", "w5")]))


class TestExecution(_Clean):

    def _run(self, policy, why):
        gateway.submit(policy)
        gateway.approve(policy.policy_id, approved_by="t")
        with patch.object(step_policies, "recheck", return_value=why) as rc, patch.object(k8s, "cordon_node") as cordon, \
             patch.object(k8s, "get_pod", return_value=_pod("db-1", node="gpu-worker-01")), patch.object(k8s, "delete_pod") as delete:
            r = executor.execute(gateway.get(policy.policy_id))
        rc.assert_called_once()
        return r, cordon, delete

    def test_cordon_skipped_or_done(self):
        r, cordon, _ = self._run(_policy(PolicyType.NODE_CORDON, "gpu-worker-01", {"recheck": "node_fault"}), "장애가 풀렸다")
        cordon.assert_not_called()
        self.assertEqual((r.status, r.result["mode"]), (HealStatus.SUCCESS, "none"))
        self.assertIn("장애가 풀렸다", r.result["reason"])
        gateway.clear_store()
        r, cordon, _ = self._run(_policy(PolicyType.NODE_CORDON, "gpu-worker-01", {"recheck": "node_fault"}), "")
        cordon.assert_called_once_with("gpu-worker-01")

    def test_restart_skipped_then_verified_without_change(self):
        p = _policy(PolicyType.POD_RESTART, "aae-test/Pod/db-1", {"recheck": "stuck_pod"}, pod="db-1")
        r, _, delete = self._run(p, "3a cordon을 먼저 승인해야")
        delete.assert_not_called()
        self.assertEqual(r.result["mode"], "none")
        with patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0), patch.object(k8s, "list_pods", return_value=[]):
            v = validator.verify(r)
        self.assertEqual((v.status, v.result["verify_note"]), (HealStatus.VERIFIED, "no_state_change_expected"))

    def test_restart_deletes_with_uid(self):
        p = _policy(PolicyType.POD_RESTART, "aae-test/Pod/db-1", {"recheck": "stuck_pod"}, pod="db-1")
        r, _, delete = self._run(p, "")
        delete.assert_called_once_with("db-1", "aae-test", uid="uid-db-1")
        self.assertEqual(r.result["deleted_pod_uid"], "uid-db-1")

    def test_cordon_that_did_nothing_cannot_be_rolled_back(self):
        policy = _policy(PolicyType.NODE_CORDON, "gpu-worker-01", {"recheck": "node_fault"})
        policy.execution = {"action": "node_cordon", "mode": "none"}
        gateway.submit(policy)
        with patch.object(k8s, "uncordon_node") as uncordon:
            r = executor.rollback_policy(policy, "t", PolicyStatus.VERIFIED)
        uncordon.assert_not_called()
        self.assertEqual(r.status, HealStatus.FAILED)


if __name__ == "__main__":
    unittest.main()
