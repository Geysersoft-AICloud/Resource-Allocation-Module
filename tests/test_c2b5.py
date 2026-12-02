import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from unittest.mock import patch

from src import config
from src.dpe import node_scaling, step_policies
from src.dpe.event_handler import build_policies
from src.heal import orchestrated, pod_actions, validator, workload_actions
from src.k8s import client as k8s, workloads
from src.models import ExecutionResult, HealStatus, PodInfo, PolicyCandidate, PolicyType, RiskLevel

GI, MI = 2 ** 30, 2 ** 20


def _quota(name, hard, used, ns="aae-test", uid=None, deleting=False):
    meta = {"name": name, "namespace": ns, "uid": uid or f"uid-{name}"}
    if deleting:
        meta["deletionTimestamp"] = "2026-10-17T00:00:00Z"
    return {"metadata": meta, "spec": {"hard": dict(hard)}, "status": {"used": dict(used)}}


def _node(name, cpu="4", mem="16Gi", ready="True", unschedulable=False, taints=(), pressure="False"):
    return {"metadata": {"name": name}, "spec": {"unschedulable": unschedulable, "taints": [{"effect": t} for t in taints]},
            "status": {"allocatable": {"cpu": cpu, "memory": mem},
                       "conditions": [{"type": "Ready", "status": ready}, {"type": "MemoryPressure", "status": pressure}]}}


NODES = [_node("gpu-worker-01"), _node("gpu-worker-02"), _node("k3s-control", cpu="2", mem="8Gi", taints=("NoSchedule",))]
OVER = _quota("aae-inject-quota-overcommit", {"requests.cpu": "100", "requests.memory": "500Gi"}, {"requests.cpu": "0", "requests.memory": "0"})
TEST_Q = _quota("aae-test-quota", {"requests.cpu": "1", "requests.memory": "1Gi", "limits.cpu": "2", "pods": "10"},
                {"requests.cpu": "10m", "requests.memory": "32Mi", "limits.cpu": "100m", "pods": "1"})


def _fake_list_all(nodes=NODES, quotas=(OVER, TEST_Q), pods=()):
    def fake(path, params=None):
        if path == "/api/v1/nodes":
            return list(nodes)
        if path == "/api/v1/resourcequotas":
            return list(quotas)
        if path == "/api/v1/pods":
            return list(pods)
        raise AssertionError(path)
    return fake


def _event(rule, items, node_id, **ev):
    return {"anomaly_id": f"{rule}-x", "anomaly_type": rule, "severity": "warning", "node_id": node_id, "rule_id": rule,
            "description": "테스트", "evidence": {"manual_items": list(items), **ev}, "status": "firing", "episode_id": "ep-1"}


def _overcommit(item):
    family = {"#64": "cpu", "#65": "memory"}[item]
    return _event("RULE-K8S-QUOTA-OVERCOMMIT", [item], f"Cluster/{family}", entity_kind="Cluster", entity_name=family, namespace="")


def _build(event, **fake):
    with patch.object(k8s, "list_all", side_effect=_fake_list_all(**fake)), \
         patch.object(node_scaling, "for_event", return_value=[]):
        return build_policies(event)


def _only(policies, ptype):
    found = [p for p in policies if p.policy_type == ptype]
    return found[0] if len(found) == 1 else None


class TestReclaimPlan(unittest.TestCase):

    CPU = ("cpu", "requests.cpu")

    def test_proposal_example_cpu(self):
        changes, total, after = step_policies.reclaim_plan("cpu", self.CPU, [OVER, TEST_Q], 12000)
        self.assertEqual(changes, [{"namespace": "aae-test", "name": "aae-inject-quota-overcommit", "uid": "uid-aae-inject-quota-overcommit",
                                    "resource": "requests.cpu", "before": "100", "used": "0", "after": "11000m"}])
        self.assertEqual((total, after), (101000, 12000))

    def test_memory_rounds_down_to_mi_within_target(self):
        target = 38.13 * GI * 1.2
        changes, total, after = step_policies.reclaim_plan("memory", ("memory", "requests.memory"), [OVER, TEST_Q], target)
        self.assertEqual([c["name"] for c in changes], ["aae-inject-quota-overcommit"])
        self.assertTrue(changes[0]["after"].endswith("Mi"))
        self.assertAlmostEqual(int(changes[0]["after"][:-2]) * MI + 1 * GI, after, places=0)
        self.assertTrue(target - MI < after <= target)

    def test_largest_unused_first_and_floor_kept(self):
        a = _quota("a", {"requests.cpu": "10"}, {"requests.cpu": "8"})
        b = _quota("b", {"requests.cpu": "6"}, {"requests.cpu": "1"})
        changes, total, after = step_policies.reclaim_plan("cpu", self.CPU, [a, b], 10000)
        self.assertEqual([(c["name"], c["after"]) for c in changes], [("b", "1200m"), ("a", "9600m")])
        self.assertEqual((total, after), (16000, 10800))

    def test_stops_at_target_even_if_next_quota_is_not_mi_aligned(self):
        a = _quota("a", {"requests.memory": "10Gi"}, {"requests.memory": "0"})
        b = _quota("b", {"requests.memory": "1G"}, {"requests.memory": "0"})
        changes, total, after = step_policies.reclaim_plan("memory", ("memory", "requests.memory"), [a, b], 5 * GI + 10 ** 9)
        self.assertEqual([(c["name"], c["after"]) for c in changes], [("a", "5120Mi")])
        self.assertEqual(after, 5 * GI + 10 ** 9)

    def test_nothing_reducible_or_already_under_target(self):
        at_floor = _quota("f", {"requests.cpu": "1200m"}, {"requests.cpu": "1"})
        self.assertEqual(step_policies.reclaim_plan("cpu", self.CPU, [at_floor], 100)[0], [])
        self.assertEqual(step_policies.reclaim_plan("cpu", self.CPU, [OVER], 200000)[0], [])

    def test_unknown_used_and_deleting_counted_not_reduced(self):
        fresh = _quota("fresh", {"requests.cpu": "50"}, {})
        going = _quota("going", {"requests.cpu": "50"}, {"requests.cpu": "0"}, deleting=True)
        changes, total, after = step_policies.reclaim_plan("cpu", self.CPU, [fresh, going, TEST_Q], 12000)
        self.assertEqual(total, 101000)
        self.assertEqual([c["name"] for c in changes], ["aae-test-quota"])
        self.assertEqual(changes[0]["after"], "12m")

    def test_cpu_alias_key_counted_and_reduced_separately(self):
        q = _quota("both", {"cpu": "20", "requests.cpu": "20"}, {"cpu": "1", "requests.cpu": "1"})
        changes, total, after = step_policies.reclaim_plan("cpu", step_policies.RECLAIM_RESOURCES["#64"][1], [q], 12000)
        self.assertEqual(total, 40000)
        self.assertEqual([(c["resource"], c["after"]) for c in changes], [("cpu", "1200m"), ("requests.cpu", "10800m")])
        self.assertEqual(after, 12000)


class TestReclaimPolicy(unittest.TestCase):

    def test_64_policy(self):
        policies = _build(_overcommit("#64"))
        p = _only(policies, PolicyType.QUOTA_RECLAIM)
        self.assertEqual((p.risk_level, p.target_node, p.target_namespace, p.rollback_possible),
                         (RiskLevel.HIGH, "Cluster/ResourceQuota/cpu", "", False))
        params = p.action_params
        self.assertEqual((params["item"], params["step"], params["resource"], params["allocatable"], params["target"],
                          params["total_before"], params["total_after"], params["shortfall"]),
                         ("#64", "2", "cpu", "10코어", "12코어", "101코어", "12코어", ""))
        self.assertEqual([(q["name"], q["resource"], q["after"]) for q in params["quotas"]],
                         [("aae-inject-quota-overcommit", "requests.cpu", "11000m")])
        self.assertIn("requests.cpu 100→11000m", p.description)
        self.assertNotIn("목표 미달", p.description)
        self.assertIn(PolicyType.MONITOR_ONLY, [x.policy_type for x in policies])

    def test_65_policy_targets_memory_keys(self):
        p = _only(_build(_overcommit("#65")), PolicyType.QUOTA_RECLAIM)
        self.assertEqual((p.target_node, p.action_params["resource"]), ("Cluster/ResourceQuota/memory", "memory"))
        self.assertEqual([q["resource"] for q in p.action_params["quotas"]], ["requests.memory"])

    def test_shortfall_is_recorded(self):
        heavy = _quota("heavy", {"requests.cpu": "200"}, {"requests.cpu": "90"})
        p = _only(_build(_overcommit("#64"), quotas=(heavy,)), PolicyType.QUOTA_RECLAIM)
        self.assertEqual(p.action_params["quotas"][0]["after"], "108000m")
        self.assertEqual(p.action_params["shortfall"], "96코어")
        self.assertIn("목표 미달", p.description)

    def test_no_policy_when_nothing_reducible_or_k8s_fails(self):
        at_floor = _quota("f", {"requests.cpu": "100"}, {"requests.cpu": "100"})
        self.assertIsNone(_only(_build(_overcommit("#64"), quotas=(at_floor,)), PolicyType.QUOTA_RECLAIM))
        with patch.object(k8s, "list_all", side_effect=k8s.K8sApiError("down")), patch.object(node_scaling, "for_event", return_value=[]):
            policies = build_policies(_overcommit("#64"))
        self.assertIsNone(_only(policies, PolicyType.QUOTA_RECLAIM))
        self.assertIn(PolicyType.MONITOR_ONLY, [x.policy_type for x in policies])

    def test_needs_one_item_and_real_state(self):
        for ev in (_event("RULE-K8S-QUOTA-OVERCOMMIT", ["#64", "#65"], "Cluster/cpu"),
                   _event("RULE-K8S-QUOTA-OVERCOMMIT", ["#64"], "Cluster/cpu", virtual=True)):
            with self.subTest(ev=ev["evidence"]):
                self.assertIsNone(_only(_build(ev), PolicyType.QUOTA_RECLAIM))


def _policy(ptype, params, node="Cluster/ResourceQuota/cpu"):
    return PolicyCandidate(policy_id="POL-X", policy_type=ptype, risk_level=RiskLevel.HIGH, trigger_rule="RULE-TEST",
                           description="t", target_node=node, target_namespace="", rollback_possible=False, action_params=params)


class TestReclaimExecute(unittest.TestCase):

    APPROVED = [{"namespace": "aae-test", "name": "over", "uid": "uid-over", "resource": "requests.cpu", "before": "100", "after": "11000m"},
                {"namespace": "aae-test", "name": "over", "uid": "uid-over", "resource": "cpu", "before": "20", "after": "1000m"},
                {"namespace": "t2", "name": "grown", "uid": "uid-grown", "resource": "requests.cpu", "before": "50", "after": "2000m"},
                {"namespace": "t3", "name": "edited", "uid": "uid-edited", "resource": "requests.cpu", "before": "50", "after": "2000m"},
                {"namespace": "t4", "name": "recreated", "uid": "uid-old", "resource": "requests.cpu", "before": "50", "after": "2000m"},
                {"namespace": "t5", "name": "full", "uid": "uid-full", "resource": "requests.cpu", "before": "50", "after": "2000m"}]
    OBJS = {"over": _quota("over", {"requests.cpu": "100000m", "cpu": "20", "pods": "10"}, {"requests.cpu": "0", "cpu": "0"}),
            "grown": _quota("grown", {"requests.cpu": "50"}, {"requests.cpu": "5"}, ns="t2"),
            "edited": _quota("edited", {"requests.cpu": "40"}, {"requests.cpu": "0"}, ns="t3"),
            "recreated": _quota("recreated", {"requests.cpu": "50"}, {"requests.cpu": "0"}, ns="t4"),
            "full": _quota("full", {"requests.cpu": "50"}, {"requests.cpu": "45"}, ns="t5")}

    def _get(self, kind, ns, name):
        return self.OBJS.get(name)

    def test_plan_rechecks_each_quota(self):
        policy = _policy(PolicyType.QUOTA_RECLAIM, {"quotas": self.APPROVED})
        with patch.object(workloads, "get", side_effect=self._get):
            ops, targets, extra = orchestrated._plan(policy)
        self.assertEqual([(o["op"], o["ref"], o["body"], o["json_patch"]) for o in ops], [
            ("patch", "aae-test/ResourceQuota/over", {"spec": {"hard": {"requests.cpu": "11000m", "cpu": "1000m"}}}, False),
            ("patch", "t2/ResourceQuota/grown", {"spec": {"hard": {"requests.cpu": "6000m"}}}, False),
        ])
        self.assertEqual(targets[0]["before"], {"requests.cpu": "100000m", "cpu": "20"})
        self.assertEqual((targets[0]["field"], targets[0]["used"]), ("spec.hard", {"requests.cpu": "0", "cpu": "0"}))
        self.assertNotIn("body", targets[0])
        self.assertEqual(extra, {})

    def test_nothing_left_is_no_candidates(self):
        policy = _policy(PolicyType.QUOTA_RECLAIM, {"quotas": self.APPROVED[3:]})
        with patch.object(workloads, "get", side_effect=self._get):
            r = orchestrated.request(ExecutionResult(execution_id="E", policy=policy), policy)
        self.assertEqual((r.status, r.result["mode"]), (HealStatus.SUCCESS, "none"))
        self.assertIn("NO_CANDIDATES", r.result["reason"])

    def test_verified_by_hard_values(self):
        t = {"kind": "ResourceQuota", "namespace": "aae-test", "name": "over", "field": "spec.hard",
             "after": {"requests.cpu": "11000m"}, "mode": "live"}
        for hard, ok in (({"requests.cpu": "11"}, True), ({"requests.cpu": "100"}, False)):
            with self.subTest(hard=hard):
                with patch.object(workloads, "get", return_value=_quota("over", hard, {})):
                    self.assertEqual(workload_actions.check(t), ok)

    def test_registered(self):
        self.assertIn(PolicyType.QUOTA_RECLAIM, orchestrated.TYPES)
        self.assertIn(PolicyType.QUOTA_RECLAIM, workload_actions.TYPES)
        self.assertNotIn(PolicyType.QUOTA_RECLAIM, workload_actions.DIRECT)


def _rawpod(name, prio=0, qos="Burstable", owner="ReplicaSet", ns="ml", phase="Running", deleting=False, uid=None):
    meta = {"name": name, "namespace": ns, "uid": uid or f"uid-{name}"}
    if owner:
        meta["ownerReferences"] = [{"kind": owner, "name": f"{name}-owner", "controller": True}]
    if deleting:
        meta["deletionTimestamp"] = "2026-10-17T00:00:00Z"
    return {"metadata": meta, "spec": {"priority": prio}, "status": {"phase": phase, "qosClass": qos}}


RAW = [_rawpod("be", qos="BestEffort"), _rawpod("low", prio=-100), _rawpod("low-g", prio=-100, qos="Guaranteed"),
       _rawpod("normal"),
       _rawpod("high-be", prio=1000, qos="BestEffort"),
       _rawpod("ds", prio=-100, owner="DaemonSet"), _rawpod("static", qos="BestEffort", owner="Node"),
       _rawpod("bare", qos="BestEffort", owner=None), _rawpod("sys", prio=2000000000, qos="BestEffort", ns="kube-system"),
       _rawpod("done", qos="BestEffort", phase="Succeeded"), _rawpod("going", qos="BestEffort", deleting=True),
       _rawpod("be-a", qos="BestEffort", ns="aa")]


class TestLowPriority(unittest.TestCase):

    def test_selection_and_order(self):
        with patch.object(k8s, "list_all", side_effect=_fake_list_all(pods=RAW)) as la:
            pods = step_policies.low_priority_pods("gpu-worker-01")
        la.assert_called_once_with("/api/v1/pods", {"fieldSelector": "spec.nodeName=gpu-worker-01"})
        self.assertEqual([p["name"] for p in pods], ["low", "low-g", "be-a", "be"])
        self.assertEqual(pods[0], {"namespace": "ml", "name": "low", "uid": "uid-low", "priority": -100, "qos": "Burstable",
                                   "owner_kind": "ReplicaSet", "owner_name": "low-owner"})

    def test_destinations(self):
        nodes = NODES + [_node("cordoned", unschedulable=True), _node("down", ready="False"), _node("pressed", pressure="True"),
                         _node("prefer", taints=("PreferNoSchedule",)), _node("noexec", taints=("NoExecute",))]
        with patch.object(k8s, "list_all", side_effect=_fake_list_all(nodes=nodes)):
            self.assertEqual(step_policies.migration_destinations("gpu-worker-01"), ["gpu-worker-02", "prefer"])

    def _mem_event(self, rule="RULE-K8S-NODE-MEMORY-PRESSURE"):
        return _event(rule, ["#31"], "gpu-worker-01", entity_kind="Node", entity_name="gpu-worker-01", condition="MemoryPressure")

    def test_policy_from_state_collector_and_alert_paths(self):
        for rule in ("RULE-K8S-NODE-MEMORY-PRESSURE", "RULE-NODE-PRESSURE"):
            with self.subTest(rule=rule):
                p = _only(_build(self._mem_event(rule), pods=RAW), PolicyType.LOW_PRIORITY_EVICT)
                self.assertEqual((p.risk_level, p.target_node, p.target_namespace), (RiskLevel.HIGH, "gpu-worker-01", ""))
                self.assertEqual((p.action_params["item"], p.action_params["step"], p.action_params["destinations"]),
                                 ("#31", "2", ["gpu-worker-02"]))
                self.assertEqual([t["name"] for t in p.action_params["pods"]], ["low", "low-g", "be-a", "be"])
                self.assertIn("gpu-worker-02", p.description)

    def test_no_policy_without_low_pods_or_destination(self):
        lonely = [_node("gpu-worker-01"), _node("gpu-worker-02", unschedulable=True), NODES[2]]
        for fake in ({"pods": [_rawpod("normal")]}, {"pods": RAW, "nodes": lonely}):
            with self.subTest(fake=list(fake)):
                self.assertIsNone(_only(_build(self._mem_event(), **fake), PolicyType.LOW_PRIORITY_EVICT))

    def test_cap(self):
        with patch.object(config, "ACTION_CLEANUP_MAX_TARGETS", 2):
            p = _only(_build(self._mem_event(), pods=RAW), PolicyType.LOW_PRIORITY_EVICT)
        self.assertEqual([t["name"] for t in p.action_params["pods"]], ["low", "low-g"])
        self.assertIn("나머지 2개", p.description)


def _pod(name, uid=None, phase="Running", deleting=False):
    return PodInfo(name=name, namespace="ml", node_name="gpu-worker-01", phase=phase, uid=uid or f"uid-{name}", deleting=deleting,
                   owner_kind="ReplicaSet", owner_name=f"{name}-rs")


class TestLowPriorityExecute(unittest.TestCase):

    PARAMS = {"item": "#31", "step": "2", "pods": [{"name": "low", "uid": "uid-low"}, {"name": "be", "uid": "uid-be"},
                                                   {"name": "gone", "uid": "uid-gone"}, {"name": "re", "uid": "uid-re"}]}
    PODS = [_pod("low"), _pod("be"), _pod("re", uid="uid-new"), _pod("fresh"), _pod("done", uid="uid-done", phase="Succeeded")]

    def _plan(self, destinations=("gpu-worker-02",)):
        policy = _policy(PolicyType.LOW_PRIORITY_EVICT, self.PARAMS, node="gpu-worker-01")
        with patch.object(k8s, "list_pods", return_value=list(self.PODS)) as lp, \
             patch.object(step_policies, "migration_destinations", return_value=list(destinations)) as md:
            out = orchestrated._plan(policy)
        lp.assert_called_once_with(namespace=None, node_name="gpu-worker-01")
        md.assert_called_once_with("gpu-worker-01")
        return out

    def test_evicts_only_approved_uids(self):
        ops, targets, extra = self._plan()
        self.assertEqual([(o["op"], o["pod"], o["uid"], o["node"]) for o in ops],
                         [("evict", "low", "uid-low", "gpu-worker-01"), ("evict", "be", "uid-be", "gpu-worker-01")])
        self.assertEqual(extra, {"destinations": ["gpu-worker-02"]})
        self.assertEqual([t["after"] for t in targets], ["evicted", "evicted"])

    def test_no_destination_no_request(self):
        with self.assertRaises(pod_actions.NoTarget):
            self._plan(destinations=())

    def test_registered_and_verified_by_uid(self):
        self.assertIn(PolicyType.LOW_PRIORITY_EVICT, orchestrated.EVICT_TYPES)
        policy = _policy(PolicyType.LOW_PRIORITY_EVICT, self.PARAMS, node="gpu-worker-01")
        live = {"namespace": "ml", "pod": "low", "uid": "uid-low", "mode": "live"}
        for pods, ok in (([_pod("low", uid="uid-moved")], True), ([_pod("low")], False)):
            with self.subTest(ok=ok):
                r = ExecutionResult(execution_id="E", policy=policy, status=HealStatus.SUCCESS, result={"targets": [dict(live)]})
                with patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0), patch.object(k8s, "list_pods", return_value=pods):
                    v = validator.verify(r)
                self.assertEqual(v.result["verified"], ok)


if __name__ == "__main__":
    unittest.main()
