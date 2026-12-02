import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from unittest.mock import patch

from src import config
from src.dpe import action_policies, active_anomalies, event_handler, guidance, node_scaling, policy_map, rules
from src.k8s import client as k8s, workloads
from src.models import NodeResource, PodInfo, PolicyType, RiskLevel

NODE = "gpu-worker-01"


def _gpu_pod(name, ns="team-a", owner=("Job", "once")):
    return PodInfo(name=name, namespace=ns, node_name=NODE, phase="Running", gpu_requested=1, owner_kind=owner[0], owner_name=owner[1])


def _event(episode, node=NODE, status="firing", **ev):
    return {"anomaly_id": f"ALERT-{episode}", "anomaly_type": "ALERT-GPU-LOW-UTIL", "severity": "info", "node_id": node,
            "rule_id": "GPULowUtilization", "description": "GPU utilization remained below 5 percent", "evidence": dict(ev),
            "status": status, "episode_id": episode}


def _pending(name, priority, gpu=1):
    res = {"limits": {"nvidia.com/gpu": str(gpu)}} if gpu else {}
    return {"metadata": {"name": name, "namespace": "ml"}, "spec": {"priority": priority, "containers": [{"name": "c", "resources": res}]}}


class _Clean(unittest.TestCase):

    def setUp(self):
        active_anomalies.clear()
        guidance._sent.clear()

    tearDown = setUp


class TestGuideRecipients(_Clean):

    PODS = [_gpu_pod("a-0", owner=("Job", "a")), _gpu_pod("b-0", owner=("Job", "b"))]

    def _guides(self, event, pods=None):
        active_anomalies.observe(event)
        with patch.object(node_scaling, "for_event", return_value=[]), \
             patch.object(k8s, "list_pods", return_value=list(self.PODS if pods is None else pods)), \
             patch.object(k8s, "list_all", return_value=[]), patch.object(k8s, "get_node", return_value=None), \
             patch.object(workloads, "get", return_value={"metadata": {}, "spec": {}}):
            ps = [p for p in event_handler.build_policies(event) if p.policy_type == PolicyType.GUIDE_NOTICE]
        return sorted(t for p in ps for g in p.action_params["guides"] for t in g["to"])

    def test_pod_label_names_only_that_owner(self):
        self.assertEqual(self._guides(_event("e1", pod="a-0", namespace="team-a")), ["team-a · Job/a"])

    def test_pod_label_in_other_namespace_or_gone(self):
        self.assertEqual(self._guides(_event("e1", pod="a-0", namespace="other")), [])
        self.assertEqual(self._guides(_event("e2", pod="gone-0", namespace="team-a")), [])

    def test_no_pod_label_keeps_all_owners(self):
        self.assertEqual(self._guides(_event("e1")), ["team-a · Job/a", "team-a · Job/b"])

    def test_same_owner_not_guided_twice_while_first_episode_is_active(self):
        self.assertEqual(self._guides(_event("pod-ep", pod="a-0", namespace="team-a")), ["team-a · Job/a"])
        self.assertEqual(self._guides(_event("node-ep")), ["team-a · Job/b"])
        self.assertEqual(self._guides(_event("node-ep2")), [])

    def test_order_reversed(self):
        self.assertEqual(self._guides(_event("node-ep")), ["team-a · Job/a", "team-a · Job/b"])
        self.assertEqual(self._guides(_event("pod-ep", pod="a-0", namespace="team-a")), [])

    def test_again_after_first_episode_resolves(self):
        first = _event("pod-ep", pod="a-0", namespace="team-a")
        self._guides(first)
        active_anomalies.observe(dict(first, status="resolved"))
        self.assertEqual(self._guides(_event("node-ep")), ["team-a · Job/a", "team-a · Job/b"])

    def test_same_episode_rebuild_is_not_suppressed(self):
        e = _event("pod-ep", pod="a-0", namespace="team-a")
        self.assertEqual(self._guides(e), ["team-a · Job/a"])
        self.assertEqual(self._guides(e), ["team-a · Job/a"])

    def test_other_node_is_separate(self):
        self._guides(_event("pod-ep", pod="a-0", namespace="team-a"))
        self.assertEqual(self._guides(_event("other-ep", node="gpu-worker-02", pod="a-0", namespace="team-a")), ["team-a · Job/a"])

    def test_without_episode_is_not_remembered(self):
        self._guides(_event("", pod="a-0", namespace="team-a"))
        self.assertEqual(guidance._sent, {})


class TestIdleEvictCondition(_Clean):

    EV = {"pod": "idle-1", "namespace": "aae-test"}

    def _applicable(self, idle, pending=(), list_error=None):
        lst = patch.object(k8s, "list_all", side_effect=list_error) if list_error else patch.object(k8s, "list_all", return_value=list(pending))
        with patch.object(workloads, "get", return_value=idle), lst:
            return action_policies.applicable(policy_map.EVICT_IDLE_POD, dict(self.EV))

    def test_condition(self):
        idle = {"spec": {"priority": 0}}
        self.assertTrue(self._applicable(idle, [_pending("train", 1000)]))
        self.assertFalse(self._applicable(idle, []))
        self.assertFalse(self._applicable(idle, [_pending("same", 0)]))
        self.assertFalse(self._applicable(idle, [_pending("cpu", 1000, gpu=0)]))
        self.assertFalse(self._applicable(None, [_pending("train", 1000)]))
        self.assertFalse(action_policies.applicable(policy_map.EVICT_IDLE_POD, {}))

    def test_unreadable_keeps_the_request(self):
        self.assertTrue(self._applicable({"spec": {"priority": 0}}, list_error=k8s.K8sApiError("연결 실패")))

    def test_record_says_why(self):
        with patch.object(node_scaling, "for_event", return_value=[]), patch.object(k8s, "list_pods", return_value=[]), \
             patch.object(workloads, "get", return_value={"spec": {"priority": 0}}), patch.object(k8s, "list_all", return_value=[]):
            ps = event_handler.build_policies(_event("e1", **self.EV))
        types = [p.policy_type for p in ps]
        self.assertNotIn(PolicyType.IDLE_POD_EVICT, types)
        mon = next(p for p in ps if p.policy_type == PolicyType.MONITOR_ONLY)
        self.assertEqual(mon.risk_level, RiskLevel.LOW)
        self.assertIn("기다리는 GPU Pod가 없어", mon.description)
        with patch.object(node_scaling, "for_event", return_value=[]), patch.object(k8s, "list_pods", return_value=[]), \
             patch.object(workloads, "get", return_value={"spec": {"priority": 0}}), \
             patch.object(k8s, "list_all", return_value=[_pending("train", 1000)]):
            ps = event_handler.build_policies(_event("e2", **self.EV))
        evict = next(p for p in ps if p.policy_type == PolicyType.IDLE_POD_EVICT)
        self.assertEqual((evict.risk_level, evict.target_pod), (RiskLevel.HIGH, "idle-1"))

    def test_other_downgrades_keep_plain_text(self):
        with patch.object(node_scaling, "for_event", return_value=[]), patch.object(k8s, "list_pods", return_value=[]):
            p = event_handler.build_policies(dict(_event("e1"), anomaly_type="RULE-GPU-VRAM-OOM-RISK"))[0]
        self.assertEqual(p.policy_type, PolicyType.MONITOR_ONLY)
        self.assertTrue(p.description.endswith(" - 모니터링을 강화합니다."))


class TestKetiPolling(unittest.TestCase):

    @staticmethod
    def _node(requested, util):
        return NodeResource(name=NODE, ready=True, cpu_allocatable="4", memory_allocatable="16Gi", gpu_allocatable=1, gpu_requested=requested), util

    def _by_type(self, node, util, keti=""):
        with patch.object(config, "KETI_ORCHESTRATOR_URL", keti):
            return {p.policy_type: p for p in rules.evaluate_node(node, util)}

    def test_unlinked(self):
        ps = self._by_type(*self._node(1, 0.0))
        self.assertEqual(ps[PolicyType.REBALANCE].risk_level, RiskLevel.LOW)
        self.assertIn("KETI 오케스트레이터) 미연결", ps[PolicyType.REBALANCE].description)
        self.assertEqual(ps[PolicyType.SCALE_IN].risk_level, RiskLevel.MEDIUM)
        self.assertNotIn("미연결", ps[PolicyType.SCALE_IN].description)
        self.assertEqual(self._by_type(*self._node(1, 99.0))[PolicyType.SCALE_OUT].risk_level, RiskLevel.LOW)

    def test_linked(self):
        ps = self._by_type(*self._node(1, 0.0), keti="http://keti.example/api")
        self.assertEqual(ps[PolicyType.REBALANCE].risk_level, RiskLevel.MEDIUM)
        self.assertNotIn("미연결", ps[PolicyType.REBALANCE].description)
        self.assertEqual(self._by_type(*self._node(1, 99.0), keti="http://keti.example/api")[PolicyType.SCALE_OUT].risk_level,
                         RiskLevel.MEDIUM)

    def test_rule_table_is_unchanged(self):
        self.assertEqual({r.rule_id: r.risk_level for r in rules.RULE_REGISTRY if r.policy_type in rules._KETI_TYPES},
                         {"RULE-RES-GPU-SCALEOUT": RiskLevel.MEDIUM, "RULE-RES-GPU-REBALANCE": RiskLevel.MEDIUM})


if __name__ == "__main__":
    unittest.main(verbosity=2)
