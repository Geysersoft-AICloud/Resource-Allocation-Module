import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from unittest.mock import patch

from src import config
from src.dpe import active_anomalies as aa
from src.dpe import evaluator
from src.dpe.rules import evaluate_node
from src.models import NodeResource, PodInfo, PolicyType


def _node(name="gpu-worker-01", gpu_alloc=1, gpu_req=1, ready=True, unschedulable=False) -> NodeResource:
    return NodeResource(
        name=name, ready=ready, cpu_allocatable="32", memory_allocatable="128Gi",
        gpu_allocatable=gpu_alloc, gpu_requested=gpu_req, unschedulable=unschedulable,
    )


def _pod(name, node_name, namespace="gpu-demo", gpu=1, phase="Running") -> PodInfo:
    return PodInfo(name=name, namespace=namespace, node_name=node_name, phase=phase, gpu_requested=gpu)


class TestCordonedNodeIsNotATarget(unittest.TestCase):

    def test_cordoned_node_gets_no_scale_or_rebalance(self):
        candidates = evaluate_node(_node(unschedulable=True), gpu_util=5.0)
        types = [c.policy_type for c in candidates]
        for policy_type in (PolicyType.SCALE_IN, PolicyType.REBALANCE, PolicyType.SCALE_OUT):
            self.assertNotIn(policy_type, types)

    def test_same_node_without_cordon_does_get_them(self):
        candidates = evaluate_node(_node(unschedulable=False), gpu_util=5.0)
        self.assertIn(PolicyType.SCALE_IN, [c.policy_type for c in candidates])

    def test_healthy_capacity_excludes_cordoned_and_notready(self):
        nodes = [
            _node("w1", gpu_alloc=1, gpu_req=0),
            _node("w2", gpu_alloc=1, gpu_req=0, unschedulable=True),
            _node("w3", gpu_alloc=1, gpu_req=0, ready=False),
        ]
        self.assertEqual(evaluator._healthy_gpu_free(nodes), 1)


class TestIdleNodeIsNotReclaimed(unittest.TestCase):

    def test_idle_node_without_gpu_pods(self):
        candidates = evaluate_node(_node(gpu_req=0), gpu_util=0.0)
        self.assertNotIn(PolicyType.SCALE_IN, [c.policy_type for c in candidates])

    def test_node_with_gpu_pods_is_reclaimable(self):
        candidates = evaluate_node(_node(gpu_req=1), gpu_util=0.0)
        self.assertIn(PolicyType.SCALE_IN, [c.policy_type for c in candidates])


class TestConsecutiveSamples(unittest.TestCase):

    def setUp(self):
        evaluator.reset_streaks(); aa.clear()

    def tearDown(self):
        evaluator.reset_streaks(); aa.clear()

    def _cycle(self, util):
        with patch.object(evaluator.k8s, "list_nodes", return_value=[_node()]), \
             patch.object(evaluator.k8s, "list_pods", return_value=[_pod("wl", "gpu-worker-01")]), \
             patch.object(evaluator.k8s, "get_latest_gpu_utilization", return_value=util):
            return evaluator.evaluate_cluster()

    def test_policy_only_after_required_samples(self):
        required = config.DPE_POLICY_CONSECUTIVE_SAMPLES
        for _ in range(required - 1):
            self.assertEqual(self._cycle(5.0), [])
        self.assertTrue(self._cycle(5.0))

    def test_streak_resets_when_condition_breaks(self):
        self._cycle(5.0)
        self._cycle(80.0)
        self.assertEqual(self._cycle(5.0), [])

    def test_notready_is_recorded_on_first_poll(self):
        with patch.object(evaluator.k8s, "list_nodes", return_value=[_node(ready=False)]), \
             patch.object(evaluator.k8s, "list_pods", return_value=[]), \
             patch.object(evaluator.k8s, "get_latest_gpu_utilization", return_value=None):
            candidates = evaluator.evaluate_cluster()
        self.assertEqual([(c.trigger_rule, c.policy_type) for c in candidates],
                         [("RULE-RES-NODE-NOTREADY", PolicyType.MONITOR_ONLY)])


class TestOnePolicyPerNodePerCycle(unittest.TestCase):

    def setUp(self):
        evaluator.reset_streaks(); aa.clear()

    def tearDown(self):
        evaluator.reset_streaks(); aa.clear()

    def test_rebalance_wins_over_scale_in(self):
        node = _node(gpu_alloc=1, gpu_req=1)
        with patch.object(evaluator.k8s, "list_nodes", return_value=[node]), \
             patch.object(evaluator.k8s, "list_pods", return_value=[_pod("wl", node.name)]), \
             patch.object(evaluator.k8s, "get_latest_gpu_utilization", return_value=1.0):
            for _ in range(config.DPE_POLICY_CONSECUTIVE_SAMPLES):
                candidates = evaluator.evaluate_cluster()
        self.assertEqual([c.policy_type for c in candidates], [PolicyType.REBALANCE])


class TestActiveAnomalySuppression(unittest.TestCase):

    def setUp(self):
        evaluator.reset_streaks(); aa.clear()

    def tearDown(self):
        evaluator.reset_streaks(); aa.clear()

    def _activate(self, anomaly_type, severity, episode_id):
        aa.observe({
            "anomaly_id": f"X-{episode_id}", "anomaly_type": anomaly_type, "severity": severity,
            "node_id": "gpu-worker-01", "status": "firing", "episode_id": episode_id,
        })

    def _evaluate(self):
        with patch.object(evaluator.k8s, "list_nodes", return_value=[_node()]), \
             patch.object(evaluator.k8s, "list_pods", return_value=[_pod("wl", "gpu-worker-01")]), \
             patch.object(evaluator.k8s, "get_latest_gpu_utilization", return_value=1.0):
            for _ in range(config.DPE_POLICY_CONSECUTIVE_SAMPLES):
                candidates = evaluator.evaluate_cluster()
        return candidates

    def test_node_with_active_anomaly_is_skipped(self):
        self._activate("RULE-GPU-TEMP-HIGH", "critical", "ep-1")
        self.assertEqual(self._evaluate(), [])

    def test_low_util_alert_does_not_hold_polling(self):
        self._activate("ALERT-GPU-LOW-UTIL", "info", "ep-low")
        self.assertEqual([c.policy_type for c in self._evaluate()], [PolicyType.REBALANCE])

    def test_low_util_with_another_anomaly_still_holds(self):
        self._activate("ALERT-GPU-LOW-UTIL", "info", "ep-low")
        self._activate("ALERT-GPU-XID-CRITICAL", "critical", "ep-xid")
        self.assertEqual(self._evaluate(), [])

    def test_unknown_anomaly_type_holds(self):
        self._activate("ALERT-FIRING", "warning", "ep-unknown")
        self.assertEqual(self._evaluate(), [])


class TestRecreateCooldown(unittest.TestCase):

    def setUp(self):
        evaluator.reset_streaks(); aa.clear()

    def tearDown(self):
        evaluator.reset_streaks(); aa.clear()

    def _cycles(self, pods, count=None):
        count = count or config.DPE_POLICY_CONSECUTIVE_SAMPLES
        node = _node(gpu_alloc=1, gpu_req=1)
        with patch.object(evaluator.k8s, "list_nodes", return_value=[node]), \
             patch.object(evaluator.k8s, "list_pods", return_value=pods), \
             patch.object(evaluator.k8s, "get_latest_gpu_utilization", return_value=0.0):
            return [evaluator.evaluate_cluster() for _ in range(count)]

    def test_same_situation_is_not_proposed_again(self):
        pods = [_pod("wl-a", "gpu-worker-01")]
        self.assertTrue(self._cycles(pods)[-1])
        later = self._cycles(pods, count=5)
        self.assertEqual([c for cycle in later for c in cycle], [])

    def test_different_workload_is_proposed_immediately(self):
        self.assertTrue(self._cycles([_pod("wl-a", "gpu-worker-01")])[-1])
        again = self._cycles([_pod("wl-b", "gpu-worker-01")], count=1)
        self.assertTrue(again[0])

    def test_cooldown_expires(self):
        pods = [_pod("wl-a", "gpu-worker-01")]
        self.assertTrue(self._cycles(pods)[-1])
        with patch.object(evaluator.time, "time", return_value=evaluator.time.time() + config.DPE_POLICY_RECREATE_COOLDOWN_SECONDS + 1):
            self.assertTrue(self._cycles(pods, count=1)[0])


class TestPodLookupScope(unittest.TestCase):

    def setUp(self):
        evaluator.reset_streaks()

    def test_pods_from_other_namespace_are_counted(self):
        node = _node(gpu_alloc=1, gpu_req=0)
        pods = [
            _pod("wl", node.name, namespace="gpu-demo", gpu=1),
            _pod("old", node.name, namespace="gpu-demo", gpu=1, phase="Failed"),
            _pod("other", "gpu-worker-02", namespace="default", gpu=1),
        ]
        with patch.object(evaluator.k8s, "list_pods", return_value=pods) as list_pods:
            evaluator._enrich_gpu_requested([node])

        list_pods.assert_called_once_with(namespace=None)
        self.assertEqual(node.gpu_requested, 1)
        self.assertEqual(node.pod_count, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
