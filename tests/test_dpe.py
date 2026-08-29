import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import unittest
from src.models import NodeResource, PolicyType, RiskLevel
from src.dpe.rules import evaluate_node


def _make_node(gpu_alloc=4, gpu_req=0, ready=True, name="test-node") -> NodeResource:
    return NodeResource(
        name=name,
        ready=ready,
        cpu_allocatable="32",
        memory_allocatable="128Gi",
        gpu_allocatable=gpu_alloc,
        gpu_requested=gpu_req,
    )


class TestDpeScaleOut(unittest.TestCase):

    def test_scale_out_triggered(self):
        node = _make_node(gpu_alloc=4, gpu_req=4)  # gpu_free=0
        candidates = evaluate_node(node, gpu_util=90.0)
        types = [c.policy_type for c in candidates]
        self.assertIn(PolicyType.SCALE_OUT, types)

    def test_scale_out_not_triggered_when_free_gpu(self):
        node = _make_node(gpu_alloc=4, gpu_req=2)  # gpu_free=2
        candidates = evaluate_node(node, gpu_util=90.0)
        types = [c.policy_type for c in candidates]
        self.assertNotIn(PolicyType.SCALE_OUT, types)

    def test_scale_out_not_triggered_low_util(self):
        node = _make_node(gpu_alloc=4, gpu_req=4)
        candidates = evaluate_node(node, gpu_util=30.0)
        types = [c.policy_type for c in candidates]
        self.assertNotIn(PolicyType.SCALE_OUT, types)


class TestDpeScaleIn(unittest.TestCase):

    def test_scale_in_triggered(self):
        node = _make_node(gpu_alloc=4, gpu_req=2)
        candidates = evaluate_node(node, gpu_util=10.0)
        types = [c.policy_type for c in candidates]
        self.assertIn(PolicyType.SCALE_IN, types)

    def test_scale_in_risk_level(self):
        node = _make_node(gpu_alloc=4, gpu_req=2)
        candidates = evaluate_node(node, gpu_util=10.0)
        scale_in = [c for c in candidates if c.policy_type == PolicyType.SCALE_IN]
        self.assertTrue(all(c.risk_level == RiskLevel.MEDIUM for c in scale_in))

    def test_scale_in_not_triggered_high_util(self):
        node = _make_node(gpu_alloc=4, gpu_req=4)
        candidates = evaluate_node(node, gpu_util=80.0)
        types = [c.policy_type for c in candidates]
        self.assertNotIn(PolicyType.SCALE_IN, types)


class TestDpeRebalance(unittest.TestCase):

    def test_rebalance_triggered(self):
        node = _make_node(gpu_alloc=4, gpu_req=4)  # 전부 예약 + util 낮음
        candidates = evaluate_node(node, gpu_util=10.0)
        types = [c.policy_type for c in candidates]
        self.assertIn(PolicyType.REBALANCE, types)

    def test_rebalance_not_triggered_with_free_gpu(self):
        node = _make_node(gpu_alloc=4, gpu_req=2)
        candidates = evaluate_node(node, gpu_util=10.0)
        types = [c.policy_type for c in candidates]
        self.assertNotIn(PolicyType.REBALANCE, types)


class TestDpeNodeNotReady(unittest.TestCase):

    def test_notready_triggers_monitor(self):
        node = _make_node(gpu_alloc=4, ready=False)
        candidates = evaluate_node(node, gpu_util=None)
        types = [c.policy_type for c in candidates]
        self.assertIn(PolicyType.MONITOR_ONLY, types)
        monitor = [c for c in candidates if c.policy_type == PolicyType.MONITOR_ONLY]
        self.assertTrue(all(c.risk_level == RiskLevel.LOW for c in monitor))

    def test_ready_node_no_monitor_trigger(self):
        node = _make_node(gpu_alloc=4, ready=True)
        candidates = evaluate_node(node, gpu_util=50.0)
        notready_monitors = [
            c for c in candidates
            if c.policy_type == PolicyType.MONITOR_ONLY
            and "NotReady" in c.description
        ]
        self.assertEqual(len(notready_monitors), 0)


class TestDpePriorityOrdering(unittest.TestCase):

    def test_candidates_sorted_by_priority(self):
        node = _make_node(gpu_alloc=4, gpu_req=4)
        candidates = evaluate_node(node, gpu_util=10.0)
        priorities = [c.priority for c in candidates]
        self.assertEqual(priorities, sorted(priorities))

    def test_evidence_populated(self):
        node = _make_node(gpu_alloc=4, gpu_req=0)
        candidates = evaluate_node(node, gpu_util=10.0)
        for c in candidates:
            self.assertIn("node", c.evidence)
            self.assertIn("gpu_utilization_pct", c.evidence)


if __name__ == "__main__":
    unittest.main(verbosity=2)
