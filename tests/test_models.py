import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from src.models import (
    NodeResource, PodInfo, PolicyCandidate, PolicyType, RiskLevel, PolicyStatus,
    HealStatus, ExecutionResult, utc_now_str,
)


class TestNodeResource(unittest.TestCase):

    def _make(self, gpu_alloc=4, gpu_req=2):
        return NodeResource(
            name="gpu-node-01",
            ready=True,
            cpu_allocatable="32",
            memory_allocatable="128Gi",
            gpu_allocatable=gpu_alloc,
            gpu_requested=gpu_req,
        )

    def test_gpu_free_calculation(self):
        n = self._make(gpu_alloc=4, gpu_req=2)
        self.assertEqual(n.gpu_free, 2)

    def test_gpu_free_no_negative(self):
        n = self._make(gpu_alloc=2, gpu_req=5)
        self.assertEqual(n.gpu_free, 0)

    def test_to_dict(self):
        n = self._make()
        d = n.to_dict()
        self.assertEqual(d["name"], "gpu-node-01")
        self.assertEqual(d["gpu_allocatable"], 4)
        self.assertEqual(d["gpu_requested"], 2)


class TestPolicyCandidate(unittest.TestCase):

    def _make(self, risk=RiskLevel.LOW, ptype=PolicyType.MONITOR_ONLY):
        return PolicyCandidate(
            policy_id="POL-TEST-001",
            policy_type=ptype,
            risk_level=risk,
            trigger_rule="RULE-TEST",
            description="Test policy",
            target_node="gpu-node-01",
        )

    def test_default_status_pending(self):
        p = self._make()
        self.assertEqual(p.status, PolicyStatus.PENDING)

    def test_to_dict_enum_serialization(self):
        p = self._make(risk=RiskLevel.HIGH, ptype=PolicyType.SCALE_OUT)
        d = p.to_dict()
        self.assertEqual(d["risk_level"], "high")
        self.assertEqual(d["policy_type"], "scale_out")
        self.assertEqual(d["status"], "pending")


class TestExecutionResult(unittest.TestCase):

    def test_to_dict_contains_policy(self):
        policy = PolicyCandidate(
            policy_id="POL-001",
            policy_type=PolicyType.MONITOR_ONLY,
            risk_level=RiskLevel.LOW,
            trigger_rule="RULE-001",
            description="Test",
        )
        result = ExecutionResult(
            execution_id="EXEC-001",
            policy=policy,
            status=HealStatus.SUCCESS,
            result={"action": "ok"},
        )
        d = result.to_dict()
        self.assertEqual(d["execution_id"], "EXEC-001")
        self.assertEqual(d["status"], "success")
        self.assertIsInstance(d["policy"], dict)
        self.assertEqual(d["policy"]["policy_id"], "POL-001")


if __name__ == "__main__":
    unittest.main(verbosity=2)
