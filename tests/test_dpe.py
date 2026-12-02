import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from unittest.mock import patch

from src.dpe import policy_map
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
        node = _make_node(gpu_alloc=4, gpu_req=4)
        candidates = evaluate_node(node, gpu_util=90.0)
        types = [c.policy_type for c in candidates]
        self.assertIn(PolicyType.SCALE_OUT, types)

    def test_scale_out_not_triggered_when_free_gpu(self):
        node = _make_node(gpu_alloc=4, gpu_req=2)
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
        node = _make_node(gpu_alloc=4, gpu_req=4)
        candidates = evaluate_node(node, gpu_util=10.0)
        types = [c.policy_type for c in candidates]
        self.assertIn(PolicyType.REBALANCE, types)

    def test_rebalance_not_triggered_with_free_gpu(self):
        node = _make_node(gpu_alloc=4, gpu_req=2)
        candidates = evaluate_node(node, gpu_util=10.0)
        types = [c.policy_type for c in candidates]
        self.assertNotIn(PolicyType.REBALANCE, types)


class TestDpeNodeNotReady(unittest.TestCase):

    def test_notready_is_recorded_as_monitor(self):
        node = _make_node(gpu_alloc=4, ready=False)
        [c] = [c for c in evaluate_node(node, gpu_util=None) if c.trigger_rule == "RULE-RES-NODE-NOTREADY"]
        self.assertEqual((c.policy_type, c.risk_level, c.target_node), (PolicyType.MONITOR_ONLY, RiskLevel.LOW, "test-node"))

    def test_notready_node_already_cordoned_is_not_proposed_again(self):
        node = _make_node(gpu_alloc=4, ready=False)
        node.unschedulable = True
        self.assertEqual([c for c in evaluate_node(node, gpu_util=None) if c.trigger_rule == "RULE-RES-NODE-NOTREADY"], [])

    def test_ready_node_no_monitor_trigger(self):
        node = _make_node(gpu_alloc=4, ready=True)
        candidates = evaluate_node(node, gpu_util=50.0)
        notready_monitors = [
            c for c in candidates
            if c.policy_type == PolicyType.MONITOR_ONLY
            and "NotReady" in c.description
        ]
        self.assertEqual(len(notready_monitors), 0)


@patch.dict(policy_map.HANDLING_TABLE, {"TEST-POD-RESTART": policy_map.Handling("P2", "Pod", policy_map.POD_RESTART, 2)})
class TestDpeEventRestartTarget(unittest.TestCase):

    def _event(self, evidence: dict):
        return {
            "anomaly_id": "TEST-POD-RESTART-abc12345",
            "anomaly_type": "TEST-POD-RESTART",
            "severity": "warning",
            "node_id": "gpu-worker-01",
            "rule_id": "TEST-POD-RESTART",
            "description": "GPU stall 의심",
            "evidence": evidence,
        }

    def test_restart_when_target_pod_known(self):
        from src.dpe.event_handler import build_policies
        policies = build_policies(self._event({"pod": "trainer-abc", "namespace": "aae-test"}))

        self.assertEqual(len(policies), 1)
        self.assertEqual(policies[0].policy_type, PolicyType.POD_RESTART)
        self.assertEqual(policies[0].risk_level, RiskLevel.MEDIUM)
        self.assertEqual(policies[0].target_pod, "trainer-abc")
        self.assertEqual(policies[0].target_namespace, "aae-test")

    def test_downgraded_to_monitor_when_target_pod_unknown(self):
        from src.dpe.event_handler import build_policies
        policies = build_policies(self._event({}))

        self.assertEqual(len(policies), 1)
        self.assertEqual(policies[0].policy_type, PolicyType.MONITOR_ONLY)
        self.assertEqual(policies[0].risk_level, RiskLevel.LOW)
        self.assertIsNone(policies[0].target_pod)
        self.assertIn("특정할 수 없어", policies[0].description)


class TestDpeAlertTypePolicies(unittest.TestCase):

    _ALERT_TYPES = [
        "ALERT-GPU-XID-CRITICAL",
        "ALERT-GPU-XID-WARNING",
        "ALERT-GPU-PCIE-REPLAY",
        "ALERT-GPU-POWER-SENSOR",
        "ALERT-GPU-LOW-UTIL",
        "ALERT-GPU-VRAM-OOM-RISK",
        "ALERT-GPU-MEMCOPY-HIGH",
        "ALERT-FIRING",
    ]

    def test_alert_types_still_map_to_monitor_only(self):
        from src.dpe.event_handler import build_policies
        for anomaly_type in self._ALERT_TYPES:
            with self.subTest(anomaly_type=anomaly_type):
                policies = build_policies({
                    "anomaly_id": "ALERT-abc12345",
                    "anomaly_type": anomaly_type,
                    "severity": "critical",
                    "node_id": "gpu-worker-01",
                    "rule_id": anomaly_type,
                    "description": "테스트",
                    "evidence": {},
                })
                policies = [p for p in policies if p.policy_type not in (PolicyType.DIAGNOSE, PolicyType.DELEGATE_NOTICE, PolicyType.GUIDE_NOTICE)]
                self.assertEqual(len(policies), 1)
                self.assertEqual(policies[0].policy_type, PolicyType.MONITOR_ONLY)
                self.assertEqual(policies[0].risk_level, RiskLevel.LOW)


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


class TestDpeResolvedGuard(unittest.TestCase):

    def _event(self, **overrides):
        event = {
            "anomaly_id": "ALERT-abc12345",
            "anomaly_type": "RULE-GPU-XID-FATAL",
            "severity": "critical",
            "node_id": "gpu-worker-01",
            "rule_id": "RULE-GPU-XID-FATAL",
            "description": "치명 Xid",
            "evidence": {},
        }
        event.update(overrides)
        return event

    def test_resolved_event_creates_no_policy(self):
        from src.dpe.event_handler import handle_event
        from src.gateway import gateway

        with patch.object(gateway, "submit") as submit:
            submitted = handle_event(self._event(status="resolved"))

        self.assertEqual(submitted, [])
        submit.assert_not_called()

    def test_firing_event_still_creates_policies(self):
        from src.dpe.event_handler import handle_event
        from src.gateway import gateway

        gateway.clear_store()
        with patch.object(gateway, "_persist"):
            submitted = handle_event(self._event(status="firing"))
        gateway.clear_store()

        types = [p.policy_type for p in submitted]
        self.assertIn(PolicyType.NODE_CORDON, types)

    def test_event_without_status_is_treated_as_firing(self):
        from src.dpe.event_handler import is_actionable
        self.assertTrue(is_actionable(self._event()))

    def test_unknown_status_is_rejected(self):
        from src.dpe.event_handler import validate_event
        with self.assertRaises(ValueError):
            validate_event(self._event(status="flapping"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
