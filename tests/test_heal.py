import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import tempfile
import unittest
from unittest.mock import patch, MagicMock

# data/*.jsonl 오염 방지. 임시 디렉토리로 격리
from src import config as _config
_tmpdir = tempfile.mkdtemp(prefix="allocation-heal-test-")
_config.GATEWAY_STATE_PATH = os.path.join(_tmpdir, "gateway-state.jsonl")
_config.HEAL_FAILED_ACTIONS_PATH = os.path.join(_tmpdir, "failed-actions.jsonl")

from src.models import (
    PolicyCandidate, PolicyType, RiskLevel, PolicyStatus,
    HealStatus, ExecutionResult,
)
from src.gateway import gateway
from src.heal.executor import execute


def _reset_store():
    gateway.clear_store()


def _make_policy(pid: str, ptype: PolicyType,
                 risk: RiskLevel = RiskLevel.LOW,
                 node: str = "gpu-node-01",
                 pod: str | None = None) -> PolicyCandidate:
    p = PolicyCandidate(
        policy_id=pid,
        policy_type=ptype,
        risk_level=risk,
        trigger_rule="RULE-TEST",
        description="Test policy",
        target_node=node,
        target_pod=pod,
    )
    p.status = PolicyStatus.AUTO_APPROVED
    return p


class TestHealMonitorOnly(unittest.TestCase):

    def setUp(self):
        _reset_store()
        gateway.submit(_make_policy("POL-MON", PolicyType.MONITOR_ONLY))

    def test_monitor_only_success(self):
        policy = gateway.get_approved_ready()[0]
        result = execute(policy)
        self.assertEqual(result.status, HealStatus.SUCCESS)
        self.assertIn("monitor_only", result.result["action"])
        self.assertIsNotNone(result.completed_at)


class TestHealScaleIn(unittest.TestCase):

    def setUp(self):
        _reset_store()

    @patch("src.heal.executor.k8s.list_pods")
    def test_scale_in_candidate_report(self, mock_list_pods):
        # 후보 목록만 보고, 삭제는 안 해야 함
        from src.models import PodInfo
        mock_list_pods.return_value = [
            PodInfo(name="gpu-pod-01", namespace="default",
                    node_name="gpu-node-01", phase="Running", gpu_requested=1),
            PodInfo(name="gpu-pod-02", namespace="default",
                    node_name="gpu-node-01", phase="Running", gpu_requested=2),
        ]
        gateway.submit(_make_policy("POL-SI", PolicyType.SCALE_IN))
        policy = gateway.get_approved_ready()[0]
        result = execute(policy)
        self.assertEqual(result.status, HealStatus.SUCCESS)
        self.assertEqual(result.result["action"], "scale_in_candidate_report")
        self.assertEqual(result.result["candidate_count"], 2)
        self.assertIn("gpu-pod-01", result.result["gpu_pod_candidates"])


class TestHealScaleOut(unittest.TestCase):

    def setUp(self):
        _reset_store()

    def test_scale_out_notify(self):
        gateway.submit(_make_policy("POL-SO", PolicyType.SCALE_OUT))
        policy = gateway.get_approved_ready()[0]
        result = execute(policy)
        self.assertEqual(result.status, HealStatus.SUCCESS)
        self.assertIn("scale_out_request", result.result["action"])
        self.assertIn("KETI", result.result["next_step"])


class TestHealPodRestart(unittest.TestCase):

    def setUp(self):
        _reset_store()

    @patch("src.heal.executor.k8s.delete_pod")
    def test_pod_restart_with_target_pod(self, mock_delete):
        mock_delete.return_value = None
        gateway.submit(_make_policy("POL-PR", PolicyType.POD_RESTART, pod="target-pod-01"))
        policy = gateway.get_approved_ready()[0]
        result = execute(policy)
        self.assertEqual(result.status, HealStatus.SUCCESS)
        self.assertEqual(result.result["restarted_pod"], "target-pod-01")
        mock_delete.assert_called_once_with("target-pod-01", "default")

    @patch("src.heal.executor.k8s.list_pods")
    @patch("src.heal.executor.k8s.delete_pod")
    def test_pod_restart_auto_find(self, mock_delete, mock_list):
        from src.models import PodInfo
        mock_list.return_value = [
            PodInfo(name="auto-pod-01", namespace="default",
                    node_name="gpu-node-01", phase="Running"),
        ]
        mock_delete.return_value = None
        p = _make_policy("POL-PR2", PolicyType.POD_RESTART)
        p.target_pod = None
        p.status = PolicyStatus.AUTO_APPROVED
        with gateway._store_lock:
            gateway._store[p.policy_id] = p
        result = execute(p)
        self.assertEqual(result.status, HealStatus.SUCCESS)
        self.assertEqual(result.result["restarted_pod"], "auto-pod-01")

    @patch("src.heal.executor.k8s.list_pods")
    def test_pod_restart_no_pod_found(self, mock_list):
        mock_list.return_value = []
        p = _make_policy("POL-PR3", PolicyType.POD_RESTART)
        p.target_pod = None
        p.status = PolicyStatus.AUTO_APPROVED
        with gateway._store_lock:
            gateway._store[p.policy_id] = p
        result = execute(p)
        self.assertEqual(result.status, HealStatus.FAILED)
        self.assertIn("no running pod", result.error)


if __name__ == "__main__":
    unittest.main(verbosity=2)
