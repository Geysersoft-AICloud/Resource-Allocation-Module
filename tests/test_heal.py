import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import tempfile
import unittest
from unittest.mock import patch, MagicMock

from src import config as _config
_tmpdir = tempfile.mkdtemp(prefix="management-heal-test-")
_config.GATEWAY_STATE_PATH = os.path.join(_tmpdir, "gateway-state.jsonl")
_config.HEAL_FAILED_ACTIONS_PATH = os.path.join(_tmpdir, "failed-actions.jsonl")

from src.heal import reasons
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
        self.assertIn("default/gpu-pod-01", result.result["gpu_pod_candidates"])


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


def _owned_pod(name: str, uid: str, ready: bool = True, owner: str = "rs-aae-7f9c"):
    from src.models import PodInfo
    return PodInfo(
        name=name, namespace="default", node_name="gpu-node-01",
        phase="Running", uid=uid, owner_kind="ReplicaSet", owner_name=owner, ready=ready,
    )


class TestHealPodRestart(unittest.TestCase):

    def setUp(self):
        _reset_store()

    @patch("src.heal.executor.k8s.get_pod")
    @patch("src.heal.executor.k8s.delete_pod")
    def test_pod_restart_deletes_with_uid_precondition(self, mock_delete, mock_get):
        mock_get.return_value = _owned_pod("target-pod-01", "uid-old")
        mock_delete.return_value = None
        gateway.submit(_make_policy("POL-PR", PolicyType.POD_RESTART, pod="target-pod-01"))
        policy = gateway.get_approved_ready()[0]

        result = execute(policy)

        self.assertEqual(result.status, HealStatus.SUCCESS)
        self.assertEqual(result.result["restarted_pod"], "target-pod-01")
        self.assertEqual(result.result["deleted_pod_uid"], "uid-old")
        self.assertEqual(result.result["owner_name"], "rs-aae-7f9c")
        mock_delete.assert_called_once_with("target-pod-01", "default", uid="uid-old")

    @patch("src.heal.executor.k8s.delete_pod")
    def test_no_target_pod_fails_without_touching_cluster(self, mock_delete):
        p = _make_policy("POL-PR2", PolicyType.POD_RESTART)
        p.target_pod = None
        gateway.submit(p)
        policy = gateway.get_approved_ready()[0]

        result = execute(policy)

        self.assertEqual(result.status, HealStatus.FAILED)
        self.assertIn(reasons.TARGET_MISSING, result.error)
        mock_delete.assert_not_called()

    @patch("src.heal.executor.k8s.get_pod")
    @patch("src.heal.executor.k8s.delete_pod")
    def test_pod_without_owner_is_refused(self, mock_delete, mock_get):
        from src.models import PodInfo
        mock_get.return_value = PodInfo(
            name="bare-pod", namespace="default", node_name="gpu-node-01",
            phase="Running", uid="uid-bare", owner_kind="", owner_name="", ready=True,
        )
        gateway.submit(_make_policy("POL-PR3", PolicyType.POD_RESTART, pod="bare-pod"))
        policy = gateway.get_approved_ready()[0]

        result = execute(policy)

        self.assertEqual(result.status, HealStatus.FAILED)
        self.assertIn(reasons.POD_NO_OWNER, result.error)
        mock_delete.assert_not_called()

    @patch("src.heal.executor.k8s.get_pod")
    @patch("src.heal.executor.k8s.delete_pod")
    def test_missing_pod_fails(self, mock_delete, mock_get):
        mock_get.return_value = None
        gateway.submit(_make_policy("POL-PR4", PolicyType.POD_RESTART, pod="gone-pod"))
        policy = gateway.get_approved_ready()[0]

        result = execute(policy)

        self.assertEqual(result.status, HealStatus.FAILED)
        self.assertIn(reasons.POD_NOT_FOUND, result.error)
        mock_delete.assert_not_called()
        self.assertIn(reasons.POD_NOT_FOUND, gateway.get("POL-PR4").status_reason or "")


class TestVerifyPodRestart(unittest.TestCase):

    def setUp(self):
        _reset_store()

    def _result_after_delete(self):
        from src.models import ExecutionResult
        r = ExecutionResult(
            execution_id="EXEC-T1",
            policy=_make_policy("POL-VR", PolicyType.POD_RESTART, pod="target-pod-01"),
            status=HealStatus.SUCCESS,
        )
        r.result = {
            "restarted_pod": "target-pod-01",
            "namespace": "default",
            "deleted_pod_uid": "uid-old",
            "owner_kind": "ReplicaSet",
            "owner_name": "rs-aae-7f9c",
        }
        return r

    @patch("src.heal.validator.k8s.list_pods")
    def test_replacement_ready_passes(self, mock_list):
        from src.heal.validator import verify
        mock_list.return_value = [_owned_pod("target-pod-xyz", "uid-new", ready=True)]

        result = verify(self._result_after_delete())

        self.assertEqual(result.status, HealStatus.VERIFIED)
        self.assertIn("target-pod-xyz", result.result["replacement_pods"])

    @patch("src.config.HEAL_VERIFY_TIMEOUT_SECONDS", 0)
    @patch("src.heal.validator.k8s.list_pods")
    def test_terminating_old_pod_does_not_pass(self, mock_list):
        from src.heal.validator import verify
        mock_list.return_value = [_owned_pod("target-pod-01", "uid-old", ready=True)]

        result = verify(self._result_after_delete())

        self.assertNotEqual(result.status, HealStatus.VERIFIED)
        self.assertFalse(result.result["verified"])

    @patch("src.config.HEAL_VERIFY_TIMEOUT_SECONDS", 0)
    @patch("src.heal.validator.k8s.list_pods")
    def test_unrelated_running_pod_does_not_pass(self, mock_list):
        from src.heal.validator import verify
        mock_list.return_value = [_owned_pod("other-app-1", "uid-other", owner="rs-other")]

        result = verify(self._result_after_delete())

        self.assertNotEqual(result.status, HealStatus.VERIFIED)
        self.assertFalse(result.result["verified"])

    @patch("src.config.HEAL_VERIFY_TIMEOUT_SECONDS", 0)
    @patch("src.heal.validator.k8s.list_pods")
    def test_replacement_not_ready_does_not_pass(self, mock_list):
        from src.heal.validator import verify
        mock_list.return_value = [_owned_pod("target-pod-xyz", "uid-new", ready=False)]

        result = verify(self._result_after_delete())

        self.assertNotEqual(result.status, HealStatus.VERIFIED)


class TestPolicyFlowVerifiedStatus(unittest.TestCase):

    def setUp(self):
        _reset_store()

    def test_monitor_only_ends_as_verified(self):
        from src.heal.flow import run_policy_flow
        gateway.submit(_make_policy("POL-V1", PolicyType.MONITOR_ONLY))
        policy = gateway.get_approved_ready()[0]

        result = run_policy_flow(policy)

        self.assertEqual(result.status, HealStatus.VERIFIED)
        self.assertEqual(gateway.get("POL-V1").status, PolicyStatus.VERIFIED)
        self.assertIsNone(gateway.get("POL-V1").status_reason)

    @patch("src.heal.validator.k8s.get_node")
    @patch("src.heal.executor.k8s.cordon_node")
    def test_cordon_verified_when_node_unschedulable(self, mock_cordon, mock_get_node):
        from src.heal.flow import run_policy_flow
        from src.models import NodeResource
        mock_get_node.return_value = NodeResource(
            name="gpu-node-01", ready=True, cpu_allocatable="8",
            memory_allocatable="32Gi", gpu_allocatable=1, unschedulable=True,
        )
        gateway.submit(_make_policy("POL-V2", PolicyType.NODE_CORDON))
        policy = gateway.get_approved_ready()[0]

        run_policy_flow(policy)

        self.assertEqual(gateway.get("POL-V2").status, PolicyStatus.VERIFIED)

    @patch("src.config.HEAL_VERIFY_TIMEOUT_SECONDS", 0)
    @patch("src.heal.validator.k8s.list_pods")
    @patch("src.heal.executor.k8s.get_pod")
    @patch("src.heal.executor.k8s.delete_pod")
    def test_verify_failure_records_failed_with_reason(self, mock_delete, mock_get, mock_list):
        from src.heal.flow import run_policy_flow
        mock_delete.return_value = None
        mock_get.return_value = _owned_pod("target-pod-01", "uid-old")
        mock_list.return_value = []
        p = _make_policy("POL-V3", PolicyType.POD_RESTART, pod="target-pod-01")
        p.rollback_possible = False
        gateway.submit(p)
        policy = gateway.get_approved_ready()[0]

        run_policy_flow(policy)

        stored = gateway.get("POL-V3")
        self.assertEqual(stored.status, PolicyStatus.FAILED)
        self.assertIn(reasons.VERIFY_TIMEOUT, stored.status_reason)

    @patch("src.heal.executor.k8s.list_pods")
    def test_execute_failure_stays_failed(self, mock_list):
        from src.heal.flow import run_policy_flow
        mock_list.return_value = []
        p = _make_policy("POL-V4", PolicyType.POD_RESTART)
        p.target_pod = None
        gateway.submit(p)
        policy = gateway.get_approved_ready()[0]

        result = run_policy_flow(policy)

        self.assertEqual(result.status, HealStatus.FAILED)
        self.assertEqual(gateway.get("POL-V4").status, PolicyStatus.FAILED)

    def test_status_reason_survives_state_reload(self):
        from src.models import PolicyCandidate
        p = _make_policy("POL-V5", PolicyType.MONITOR_ONLY)
        gateway.submit(p)
        gateway.mark_verified("POL-V5", False, reason="verification failed")

        restored = PolicyCandidate.from_dict(gateway.get("POL-V5").to_dict())
        self.assertEqual(restored.status, PolicyStatus.FAILED)
        self.assertEqual(restored.status_reason, "verification failed")

    def test_from_dict_without_status_reason(self):
        from src.models import PolicyCandidate
        old_record = {
            "policy_id": "POL-OLD",
            "policy_type": "monitor_only",
            "risk_level": "low",
            "status": "executed",
        }
        restored = PolicyCandidate.from_dict(old_record)
        self.assertIsNone(restored.status_reason)


if __name__ == "__main__":
    unittest.main(verbosity=2)
