import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import io
import json
import unittest
import urllib.error
from unittest.mock import patch

from src import config as _config
from src.dpe import active_anomalies as aa
from src.gateway import gateway
from src.heal import reasons
from src.heal.executor import execute, rollback_policy
from src.heal.flow import run_policy_flow
from src.models import (
    ExecutionResult, HealStatus, NodeResource, PodInfo, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel,
)


def _policy(pid, ptype, risk=RiskLevel.MEDIUM, pod=None, episode_id=None):
    return PolicyCandidate(
        policy_id=pid, policy_type=ptype, risk_level=risk, trigger_rule="RULE-TEST",
        description="테스트", target_node="gpu-worker-01", target_pod=pod, episode_id=episode_id,
    )


def _approved(pid, ptype, **kw):
    p = _policy(pid, ptype, **kw)
    gateway.submit(p)
    gateway.approve(pid, "tester")
    return p


def _node(unschedulable):
    return NodeResource(name="gpu-worker-01", ready=True, cpu_allocatable="8", memory_allocatable="32Gi",
                        gpu_allocatable=1, unschedulable=unschedulable)


class TestClaim(unittest.TestCase):

    def setUp(self):
        gateway.clear_store(); aa.clear()

    def tearDown(self):
        gateway.clear_store(); aa.clear()

    @patch("src.heal.executor.k8s.cordon_node")
    def test_rejected_after_snapshot_is_skipped(self, mock_cordon):
        p = _policy("POL-S1", PolicyType.NODE_CORDON, risk=RiskLevel.HIGH)
        gateway.submit(p)
        gateway.reject("POL-S1", "no", "admin")
        result = execute(p)
        self.assertEqual(result.status, HealStatus.SKIPPED)
        mock_cordon.assert_not_called()
        self.assertEqual(gateway.get("POL-S1").status, PolicyStatus.REJECTED)

    @patch("src.heal.executor.k8s.cordon_node")
    def test_second_execution_is_skipped(self, mock_cordon):
        p = _approved("POL-S2", PolicyType.NODE_CORDON)
        self.assertEqual(execute(p).status, HealStatus.SUCCESS)
        self.assertEqual(execute(p).status, HealStatus.SKIPPED)
        mock_cordon.assert_called_once()

    @patch("src.heal.executor.k8s.cordon_node")
    def test_resolved_check_runs_before_claim(self, mock_cordon):
        p = _approved("POL-S3", PolicyType.NODE_CORDON, episode_id="ep-x")
        aa.observe({"anomaly_id": "A", "anomaly_type": "RULE-GPU-TEMP-HIGH", "severity": "critical",
                    "node_id": "gpu-worker-01", "status": "resolved", "episode_id": "ep-x"})
        result = run_policy_flow(p)
        self.assertEqual(result.status, HealStatus.CANCELLED)
        self.assertEqual(gateway.get("POL-S3").status, PolicyStatus.CANCELLED)
        mock_cordon.assert_not_called()


@patch("src.config.HEAL_VERIFY_TIMEOUT_SECONDS", 0)
class TestVerifyOutcome(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    @patch("src.heal.executor.k8s.uncordon_node")
    @patch("src.heal.validator.k8s.get_node", side_effect=RuntimeError("K8s API 연결 실패"))
    @patch("src.heal.executor.k8s.cordon_node")
    def test_inconclusive_does_not_rollback(self, _cordon, _get_node, mock_uncordon):
        p = _approved("POL-V1", PolicyType.NODE_CORDON)
        with patch("src.heal.flow.notifier.notify_async") as notify:
            run_policy_flow(p)
        mock_uncordon.assert_not_called()
        stored = gateway.get("POL-V1")
        self.assertEqual(stored.status, PolicyStatus.FAILED)
        self.assertEqual(reasons.code_of(stored.status_reason), reasons.VERIFY_INCONCLUSIVE)
        notify.assert_called_once()

    @patch("src.heal.executor.k8s.uncordon_node")
    @patch("src.heal.validator.k8s.get_node", return_value=_node(unschedulable=False))
    @patch("src.heal.executor.k8s.cordon_node")
    def test_verify_failure_still_rolls_back(self, _cordon, _get_node, mock_uncordon):
        p = _approved("POL-V2", PolicyType.NODE_CORDON)
        run_policy_flow(p)
        mock_uncordon.assert_called_once_with("gpu-worker-01")
        self.assertEqual(gateway.get("POL-V2").status, PolicyStatus.ROLLED_BACK)


class TestManualRollback(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def _verified_cordon(self, pid):
        p = _approved(pid, PolicyType.NODE_CORDON)
        gateway.claim_for_execution(pid)
        gateway.mark_verified(pid, True)
        return p

    @patch("src.heal.executor.k8s.uncordon_node")
    def test_uncordons_and_marks_rolled_back(self, mock_uncordon):
        self._verified_cordon("POL-M1")
        policy, previous = gateway.begin_rollback("POL-M1", "ops")
        result = rollback_policy(policy, "ops", previous)
        self.assertEqual(result.status, HealStatus.ROLLED_BACK)
        mock_uncordon.assert_called_once_with("gpu-worker-01")
        self.assertEqual(gateway.get("POL-M1").status, PolicyStatus.ROLLED_BACK)

    @patch("src.heal.executor.k8s.uncordon_node", side_effect=RuntimeError("K8s API 500"))
    def test_failure_restores_previous_status(self, _uncordon):
        self._verified_cordon("POL-M2")
        policy, previous = gateway.begin_rollback("POL-M2", "ops")
        result = rollback_policy(policy, "ops", previous)
        self.assertEqual(result.status, HealStatus.FAILED)
        self.assertEqual(reasons.code_of(result.error), reasons.ROLLBACK_FAILED)
        self.assertEqual(gateway.get("POL-M2").status, PolicyStatus.VERIFIED)


class _Resp(io.BytesIO):
    status = 202

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TestOrchestrator(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def test_unconfigured_records_only_and_verifies(self):
        p = _approved("POL-K0", PolicyType.SCALE_OUT)
        run_policy_flow(p)
        self.assertEqual(gateway.get("POL-K0").status, PolicyStatus.VERIFIED)

    @patch("src.integration.orchestrator.urlopen", return_value=_Resp(b'{"accepted": true}'))
    def test_dispatch_then_wait_for_feedback(self, mock_urlopen):
        p = _approved("POL-K1", PolicyType.SCALE_OUT)
        with patch.object(_config, "KETI_ORCHESTRATOR_URL", "http://keti.example/cmd"):
            result = run_policy_flow(p)
        self.assertTrue(result.result["awaiting_feedback"])
        body = json.loads(mock_urlopen.call_args[0][0].data.decode())
        self.assertEqual((body["command"], body["policy_id"]), ("scale_out", "POL-K1"))
        stored = gateway.get("POL-K1")
        self.assertEqual(stored.status, PolicyStatus.EXECUTED)
        self.assertIsNotNone(stored.feedback_deadline)

    @patch("src.integration.orchestrator.urlopen", side_effect=urllib.error.URLError("refused"))
    def test_dispatch_failure_marks_failed(self, _urlopen):
        p = _approved("POL-K2", PolicyType.REBALANCE)
        with patch.object(_config, "KETI_ORCHESTRATOR_URL", "http://keti.example/cmd"):
            result = run_policy_flow(p)
        self.assertEqual(result.status, HealStatus.FAILED)
        self.assertEqual(reasons.code_of(gateway.get("POL-K2").status_reason), reasons.ORCHESTRATOR_FAILED)


class TestTerminatingPods(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    @patch("src.heal.executor.k8s.list_pods")
    def test_scale_in_excludes_deleting(self, mock_list):
        mock_list.return_value = [
            PodInfo(name="live", namespace="ml", node_name="gpu-worker-01", phase="Running", gpu_requested=1),
            PodInfo(name="going", namespace="ml", node_name="gpu-worker-01", phase="Running", gpu_requested=1,
                    deleting=True),
        ]
        p = _approved("POL-T1", PolicyType.SCALE_IN)
        self.assertEqual(execute(p).result["gpu_pod_candidates"], ["ml/live"])

    @patch("src.config.HEAL_VERIFY_TIMEOUT_SECONDS", 0)
    @patch("src.heal.validator.k8s.list_pods")
    def test_deleting_replacement_does_not_pass(self, mock_list):
        from src.heal.validator import verify
        mock_list.return_value = [PodInfo(
            name="wl-new", namespace="default", node_name="gpu-worker-01", phase="Running", uid="uid-new",
            owner_kind="ReplicaSet", owner_name="rs-1", ready=True, deleting=True)]
        r = ExecutionResult(execution_id="E", policy=_policy("POL-T2", PolicyType.POD_RESTART),
                            status=HealStatus.SUCCESS)
        r.result = {"namespace": "default", "deleted_pod_uid": "uid-old",
                    "owner_kind": "ReplicaSet", "owner_name": "rs-1"}
        self.assertFalse(verify(r).result["verified"])


class TestFailureNotification(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def test_execution_failure_notifies(self):
        p = _approved("POL-N1", PolicyType.POD_RESTART)
        with patch("src.heal.executor.notifier.notify_async") as notify:
            execute(p)
        notify.assert_called_once()
        self.assertEqual(notify.call_args.kwargs["level"], "critical")


if __name__ == "__main__":
    unittest.main(verbosity=2)
