import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import tempfile
import unittest
from unittest.mock import patch

from src import config as _config
_tmp = tempfile.mkdtemp(prefix="management-reasons-test-")
_config.GATEWAY_STATE_PATH = os.path.join(_tmp, "gateway-state.jsonl")
_config.HEAL_FAILED_ACTIONS_PATH = os.path.join(_tmp, "failed-actions.jsonl")

from src.gateway import gateway
from src.heal import reasons
from src.heal.executor import execute
from src.models import HealStatus, PodInfo, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel


def _policy(policy_id, policy_type, target_pod=None, node="gpu-worker-01"):
    return PolicyCandidate(
        policy_id=policy_id, policy_type=policy_type, risk_level=RiskLevel.MEDIUM,
        trigger_rule="TEST", description="테스트", target_node=node, target_pod=target_pod,
    )


def _submit_approved(policy):
    gateway.submit(policy)
    gateway.approve(policy.policy_id, "tester")


def _failed_records():
    if not os.path.exists(_config.HEAL_FAILED_ACTIONS_PATH):
        return []
    with open(_config.HEAL_FAILED_ACTIONS_PATH, encoding="utf-8") as fp:
        return [json.loads(line) for line in fp if line.strip()]


class TestReasonFormat(unittest.TestCase):

    def test_format_and_extract(self):
        reason = reasons.format_reason(reasons.POD_NOT_FOUND, "default/gone")
        self.assertEqual(reason, "POD_NOT_FOUND: default/gone")
        self.assertEqual(reasons.code_of(reason), reasons.POD_NOT_FOUND)

    def test_code_only(self):
        self.assertEqual(reasons.format_reason(reasons.NO_CANDIDATES), "NO_CANDIDATES")

    def test_free_text_has_no_code(self):
        self.assertEqual(reasons.code_of("pod not found: default/gone"), "")
        self.assertEqual(reasons.code_of(None), "")


class TestExecutionFailureReasons(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()
        open(_config.HEAL_FAILED_ACTIONS_PATH, "w").close()

    def tearDown(self):
        gateway.clear_store()

    def _run(self, policy):
        _submit_approved(policy)
        return execute(policy)

    def test_missing_target_pod(self):
        result = self._run(_policy("POL-A", PolicyType.POD_RESTART))
        self.assertEqual(result.status, HealStatus.FAILED)
        self.assertEqual(reasons.code_of(result.error), reasons.TARGET_MISSING)
        self.assertEqual(reasons.code_of(gateway.get("POL-A").status_reason), reasons.TARGET_MISSING)

    @patch("src.heal.executor.k8s.get_pod", return_value=None)
    def test_pod_not_found_is_recorded_in_failed_actions(self, _get_pod):
        result = self._run(_policy("POL-B", PolicyType.POD_RESTART, target_pod="gone"))
        self.assertEqual(reasons.code_of(result.error), reasons.POD_NOT_FOUND)
        records = _failed_records()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["policy"]["policy_id"], "POL-B")

    @patch("src.heal.executor.k8s.get_pod")
    def test_pod_without_owner(self, get_pod):
        get_pod.return_value = PodInfo(name="bare", namespace="default", node_name="gpu-worker-01",
                                       phase="Running", uid="u1", owner_kind="", owner_name="")
        result = self._run(_policy("POL-C", PolicyType.POD_RESTART, target_pod="bare"))
        self.assertEqual(reasons.code_of(result.error), reasons.POD_NO_OWNER)
        self.assertEqual(len(_failed_records()), 1)

    @patch("src.heal.executor.k8s.cordon_node", side_effect=RuntimeError("K8s API 403: forbidden"))
    def test_k8s_exception(self, _cordon):
        result = self._run(_policy("POL-D", PolicyType.NODE_CORDON))
        self.assertEqual(reasons.code_of(result.error), reasons.K8S_ERROR)
        self.assertIn("403", result.error)
        self.assertEqual(len(_failed_records()), 1)

    def test_success_leaves_no_failure_record(self):
        result = self._run(_policy("POL-E", PolicyType.MONITOR_ONLY))
        self.assertEqual(result.status, HealStatus.SUCCESS)
        self.assertEqual(_failed_records(), [])
        self.assertIsNone(gateway.get("POL-E").status_reason)


class TestScaleInReporting(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def tearDown(self):
        gateway.clear_store()

    @patch("src.heal.executor.k8s.list_pods")
    def test_candidates_found_in_other_namespace(self, list_pods):
        list_pods.return_value = [
            PodInfo(name="wl", namespace="gpu-demo", node_name="gpu-worker-01",
                    phase="Running", gpu_requested=1),
        ]
        policy = _policy("POL-SI1", PolicyType.SCALE_IN)
        _submit_approved(policy)
        result = execute(policy)

        list_pods.assert_called_once_with(namespace=None, node_name="gpu-worker-01")
        self.assertEqual(result.result["candidate_count"], 1)
        self.assertEqual(result.result["gpu_pod_candidates"], ["gpu-demo/wl"])
        self.assertEqual(reasons.code_of(result.result["reason"]), reasons.REPORT_ONLY)

    @patch("src.heal.executor.k8s.list_pods", return_value=[])
    def test_no_candidates_reason(self, _list_pods):
        policy = _policy("POL-SI2", PolicyType.SCALE_IN)
        _submit_approved(policy)
        result = execute(policy)
        self.assertEqual(reasons.code_of(result.result["reason"]), reasons.NO_CANDIDATES)

    @patch("src.heal.executor.k8s.list_pods", return_value=[])
    def test_reason_reaches_policy_record(self, _list_pods):
        from src.heal.flow import run_policy_flow
        policy = _policy("POL-SI3", PolicyType.SCALE_IN)
        _submit_approved(policy)
        run_policy_flow(policy)

        stored = gateway.get("POL-SI3")
        self.assertEqual(stored.status, PolicyStatus.VERIFIED)
        self.assertEqual(reasons.code_of(stored.status_reason), reasons.NO_CANDIDATES)


if __name__ == "__main__":
    unittest.main(verbosity=2)
