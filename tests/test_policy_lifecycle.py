import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import tempfile
import unittest
from unittest.mock import patch

from src import config as _config
_config.GATEWAY_STATE_PATH = os.path.join(
    tempfile.mkdtemp(prefix="management-lifecycle-test-"), "gateway-state.jsonl"
)

from src.dpe import active_anomalies as aa
from src.dpe.event_handler import handle_event
from src.gateway import gateway
from src.heal.flow import run_policy_flow
from src.models import ExecutionResult, HealStatus, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel


def _event(status="firing", episode_id="ep-1", anomaly_type="RULE-GPU-XID-FATAL", node_id="gpu-worker-01"):
    event = {
        "anomaly_id": f"X-{episode_id}",
        "anomaly_type": anomaly_type,
        "severity": "critical",
        "node_id": node_id,
        "rule_id": anomaly_type,
        "description": "테스트",
        "evidence": {},
        "status": status,
    }
    if episode_id:
        event["episode_id"] = episode_id
    return event


def _policy(policy_id="POL-1", episode_id="ep-1", policy_type=PolicyType.NODE_CORDON):
    return PolicyCandidate(
        policy_id=policy_id,
        policy_type=policy_type,
        risk_level=RiskLevel.HIGH,
        trigger_rule="RULE-GPU-XID-FATAL",
        description="테스트",
        target_node="gpu-worker-01",
        episode_id=episode_id,
    )


class TestCancelOnResolve(unittest.TestCase):

    def setUp(self):
        aa.clear(); gateway.clear_store()

    def tearDown(self):
        aa.clear(); gateway.clear_store()

    def test_awaiting_policy_is_cancelled(self):
        submitted = handle_event(_event())
        cordon = [p for p in submitted if p.policy_type == PolicyType.NODE_CORDON][0]
        self.assertEqual(cordon.status, PolicyStatus.AWAITING_APPROVAL)

        handle_event(_event(status="resolved"))

        after = gateway.get(cordon.policy_id)
        self.assertEqual(after.status, PolicyStatus.CANCELLED)
        self.assertIn("해제", after.status_reason)

    def test_executed_policy_is_left_alone(self):
        gateway.submit(_policy("POL-DONE"))
        gateway.mark_done("POL-DONE", success=True)
        handle_event(_event(status="resolved"))
        self.assertEqual(gateway.get("POL-DONE").status, PolicyStatus.EXECUTED)

    def test_other_episode_is_not_touched(self):
        gateway.submit(_policy("POL-OTHER", episode_id="ep-other"))
        handle_event(_event(status="resolved"))
        self.assertEqual(gateway.get("POL-OTHER").status, PolicyStatus.AWAITING_APPROVAL)

    def test_resolved_without_episode_cancels_nothing(self):
        gateway.submit(_policy("POL-NOEP", episode_id=None))
        handle_event(_event(status="resolved", episode_id=None))
        self.assertEqual(gateway.get("POL-NOEP").status, PolicyStatus.AWAITING_APPROVAL)


class TestIdempotentPolicyCreation(unittest.TestCase):

    def setUp(self):
        aa.clear(); gateway.clear_store()

    def tearDown(self):
        aa.clear(); gateway.clear_store()

    def _finish_all_policies(self):
        for policy in gateway.list_all():
            gateway.mark_done(policy.policy_id, success=True)

    def test_repeat_of_same_episode_creates_nothing_even_after_previous_finished(self):
        first = handle_event(_event())
        self.assertTrue(first)
        self._finish_all_policies()

        again = handle_event(_event())
        self.assertEqual(again, [])

    def test_other_node_still_gets_its_own_policy(self):
        handle_event(_event(episode_id="ep-w1", node_id="gpu-worker-01"))
        other = handle_event(_event(episode_id="ep-w2", node_id="gpu-worker-02"))
        self.assertTrue(other)

    def test_refire_after_resolve_creates_again(self):
        handle_event(_event(episode_id="ep-1"))
        handle_event(_event(status="resolved", episode_id="ep-1"))
        again = handle_event(_event(episode_id="ep-2"))
        self.assertTrue(again)

    def test_event_without_episode_keeps_old_behavior(self):
        handle_event(_event(episode_id=None, node_id="gpu-worker-02"))
        blocked_while_active = handle_event(_event(episode_id=None, node_id="gpu-worker-02"))
        self.assertEqual(blocked_while_active, [])

        self._finish_all_policies()
        again = handle_event(_event(episode_id=None, node_id="gpu-worker-02"))
        self.assertTrue(again)


class TestRejectAndReapprove(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def tearDown(self):
        gateway.clear_store()

    def test_reject_reason_is_stored(self):
        gateway.submit(_policy("POL-REJ"))
        gateway.reject("POL-REJ", reason="점검 중", rejected_by="admin")
        policy = gateway.get("POL-REJ")
        self.assertEqual(policy.status, PolicyStatus.REJECTED)
        self.assertEqual(policy.status_reason, "점검 중")

    def test_escalated_policy_can_be_approved_again(self):
        gateway.submit(_policy("POL-ESC"))
        gateway.get("POL-ESC").status = PolicyStatus.ESCALATED
        approved = gateway.approve("POL-ESC", approved_by="admin")
        self.assertIsNotNone(approved)
        self.assertEqual(approved.status, PolicyStatus.APPROVED)

    def test_cancelled_policy_cannot_be_approved(self):
        gateway.submit(_policy("POL-CAN"))
        gateway.cancel("POL-CAN", reason="이상 해제됨")
        with self.assertRaises(gateway.InvalidTransition):
            gateway.approve("POL-CAN")

    def test_executing_policy_cannot_be_cancelled(self):
        gateway.submit(_policy("POL-EXEC"))
        gateway.approve("POL-EXEC", "admin")
        gateway.claim_for_execution("POL-EXEC")
        self.assertIsNone(gateway.cancel("POL-EXEC", reason="늦은 해제"))
        self.assertEqual(gateway.get("POL-EXEC").status, PolicyStatus.EXECUTING)


class TestPreExecutionRecheck(unittest.TestCase):

    def setUp(self):
        aa.clear(); gateway.clear_store()

    def tearDown(self):
        aa.clear(); gateway.clear_store()

    def _ok_result(self, policy):
        return ExecutionResult(execution_id="EXEC-T", policy=policy, status=HealStatus.SUCCESS)

    def test_resolved_episode_is_not_executed(self):
        policy = _policy("POL-R1")
        gateway.submit(policy)
        aa.observe(_event(status="resolved", episode_id="ep-1"))

        with patch("src.heal.flow.execute") as execute:
            result = run_policy_flow(policy)

        execute.assert_not_called()
        self.assertEqual(result.status, HealStatus.CANCELLED)
        self.assertEqual(gateway.get("POL-R1").status, PolicyStatus.CANCELLED)

    def test_unknown_episode_still_executes(self):
        policy = _policy("POL-R2")
        gateway.submit(policy)

        with patch("src.heal.flow.execute", side_effect=self._ok_result) as execute, \
             patch("src.heal.flow.verify", side_effect=lambda r: r):
            run_policy_flow(policy)

        execute.assert_called_once()

    def test_polling_policy_without_episode_still_executes(self):
        policy = _policy("POL-R3", episode_id=None, policy_type=PolicyType.SCALE_IN)
        gateway.submit(policy)
        aa.observe(_event(status="resolved", episode_id="ep-1"))

        with patch("src.heal.flow.execute", side_effect=self._ok_result) as execute, \
             patch("src.heal.flow.verify", side_effect=lambda r: r):
            run_policy_flow(policy)

        execute.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
