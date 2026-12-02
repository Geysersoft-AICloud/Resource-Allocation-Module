import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import time
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from src import config as _config
from src.gateway import gateway
from src.gateway.gateway import InvalidTransition
from src.heal import reasons
from src.models import PolicyCandidate, PolicyStatus, PolicyType, RiskLevel


def _make_policy(risk: RiskLevel, pid: str, ptype: PolicyType = PolicyType.MONITOR_ONLY,
                 node: str = "gpu-node-01") -> PolicyCandidate:
    return PolicyCandidate(
        policy_id=pid, policy_type=ptype, risk_level=risk,
        trigger_rule="RULE-TEST", description="Test policy", target_node=node,
    )


def _put(pid: str, ptype: PolicyType, status: PolicyStatus, reason: str | None = None) -> PolicyCandidate:
    p = _make_policy(RiskLevel.MEDIUM, pid, ptype=ptype)
    p.status = status
    p.status_reason = reason
    with gateway._store_lock:
        gateway._store[pid] = p
    return p


def _iso_epoch(value: str) -> float:
    return datetime.fromisoformat(value).timestamp()


class TestDecisionGuards(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def test_reject_executed_policy_is_invalid(self):
        _put("POL-X", PolicyType.NODE_CORDON, PolicyStatus.VERIFIED)
        with self.assertRaises(InvalidTransition):
            gateway.reject("POL-X", "too late", "admin")
        self.assertEqual(gateway.get("POL-X").status, PolicyStatus.VERIFIED)

    def test_reject_escalated_policy(self):
        _put("POL-E", PolicyType.NODE_CORDON, PolicyStatus.ESCALATED)
        self.assertEqual(gateway.reject("POL-E", "no", "admin").status, PolicyStatus.REJECTED)

    def test_not_found_is_none(self):
        self.assertIsNone(gateway.reject("NONE", "", "admin"))
        self.assertIsNone(gateway.hold("NONE", 60, "ops"))

    def test_invalid_label_rejected_before_transition(self):
        gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-L"))
        with self.assertRaises(ValueError):
            gateway.approve("POL-L", "admin", label="maybe")
        self.assertEqual(gateway.get("POL-L").status, PolicyStatus.AWAITING_APPROVAL)


class TestHoldAndEscalation(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def test_submit_sets_deadline(self):
        p = gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-D"))
        self.assertAlmostEqual(
            _iso_epoch(p.approval_deadline) - _iso_epoch(p.created_at),
            _config.GATEWAY_APPROVAL_TIMEOUT_SECONDS, delta=1.0)
        self.assertIsNone(gateway.submit(_make_policy(RiskLevel.LOW, "POL-D2")).approval_deadline)

    def test_hold_extends_deadline(self):
        p = gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-H"))
        before = _iso_epoch(p.approval_deadline)
        held = gateway.hold("POL-H", 600, held_by="ops", note="waiting for owner")
        self.assertAlmostEqual(_iso_epoch(held.approval_deadline) - before, 600, delta=1.0)
        self.assertEqual(held.status, PolicyStatus.AWAITING_APPROVAL)

    def test_hold_prevents_escalation_until_new_deadline(self):
        gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-H2"))
        gateway.hold("POL-H2", 600, held_by="ops")
        base = _config.GATEWAY_APPROVAL_TIMEOUT_SECONDS
        self.assertEqual(gateway.escalate_expired(now=time.time() + base + 300), [])
        self.assertEqual(len(gateway.escalate_expired(now=time.time() + base + 700)), 1)

    def test_hold_escalated_returns_to_awaiting(self):
        gateway.submit(_make_policy(RiskLevel.HIGH, "POL-H3"))
        gateway.escalate_expired(now=time.time() + 10_000)
        self.assertEqual(gateway.get("POL-H3").status, PolicyStatus.ESCALATED)
        held = gateway.hold("POL-H3", 1800, held_by="senior")
        self.assertEqual(held.status, PolicyStatus.AWAITING_APPROVAL)

    def test_hold_extends_from_now_when_deadline_passed(self):
        p = _put("POL-H5", PolicyType.NODE_CORDON, PolicyStatus.ESCALATED)
        p.approval_deadline = datetime.fromtimestamp(time.time() - 7200, tz=timezone.utc).isoformat()
        held = gateway.hold("POL-H5", 1800, held_by="senior")
        self.assertGreater(_iso_epoch(held.approval_deadline), time.time() + 1700)
        self.assertEqual(gateway.escalate_expired(), [])

    def test_hold_invalid_on_approved(self):
        gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-H4"))
        gateway.approve("POL-H4", "admin")
        with self.assertRaises(InvalidTransition):
            gateway.hold("POL-H4", 60, "ops")

    def test_escalate_only_past_deadline(self):
        gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-T1"))
        base = _config.GATEWAY_APPROVAL_TIMEOUT_SECONDS
        self.assertEqual(gateway.escalate_expired(now=time.time() + base - 5), [])
        self.assertEqual(len(gateway.escalate_expired(now=time.time() + base + 5)), 1)
        self.assertEqual(gateway.get("POL-T1").status, PolicyStatus.ESCALATED)

    def test_escalated_is_pending_but_not_re_escalated(self):
        gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-T2"))
        gateway.escalate_expired(now=time.time() + 10_000)
        self.assertEqual(gateway.escalate_expired(now=time.time() + 20_000), [])
        self.assertIn("POL-T2", {p.policy_id for p in gateway.get_pending_approvals()})

    def test_old_record_without_deadline_uses_created_at(self):
        p = _put("POL-T3", PolicyType.MONITOR_ONLY, PolicyStatus.AWAITING_APPROVAL)
        p.approval_deadline = None
        base = _config.GATEWAY_APPROVAL_TIMEOUT_SECONDS
        self.assertEqual(len(gateway.escalate_expired(now=time.time() + base + 1)), 1)

    def test_escalated_does_not_count_toward_queue_cap(self):
        for i in range(3):
            _put(f"POL-ESC-{i}", PolicyType.SCALE_IN, PolicyStatus.ESCALATED)
        with patch.object(_config, "DPE_MAX_PENDING_POLICIES", 3):
            p = gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-NEW"))
        self.assertEqual(p.status, PolicyStatus.AWAITING_APPROVAL)


class TestClaim(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def test_claim_is_single_shot(self):
        gateway.submit(_make_policy(RiskLevel.LOW, "POL-CL"))
        first = gateway.claim_for_execution("POL-CL")
        self.assertEqual(first.status, PolicyStatus.EXECUTING)
        self.assertIsNone(gateway.claim_for_execution("POL-CL"))
        self.assertIsNone(gateway.claim_for_execution("NONE"))

    def test_claim_refuses_awaiting_and_cancelled(self):
        gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-CL2"))
        self.assertIsNone(gateway.claim_for_execution("POL-CL2"))
        gateway.approve("POL-CL2", "admin")
        gateway.cancel("POL-CL2", reason="해제")
        self.assertIsNone(gateway.claim_for_execution("POL-CL2"))


class TestFeedback(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def test_apply_feedback_success_and_failure(self):
        _put("POL-FB1", PolicyType.SCALE_OUT, PolicyStatus.EXECUTED)
        self.assertEqual(gateway.apply_feedback("POL-FB1", True).status, PolicyStatus.VERIFIED)
        _put("POL-FB2", PolicyType.REBALANCE, PolicyStatus.EXECUTED)
        p = gateway.apply_feedback("POL-FB2", False, "no capacity")
        self.assertEqual(p.status, PolicyStatus.FAILED)
        self.assertEqual(reasons.code_of(p.status_reason), reasons.ORCHESTRATOR_FAILED)
        self.assertIn("no capacity", p.status_reason)
        self.assertIsNone(gateway.apply_feedback("NONE", True))

    def test_apply_feedback_rejects_wrong_type_or_state(self):
        _put("POL-FB3", PolicyType.NODE_CORDON, PolicyStatus.EXECUTED)
        with self.assertRaises(InvalidTransition):
            gateway.apply_feedback("POL-FB3", True)
        _put("POL-FB4", PolicyType.SCALE_OUT, PolicyStatus.EXECUTED)
        gateway.apply_feedback("POL-FB4", True)
        with self.assertRaises(InvalidTransition):
            gateway.apply_feedback("POL-FB4", False)

    def test_early_feedback_is_not_downgraded_by_mark_done(self):
        _put("POL-FB5", PolicyType.SCALE_OUT, PolicyStatus.EXECUTING)
        gateway.apply_feedback("POL-FB5", True)
        gateway.mark_done("POL-FB5", True)
        self.assertEqual(gateway.get("POL-FB5").status, PolicyStatus.VERIFIED)

    def test_feedback_deadline_times_out(self):
        _put("POL-FB6", PolicyType.SCALE_OUT, PolicyStatus.EXECUTED)
        with patch.object(_config, "KETI_FEEDBACK_TIMEOUT_SECONDS", 600):
            gateway.mark_awaiting_feedback("POL-FB6")
        gateway.escalate_expired(now=time.time() + 300)
        self.assertEqual(gateway.get("POL-FB6").status, PolicyStatus.EXECUTED)
        gateway.escalate_expired(now=time.time() + 700)
        p = gateway.get("POL-FB6")
        self.assertEqual(p.status, PolicyStatus.FAILED)
        self.assertEqual(reasons.code_of(p.status_reason), reasons.FEEDBACK_TIMEOUT)
        self.assertIsNone(p.feedback_deadline)


class TestRollbackClaim(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def test_begin_rollback_is_single_shot_and_restorable(self):
        _put("POL-RB1", PolicyType.NODE_CORDON, PolicyStatus.VERIFIED)
        policy, previous = gateway.begin_rollback("POL-RB1", "ops")
        self.assertEqual(previous, PolicyStatus.VERIFIED)
        self.assertEqual(policy.status, PolicyStatus.EXECUTING)
        with self.assertRaises(InvalidTransition):
            gateway.begin_rollback("POL-RB1", "ops2")
        gateway.restore_status("POL-RB1", previous)
        self.assertEqual(gateway.get("POL-RB1").status, PolicyStatus.VERIFIED)

    def test_verify_stage_failure_is_rollbackable(self):
        _put("POL-RB2", PolicyType.NODE_CORDON, PolicyStatus.FAILED,
             reason=reasons.format_reason(reasons.VERIFY_INCONCLUSIVE, "x"))
        self.assertIsNotNone(gateway.begin_rollback("POL-RB2", "ops"))

    def test_execution_failure_is_not_rollbackable(self):
        _put("POL-RB3", PolicyType.NODE_CORDON, PolicyStatus.FAILED,
             reason=reasons.format_reason(reasons.K8S_ERROR, "403"))
        with self.assertRaises(InvalidTransition):
            gateway.begin_rollback("POL-RB3", "ops")

    def test_executed_and_other_types_are_not_rollbackable(self):
        _put("POL-RB4", PolicyType.NODE_CORDON, PolicyStatus.EXECUTED)
        _put("POL-RB5", PolicyType.MONITOR_ONLY, PolicyStatus.VERIFIED)
        for pid in ("POL-RB4", "POL-RB5"):
            with self.assertRaises(InvalidTransition):
                gateway.begin_rollback(pid, "ops")
        self.assertIsNone(gateway.begin_rollback("NONE"))


class TestPersistence(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()
        self.path = os.path.join(_isolate.TMPDIR, f"state-{time.time_ns()}.jsonl")
        self._orig = _config.GATEWAY_STATE_PATH
        _config.GATEWAY_STATE_PATH = self.path

    def tearDown(self):
        _config.GATEWAY_STATE_PATH = self._orig
        gateway.clear_store()

    def _rec(self, pid, status, **extra):
        p = _make_policy(RiskLevel.MEDIUM, pid)
        p.status = status
        for k, v in extra.items():
            setattr(p, k, v)
        return json.dumps(p.to_dict())

    def _lines(self):
        with open(self.path, encoding="utf-8") as fp:
            return [json.loads(l) for l in fp if l.strip().startswith("{") and l.strip().endswith("}")]

    def test_load_state(self):
        with open(self.path, "w", encoding="utf-8") as fp:
            fp.write("\n".join([
                self._rec("POL-A", PolicyStatus.APPROVED),
                self._rec("POL-A", PolicyStatus.VERIFIED),
                self._rec("POL-B", PolicyStatus.AWAITING_APPROVAL),
                self._rec("POL-C", PolicyStatus.EXECUTING),
                self._rec("POL-D", PolicyStatus.ESCALATED),
                "{not json",
            ]) + "\n")
        self.assertEqual(gateway.load_state(), 1)
        with gateway._store_lock:
            self.assertEqual(set(gateway._store), {"POL-B"})
        self.assertIsNotNone(gateway.get("POL-B").approval_deadline)
        tail = {r["policy_id"]: r for r in self._lines()[-2:]}
        self.assertEqual(tail["POL-C"]["status"], "failed")
        self.assertEqual(reasons.code_of(tail["POL-C"]["status_reason"]), reasons.INTERRUPTED)
        self.assertEqual(tail["POL-D"]["status"], "cancelled")
        self.assertEqual(reasons.code_of(tail["POL-D"]["status_reason"]), reasons.RESTART_NOT_RESUMED)

    def test_load_state_keeps_escalated_of_carried_over_episodes(self):
        with open(self.path, "w", encoding="utf-8") as fp:
            fp.write("\n".join([
                self._rec("POL-KEEP", PolicyStatus.ESCALATED, episode_id="ep-live"),
                self._rec("POL-OLD", PolicyStatus.ESCALATED, episode_id="ep-gone"),
                self._rec("POL-NOEP", PolicyStatus.ESCALATED),
                self._rec("POL-DONE", PolicyStatus.VERIFIED, episode_id="ep-live"),
            ]) + "\n")
        self.assertEqual(gateway.load_state(keep_escalated_episodes={"ep-live"}), 1)
        with gateway._store_lock:
            self.assertEqual(set(gateway._store), {"POL-KEEP"})
        self.assertEqual(gateway.approve("POL-KEEP", "admin").status, PolicyStatus.APPROVED)
        closed = {r["policy_id"]: r["status"] for r in self._lines() if r["status"] == "cancelled"}
        self.assertEqual(closed, {"POL-OLD": "cancelled", "POL-NOEP": "cancelled"})

    def test_persist_one_line_per_transition(self):
        gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-P"))
        gateway.approve("POL-P", "admin")
        gateway.claim_for_execution("POL-P")
        self.assertEqual([r["status"] for r in self._lines()], ["awaiting_approval", "approved", "executing"])

    def test_read_audit_log_tail(self):
        for i in range(5):
            gateway.submit(_make_policy(RiskLevel.LOW, f"POL-AUD-{i}", node=f"n{i}"))
        self.assertEqual([r["policy_id"] for r in gateway.read_audit_log(limit=3)],
                         ["POL-AUD-2", "POL-AUD-3", "POL-AUD-4"])
        self.assertEqual(gateway.read_audit_log(limit=100)[0]["policy_id"], "POL-AUD-0")


if __name__ == "__main__":
    unittest.main(verbosity=2)
