import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import tempfile
import unittest

# 운영 상태 파일(data/gateway-state.jsonl)에 쓰면 안 됨. 한번 오염되면 데몬 재시작 때
# 더미 정책이 복원돼서 실행까지 된다. src.gateway import 전에 경로를 바꿔둔다.
from src import config as _config
_config.GATEWAY_STATE_PATH = os.path.join(
    tempfile.mkdtemp(prefix="allocation-gw-test-"), "gateway-state.jsonl"
)

from src.models import PolicyCandidate, PolicyType, RiskLevel, PolicyStatus
from src.gateway import gateway


def _reset_store():
    gateway.clear_store()


def _make_policy(risk: RiskLevel, pid: str = "POL-001",
                 ptype: PolicyType = PolicyType.MONITOR_ONLY) -> PolicyCandidate:
    return PolicyCandidate(
        policy_id=pid,
        policy_type=ptype,
        risk_level=risk,
        trigger_rule="RULE-TEST",
        description="Test policy",
        target_node="gpu-node-01",
    )


class TestGatewaySubmit(unittest.TestCase):

    def setUp(self):
        _reset_store()

    def test_low_risk_auto_approved(self):
        p = gateway.submit(_make_policy(RiskLevel.LOW, "POL-LOW"))
        self.assertEqual(p.status, PolicyStatus.AUTO_APPROVED)
        self.assertEqual(p.approved_by, "system:auto")
        self.assertIsNotNone(p.approved_at)

    def test_medium_risk_awaiting_approval(self):
        p = gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-MED"))
        self.assertEqual(p.status, PolicyStatus.AWAITING_APPROVAL)
        self.assertIsNone(p.approved_by)

    def test_high_risk_awaiting_approval(self):
        p = gateway.submit(_make_policy(RiskLevel.HIGH, "POL-HIGH"))
        self.assertEqual(p.status, PolicyStatus.AWAITING_APPROVAL)

    def test_submitted_policy_stored(self):
        gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-STORED"))
        with gateway._store_lock:
            self.assertIn("POL-STORED", gateway._store)


class TestGatewayApprove(unittest.TestCase):

    def setUp(self):
        _reset_store()

    def test_approve_medium_policy(self):
        gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-A"))
        result = gateway.approve("POL-A", approved_by="admin-01")
        self.assertIsNotNone(result)
        self.assertEqual(result.status, PolicyStatus.APPROVED)
        self.assertEqual(result.approved_by, "admin-01")

    def test_approve_not_found(self):
        result = gateway.approve("NONEXISTENT")
        self.assertIsNone(result)

    def test_approve_already_approved(self):
        # AUTO_APPROVED 상태에 approve 때리면 None
        gateway.submit(_make_policy(RiskLevel.LOW, "POL-B"))
        result = gateway.approve("POL-B")
        self.assertIsNone(result)


class TestGatewayReject(unittest.TestCase):

    def setUp(self):
        _reset_store()

    def test_reject_policy(self):
        gateway.submit(_make_policy(RiskLevel.HIGH, "POL-R"))
        result = gateway.reject("POL-R", reason="too risky", rejected_by="admin")
        self.assertIsNotNone(result)
        self.assertEqual(result.status, PolicyStatus.REJECTED)


class TestGatewayGetReady(unittest.TestCase):

    def setUp(self):
        _reset_store()

    def test_get_approved_ready(self):
        gateway.submit(_make_policy(RiskLevel.LOW, "POL-C1"))    # AUTO_APPROVED
        gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-C2")) # AWAITING_APPROVAL
        gateway.approve("POL-C2", "admin")                        # → APPROVED
        gateway.submit(_make_policy(RiskLevel.HIGH, "POL-C3"))   # AWAITING (미승인)

        ready = gateway.get_approved_ready()
        ready_ids = {p.policy_id for p in ready}
        self.assertIn("POL-C1", ready_ids)
        self.assertIn("POL-C2", ready_ids)
        self.assertNotIn("POL-C3", ready_ids)

    def test_get_pending_approvals(self):
        gateway.submit(_make_policy(RiskLevel.LOW, "POL-D1"))
        gateway.submit(_make_policy(RiskLevel.HIGH, "POL-D2"))
        gateway.submit(_make_policy(RiskLevel.MEDIUM, "POL-D3"))

        pending = gateway.get_pending_approvals()
        pending_ids = {p.policy_id for p in pending}
        self.assertNotIn("POL-D1", pending_ids)  # AUTO_APPROVED
        self.assertIn("POL-D2", pending_ids)
        self.assertIn("POL-D3", pending_ids)


class TestGatewayMarkDone(unittest.TestCase):

    def setUp(self):
        _reset_store()

    def test_mark_executing_and_done(self):
        gateway.submit(_make_policy(RiskLevel.LOW, "POL-E"))
        gateway.mark_executing("POL-E")
        with gateway._store_lock:
            self.assertEqual(gateway._store["POL-E"].status, PolicyStatus.EXECUTING)

        gateway.mark_done("POL-E", success=True)
        with gateway._store_lock:
            self.assertEqual(gateway._store["POL-E"].status, PolicyStatus.EXECUTED)

    def test_mark_done_failed(self):
        gateway.submit(_make_policy(RiskLevel.LOW, "POL-F"))
        gateway.mark_done("POL-F", success=False)
        with gateway._store_lock:
            self.assertEqual(gateway._store["POL-F"].status, PolicyStatus.FAILED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
