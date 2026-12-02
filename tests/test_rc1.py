import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import time
import unittest
from unittest.mock import patch

from src import config
from src.dpe import active_anomalies as aa
from src.dpe.event_handler import handle_event
from src.gateway import gateway
from src.heal import reasons
from src.integration import anomaly_store, response_store
from src.models import PolicyCandidate, PolicyStatus, PolicyType, RiskLevel


def _event(episode_id="ep-1", node_id="gpu-worker-01", status="firing"):
    return {"anomaly_id": f"X-{episode_id}", "anomaly_type": "RULE-GPU-XID-FATAL", "severity": "critical",
            "node_id": node_id, "rule_id": "RULE-GPU-XID-FATAL", "description": "테스트", "evidence": {},
            "status": status, "episode_id": episode_id}


def _restart(keep=frozenset()):
    gateway.clear_store()
    aa.clear()
    gateway.load_state(keep_escalated_episodes=keep)
    aa.restore_created(gateway.loaded_episodes())


class _StateFileCase(unittest.TestCase):

    def setUp(self):
        self.path = os.path.join(_isolate.TMPDIR, f"rc1-{time.time_ns()}.jsonl")
        self._orig = config.GATEWAY_STATE_PATH
        config.GATEWAY_STATE_PATH = self.path
        gateway.clear_store()
        aa.clear()

    def tearDown(self):
        config.GATEWAY_STATE_PATH = self._orig
        gateway.clear_store()
        aa.clear()

    def _lines(self):
        with open(self.path, encoding="utf-8") as fp:
            return [json.loads(line) for line in fp if line.strip()]

    def _escalate_all(self):
        gateway.escalate_expired(now=time.time() + 10 * config.GATEWAY_APPROVAL_TIMEOUT_SECONDS)


class TestRestartClosesEscalated(_StateFileCase):

    def _write(self, *policies):
        with open(self.path, "w", encoding="utf-8") as fp:
            for p in policies:
                fp.write(json.dumps(p.to_dict(), ensure_ascii=False) + "\n")

    def _p(self, pid, status, episode_id=None, ptype=PolicyType.NODE_SCALE_IN):
        p = PolicyCandidate(policy_id=pid, policy_type=ptype, risk_level=RiskLevel.HIGH, trigger_rule="GPULowUtilization",
                            description="t", target_node="gpu-worker-01", episode_id=episode_id)
        p.status = status
        return p

    def test_escalated_closed_once_with_reason_and_one_insert(self):
        self._write(self._p("POL-E1", PolicyStatus.ESCALATED, "ep-a"),
                    self._p("POL-E2", PolicyStatus.ESCALATED),
                    self._p("POL-V", PolicyStatus.VERIFIED, "ep-b", PolicyType.MONITOR_ONLY))
        with patch.object(config, "RESPONSE_RECORD_TO_CLICKHOUSE", True), \
                patch.object(anomaly_store, "insert_rows") as ins:
            self.assertEqual(gateway.load_state(), 0)
        self.assertEqual(ins.call_count, 1)
        rows = ins.call_args.args[1]
        self.assertEqual({r["policy_id"] for r in rows}, {"POL-E1", "POL-E2"})
        self.assertTrue(all(r["policy_status"] == "cancelled" and r["reason"].startswith(reasons.RESTART_NOT_RESUMED)
                            for r in rows))
        self.assertEqual({json.loads(r["result"])["decided_by"] for r in rows}, {"system:restart"})
        last = {r["policy_id"]: r for r in self._lines()}
        self.assertEqual(last["POL-E1"]["status"], "cancelled")
        self.assertEqual(reasons.code_of(last["POL-E2"]["status_reason"]), reasons.RESTART_NOT_RESUMED)
        self.assertEqual(last["POL-V"]["status"], "verified")
        self.assertEqual(gateway.get_pending_approvals(), [])

        before = len(self._lines())
        with patch.object(config, "RESPONSE_RECORD_TO_CLICKHOUSE", True), \
                patch.object(anomaly_store, "insert_rows") as ins:
            gateway.load_state()
        ins.assert_not_called()
        self.assertEqual(len(self._lines()), before)
        self.assertEqual(gateway.loaded_episodes(), {"ep-a": {}, "ep-b": {}})

    def test_loaded_episodes_lists_restart_cancelled_by_type(self):
        self._write(self._p("POL-E1", PolicyStatus.ESCALATED, "ep-a"),
                    self._p("POL-E3", PolicyStatus.ESCALATED, "ep-a"),
                    self._p("POL-KEEP", PolicyStatus.ESCALATED, "ep-live"),
                    self._p("POL-V", PolicyStatus.VERIFIED, "ep-b", PolicyType.MONITOR_ONLY))
        gateway.load_state(keep_escalated_episodes={"ep-live"})
        self.assertEqual(gateway.loaded_episodes(),
                         {"ep-a": {"node_scale_in": ["POL-E1", "POL-E3"]}, "ep-live": {}, "ep-b": {}})
        self.assertEqual(gateway.get("POL-KEEP").status, PolicyStatus.ESCALATED)

    def test_record_closed_many_off_or_empty_does_nothing(self):
        with patch.object(anomaly_store, "insert_rows") as ins:
            self.assertFalse(response_store.record_closed_many([self._p("POL-X", PolicyStatus.CANCELLED)]))
            with patch.object(config, "RESPONSE_RECORD_TO_CLICKHOUSE", True):
                self.assertFalse(response_store.record_closed_many([]))
        ins.assert_not_called()

    def test_insert_failure_does_not_block_start(self):
        self._write(self._p("POL-E1", PolicyStatus.ESCALATED, "ep-a"))
        with patch.object(config, "RESPONSE_RECORD_TO_CLICKHOUSE", True), \
                patch.object(anomaly_store, "insert_rows", side_effect=RuntimeError("down")):
            gateway.load_state()
        self.assertEqual(self._lines()[-1]["status"], "cancelled")


class TestSameEpisodeAfterRestart(_StateFileCase):

    def test_resend_of_waiting_episode_creates_nothing(self):
        first = handle_event(_event())
        self.assertTrue(any(p.status == PolicyStatus.AWAITING_APPROVAL for p in first))
        _restart()
        self.assertEqual(handle_event(_event()), [])
        self.assertEqual({p.policy_id for p in gateway.list_all()}, {p.policy_id for p in first})

    def test_escalated_types_are_requested_again_once(self):
        first = handle_event(_event())
        waiting = {p.policy_type.value: p.policy_id for p in first if p.risk_level != RiskLevel.LOW}
        self.assertTrue(waiting)
        self._escalate_all()
        _restart()
        self.assertEqual(gateway.get_pending_approvals(), [])

        again = handle_event(_event())
        self.assertEqual({p.policy_type.value for p in again}, set(waiting))
        for p in again:
            self.assertEqual(p.status, PolicyStatus.AWAITING_APPROVAL)
            self.assertEqual(p.evidence["replaces_policy_ids"], [waiting[p.policy_type.value]])
            self.assertIn(waiting[p.policy_type.value], p.description)
            self.assertEqual(p.episode_id, "ep-1")
        self.assertEqual(handle_event(_event()), [])
        self._escalate_all()
        self.assertEqual(handle_event(_event()), [])

    def test_resumed_request_survives_next_restart_only_as_one_more(self):
        handle_event(_event())
        for _ in range(2):
            self._escalate_all()
            _restart()
            self.assertTrue(handle_event(_event()))
            self.assertEqual(handle_event(_event()), [])
        cordons = [r for r in self._lines() if r["policy_type"] == "node_cordon"]
        self.assertEqual(len({r["policy_id"] for r in cordons}), 3)

    def test_finished_episode_resend_blocked_but_new_episode_created(self):
        handle_event(_event("ep-old"))
        for p in gateway.list_all():
            gateway.mark_done(p.policy_id, success=True)
        _restart()
        self.assertEqual(handle_event(_event("ep-old")), [])
        self.assertTrue(handle_event(_event("ep-new")))

    def test_resolved_after_restart_still_cancels_resumed_request(self):
        handle_event(_event())
        self._escalate_all()
        _restart()
        again = handle_event(_event())
        handle_event(_event(status="resolved"))
        self.assertTrue(all(gateway.get(p.policy_id).status == PolicyStatus.CANCELLED for p in again))


if __name__ == "__main__":
    unittest.main(verbosity=2)
