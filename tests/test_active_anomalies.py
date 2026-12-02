import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from unittest.mock import patch

from src.dpe import active_anomalies as aa
from src.dpe.event_handler import handle_event
from src.gateway import gateway
from src.models import PolicyType


def _event(status="firing", episode_id="ep-0001", anomaly_type="RULE-GPU-XID-FATAL", node_id="gpu-worker-01"):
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


class TestActiveAnomalySet(unittest.TestCase):

    def setUp(self):
        aa.clear()

    def tearDown(self):
        aa.clear()

    def test_firing_adds_entry(self):
        self.assertEqual(aa.observe(_event()), aa.ADDED)
        entries = aa.snapshot()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["episode_id"], "ep-0001")
        self.assertEqual(entries[0]["anomaly_type"], "RULE-GPU-XID-FATAL")

    def test_repeated_firing_refreshes_without_duplicating(self):
        aa.observe(_event())
        self.assertEqual(aa.observe(_event()), aa.REFRESHED)
        self.assertEqual(len(aa.snapshot()), 1)

    def test_resolved_removes_entry(self):
        aa.observe(_event())
        self.assertEqual(aa.observe(_event(status="resolved")), aa.REMOVED)
        self.assertEqual(aa.snapshot(), [])

    def test_resolved_for_unknown_episode_is_noop(self):
        aa.observe(_event(episode_id="ep-other"))
        self.assertEqual(aa.observe(_event(status="resolved")), aa.RESOLVED_UNKNOWN)
        self.assertEqual([e["episode_id"] for e in aa.snapshot()], ["ep-other"])

    def test_event_without_episode_id_is_not_tracked(self):
        self.assertEqual(aa.observe(_event(episode_id=None)), aa.UNTRACKED)
        self.assertEqual(aa.snapshot(), [])

    def test_snapshot_filters_by_node(self):
        aa.observe(_event(episode_id="ep-1", node_id="gpu-worker-01"))
        aa.observe(_event(episode_id="ep-2", node_id="gpu-worker-02"))
        self.assertEqual([e["episode_id"] for e in aa.snapshot("gpu-worker-02")], ["ep-2"])

    def test_snapshot_is_a_copy(self):
        aa.observe(_event())
        aa.snapshot()[0]["node_id"] = "changed"
        self.assertEqual(aa.snapshot()[0]["node_id"], "gpu-worker-01")


class TestHandleEventUpdatesActiveSet(unittest.TestCase):

    def setUp(self):
        aa.clear()
        gateway.clear_store()

    def tearDown(self):
        aa.clear()
        gateway.clear_store()

    def test_firing_event_adds_and_still_creates_policies(self):
        with patch.object(gateway, "_persist"):
            submitted = handle_event(_event())
        self.assertEqual(len(aa.snapshot()), 1)
        self.assertIn(PolicyType.NODE_CORDON, [p.policy_type for p in submitted])

    def test_resolved_event_removes_and_still_creates_no_policy(self):
        with patch.object(gateway, "_persist"):
            handle_event(_event())
        with patch.object(gateway, "submit") as submit:
            submitted = handle_event(_event(status="resolved"))
        self.assertEqual(submitted, [])
        submit.assert_not_called()
        self.assertEqual(aa.snapshot(), [])


class TestStaleFiring(unittest.TestCase):

    def setUp(self):
        aa.clear()
        gateway.clear_store()

    def tearDown(self):
        aa.clear()
        gateway.clear_store()

    def test_firing_after_resolved_is_stale_and_not_tracked(self):
        aa.observe(_event(status="resolved"))
        self.assertEqual(aa.observe(_event()), aa.STALE_FIRING)
        self.assertEqual(aa.snapshot(), [])
        self.assertTrue(aa.is_resolved("ep-0001"))

    def test_stale_firing_creates_no_policy(self):
        with patch.object(gateway, "_persist"):
            handle_event(_event(status="resolved"))
        with patch.object(gateway, "submit") as submit:
            submitted = handle_event(_event())
        self.assertEqual(submitted, [])
        submit.assert_not_called()

    def test_new_episode_after_resolution_still_fires(self):
        with patch.object(gateway, "_persist"):
            handle_event(_event(status="resolved"))
            submitted = handle_event(_event(episode_id="ep-0002"))
        self.assertIn(PolicyType.NODE_CORDON, [p.policy_type for p in submitted])


if __name__ == "__main__":
    unittest.main(verbosity=2)
