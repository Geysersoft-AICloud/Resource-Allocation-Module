import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import unittest
from unittest.mock import patch

from src import config
from src.gateway import gateway
from src.integration import anomaly_store, labels
from src.models import PolicyCandidate, PolicyType, RiskLevel


def _policy(with_anomaly=True):
    evidence = {"source_anomaly_id": "RULE-GPU-TEMP-HIGH-a1b2c3d4", "source_anomaly_type": "RULE-GPU-TEMP-HIGH"} if with_anomaly else {}
    return PolicyCandidate(policy_id="POL-CORDON-1", policy_type=PolicyType.NODE_CORDON, risk_level=RiskLevel.HIGH,
                           trigger_rule="RULE-GPU-TEMP-HIGH", description="d", target_node="gpu-worker-01", evidence=evidence)


class TestLabels(unittest.TestCase):

    def setUp(self):
        if os.path.exists(config.LABELS_PATH):
            os.remove(config.LABELS_PATH)

    def test_label_for_action(self):
        self.assertEqual(labels.label_for_action("approve"), "true_positive")
        self.assertEqual(labels.label_for_action("reject"), "false_positive")
        self.assertEqual(labels.label_for_action("hold"), "hold")
        self.assertEqual(labels.label_for_action("reject", "true_positive"), "true_positive")
        self.assertIsNone(labels.label_for_action("rollback"))
        with self.assertRaises(ValueError):
            labels.label_for_action("approve", "maybe")

    @patch("src.integration.labels.anomaly_store.record_label", return_value=True)
    def test_record_writes_local_and_clickhouse(self, mock_ch):
        with patch.object(config, "LABEL_FEEDBACK_ENABLED", True):
            row = labels.record(_policy(), "reject", "ops-kim", "not a real problem", sync=True)
        self.assertEqual(row["label"], "false_positive")
        self.assertEqual(row["anomaly_id"], "RULE-GPU-TEMP-HIGH-a1b2c3d4")
        self.assertEqual(row["policy_id"], "POL-CORDON-1")
        self.assertEqual(row["anomaly_type"], "RULE-GPU-TEMP-HIGH")
        self.assertEqual(row["note"], "not a real problem")
        mock_ch.assert_called_once_with(row)
        with open(config.LABELS_PATH, encoding="utf-8") as fp:
            saved = json.loads(fp.readline())
        self.assertEqual(saved, row)
        self.assertEqual(labels.read_labels(10), [row])

    def test_polling_policy_or_disabled_records_nothing(self):
        with patch.object(config, "LABEL_FEEDBACK_ENABLED", True):
            self.assertIsNone(labels.record(_policy(with_anomaly=False), "approve", "ops", sync=True))
        with patch.object(config, "LABEL_FEEDBACK_ENABLED", False):
            self.assertIsNone(labels.record(_policy(), "approve", "ops", sync=True))
        self.assertFalse(os.path.exists(config.LABELS_PATH))

    @patch("src.integration.labels.anomaly_store.record_label", side_effect=RuntimeError("ch down"))
    def test_clickhouse_failure_keeps_local(self, mock_ch):
        with patch.object(config, "LABEL_FEEDBACK_ENABLED", True):
            try:
                labels.record(_policy(), "approve", "ops", sync=True)
            except RuntimeError:
                self.fail("ClickHouse failure must not propagate")
        self.assertEqual(len(labels.read_labels()), 1)

    @patch("src.integration.anomaly_store.urllib.request.urlopen")
    def test_anomaly_store_insert_shape(self, mock_urlopen):
        import io

        class _Resp(io.BytesIO):
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        mock_urlopen.return_value = _Resp(b"")
        self.assertTrue(anomaly_store.record_label({"anomaly_id": "a", "label": "hold"}))
        req = mock_urlopen.call_args[0][0]
        self.assertIn("INSERT+INTO+observability.anomaly_labels", req.full_url)
        self.assertEqual(json.loads(req.data.decode().strip()), {"anomaly_id": "a", "label": "hold"})


class TestGatewayLabelHooks(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()
        if os.path.exists(config.LABELS_PATH):
            os.remove(config.LABELS_PATH)

    def _awaiting(self, pid="POL-1"):
        p = _policy()
        p.policy_id = pid
        gateway.submit(p)
        return p

    @patch("src.integration.labels.anomaly_store.record_label", return_value=True)
    def test_approve_reject_hold_labels(self, mock_ch):
        a, r, h = self._awaiting("A"), self._awaiting("R"), self._awaiting("H")
        with patch.object(config, "LABEL_FEEDBACK_ENABLED", True):
            gateway.approve("A", "ops")
            gateway.reject("R", "no action wanted", "ops", label="true_positive")
            gateway.hold("H", 600, "ops", "wait")
        rows = labels.read_labels()
        by_policy = {row["policy_id"]: row for row in rows}
        self.assertEqual(by_policy["A"]["label"], "true_positive")
        self.assertEqual(by_policy["R"]["label"], "true_positive")
        self.assertEqual(by_policy["R"]["note"], "no action wanted")
        self.assertEqual(by_policy["H"]["label"], "hold")
        self.assertEqual(by_policy["H"]["action"], "hold")

    def test_invalid_label_rejected_before_transition(self):
        self._awaiting("X")
        with self.assertRaises(ValueError):
            gateway.approve("X", "ops", label="bogus")
        self.assertEqual(gateway.get("X").status.value, "awaiting_approval")


if __name__ == "__main__":
    unittest.main(verbosity=2)
