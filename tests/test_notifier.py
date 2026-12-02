import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import tempfile
import threading
import unittest
import urllib.request
from unittest.mock import patch

from src import config
from src.gateway import api as gateway_api
from src.integration import notifier


class _OutboxCase(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="notify-test-")
        self._p = patch.object(config, "NOTIFY_OUTBOX_PATH", os.path.join(self.dir, "notifications.jsonl"))
        self._p.start()
        notifier.reset_outbox_state()

    def tearDown(self):
        self._p.stop()
        notifier.reset_outbox_state()

    def lines(self) -> list[dict]:
        try:
            with open(config.NOTIFY_OUTBOX_PATH, encoding="utf-8") as f:
                return [json.loads(line) for line in f]
        except FileNotFoundError:
            return []


class TestSendDisabledByDefault(_OutboxCase):

    def test_default_is_send_disabled(self):
        self.assertFalse(config.NOTIFY_SEND_ENABLED)

    @patch.object(config, "NOTIFY_SMTP_TO", "ops@example.com")
    @patch.object(config, "NOTIFY_SMTP_HOST", "smtp.example.com")
    @patch.object(config, "NOTIFY_WEBHOOK_URL", "https://hooks.example.com/x")
    def test_configured_channels_are_not_called_when_disabled(self):
        with patch.object(notifier, "_send_webhook") as hook, patch.object(notifier, "_send_smtp") as smtp:
            self.assertTrue(notifier.notify("정책 승인 대기", "본문", level="critical", fields={"node": "n1"}))
        hook.assert_not_called()
        smtp.assert_not_called()
        [entry] = self.lines()
        self.assertEqual((entry["result"], entry["send_enabled"], entry["channels"]),
                         ("send_disabled", False, ["webhook", "smtp"]))
        self.assertEqual((entry["subject"], entry["text"], entry["level"], entry["fields"]),
                         ("정책 승인 대기", "본문", "critical", {"node": "n1"}))

    def test_not_configured_is_recorded_too(self):
        with patch.object(config, "NOTIFY_SEND_ENABLED", True):
            self.assertTrue(notifier.notify("s", "t"))
        self.assertEqual(self.lines()[0]["result"], "not_configured")


@patch.object(config, "NOTIFY_SEND_ENABLED", True)
@patch.object(config, "NOTIFY_WEBHOOK_URL", "https://hooks.example.com/x")
class TestSendEnabled(_OutboxCase):

    def test_webhook_ok(self):
        with patch.object(notifier, "_send_webhook", return_value=True) as hook:
            self.assertTrue(notifier.notify("s", "t", level="warning"))
        hook.assert_called_once()
        entry = self.lines()[0]
        self.assertEqual((entry["result"], entry["channel_results"]), ("sent", {"webhook": "ok"}))

    def test_webhook_error_is_recorded_not_raised(self):
        with patch.object(notifier, "_send_webhook", side_effect=OSError("down")):
            self.assertFalse(notifier.notify("s", "t"))
        entry = self.lines()[0]
        self.assertEqual((entry["result"], entry["channel_results"]["webhook"]), ("failed", "error: OSError"))


class TestReadOutbox(_OutboxCase):

    def test_newest_first_with_level_filter_and_limit(self):
        for i, level in enumerate(["info", "critical", "warning", "critical"]):
            notifier.notify(f"s{i}", "t", level=level)
        self.assertEqual([e["subject"] for e in notifier.read_outbox(10)], ["s3", "s2", "s1", "s0"])
        self.assertEqual([e["subject"] for e in notifier.read_outbox(10, "critical")], ["s3", "s1"])
        self.assertEqual([e["subject"] for e in notifier.read_outbox(2)], ["s3", "s2"])

    def test_missing_file_is_empty(self):
        self.assertEqual(notifier.read_outbox(), [])

    def test_trims_to_recent_entries(self):
        with patch.object(config, "NOTIFY_OUTBOX_MAX", 3):
            for i in range(7):
                notifier.notify(f"s{i}", "t")
        kept = [e["subject"] for e in self.lines()]
        self.assertLessEqual(len(kept), 6)
        self.assertEqual(kept[-3:], ["s4", "s5", "s6"])

    def test_write_failure_does_not_raise(self):
        with patch.object(config, "NOTIFY_OUTBOX_PATH", self.dir):
            notifier.reset_outbox_state()
            self.assertTrue(notifier.notify("s", "t"))

    def test_async_records(self):
        notifier.notify_async("비동기", "t").join(5)
        self.assertEqual(self.lines()[0]["subject"], "비동기")


class TestNotificationsApi(_OutboxCase):

    @classmethod
    def setUpClass(cls):
        cls._server = gateway_api.create_server(host="127.0.0.1", port=0)
        threading.Thread(target=cls._server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls._server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls._server.shutdown()
        cls._server.server_close()

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_lists_records_with_send_state(self):
        notifier.notify("a", "t", level="info")
        notifier.notify("b", "t", level="critical")
        status, body = self.get("/notifications?level=critical")
        self.assertEqual(status, 200)
        self.assertEqual((body["count"], body["send_enabled"], body["channels_configured"]), (1, False, []))
        self.assertEqual(body["notifications"][0]["subject"], "b")
        status, body = self.get("/notifications?limit=1")
        self.assertEqual([n["subject"] for n in body["notifications"]], ["b"])

    def test_invalid_limit(self):
        self.assertEqual(self.get("/notifications?limit=x")[0], 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
