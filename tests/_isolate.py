import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src import config as _config

TMPDIR = tempfile.mkdtemp(prefix="management-test-")

_config.GATEWAY_STATE_PATH = os.path.join(TMPDIR, "gateway-state.jsonl")
_config.STATE_COLLECTOR_STATE_PATH = os.path.join(TMPDIR, "state-collector.json")
_config.HEAL_FAILED_ACTIONS_PATH = os.path.join(TMPDIR, "failed-actions.jsonl")
_config.LABELS_PATH = os.path.join(TMPDIR, "operator-labels.jsonl")
_config.ACTION_RECREATE_BACKUP_DIR = os.path.join(TMPDIR, "statefulset-recreate")
_config.LABEL_FEEDBACK_ENABLED = False
_config.STATE_RECORD_TO_CLICKHOUSE = False
_config.RESPONSE_RECORD_TO_CLICKHOUSE = False
_config.NOTIFY_OUTBOX_PATH = os.path.join(TMPDIR, "notifications.jsonl")
_config.NOTIFY_WEBHOOK_URL = ""
_config.NOTIFY_SMTP_HOST = ""
_config.KETI_ORCHESTRATOR_URL = ""
_NOWHERE = "http://127.0.0.1:9"
_config.CLICKHOUSE_HTTP_URL = _NOWHERE + "/"
_config.K8S_API_URL = "https://127.0.0.1:9"
_config.K8S_TOKEN = ""
_config.ORCHESTRATOR_PROXY_URL = _NOWHERE + "/actions"
_config.ORCHESTRATOR_CALLBACK_URL = _NOWHERE + "/feedback/orchestrator"
_config.ORCHESTRATOR_PROXY_LOG_PATH = os.path.join(TMPDIR, "orchestrator-proxy.jsonl")
_config.AWS_IMDS_URL = _NOWHERE
_config.EC2_ENDPOINT_URL = _NOWHERE + "/ec2"
for _k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
    os.environ.pop(_k, None)
_config.ACTION_LIVE_NAMESPACES = frozenset({"aae-test"})
