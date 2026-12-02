import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import threading
import unittest
import urllib.request
from unittest.mock import patch

from src import config
from src.dpe import active_anomalies as aa
from src.dpe import state_evaluator, state_rules
from src.gateway import api as gateway_api
from src.gateway import gateway
from src.k8s import state as k8s_state
from src.k8s.client import K8sApiError
from src.models import PolicyStatus, PolicyType

T0 = 1_790_000_000.0


def _node_item(name, ready="True"):
    return {"metadata": {"name": name}, "spec": {},
            "status": {"conditions": [{"type": "Ready", "status": ready}],
                       "allocatable": {"pods": "110", "cpu": "4", "memory": "16Gi"}}}


def _pod_item(name, phase, ns="aae-test", node="gpu-worker-01"):
    return {"metadata": {"name": name, "namespace": ns, "ownerReferences": [{"kind": "ReplicaSet"}]},
            "spec": {"nodeName": node, "containers": []}, "status": {"phase": phase}}


def fake_api(nodes=None, pods=None, fail=None):
    def list_all(path, params=None):
        for frag, exc in (fail or {}).items():
            if frag in path:
                raise exc
        if path == "/api/v1/nodes":
            return nodes or [_node_item("gpu-worker-01"), _node_item("gpu-worker-02")]
        if path == "/api/v1/pods":
            return pods or []
        return []
    return list_all


class _Case(unittest.TestCase):
    def setUp(self):
        state_evaluator.reset()
        gateway.clear_store()
        aa.clear()
        self._persist = patch.object(gateway, "_persist")
        self._persist.start()

    def tearDown(self):
        self._persist.stop()
        state_evaluator.reset()
        gateway.clear_store()
        aa.clear()

    def cycle(self, now, **api):
        with patch.object(k8s_state.k8s, "list_all", side_effect=fake_api(**api)):
            return state_evaluator.run_state_cycle(now)


class TestCollect(unittest.TestCase):

    def test_outcomes_record_status_or_conn(self):
        fail = {"/apis/batch/v1/jobs": K8sApiError("forbidden", status=403),
                "/api/v1/persistentvolumes": K8sApiError("refused")}
        with patch.object(k8s_state.k8s, "list_all", side_effect=fake_api(fail=fail)):
            state = k8s_state.collect_state(T0)
        self.assertEqual((state.outcomes["jobs"], state.outcomes["persistentvolumes"], state.outcomes["nodes"]),
                         (403, "conn", "ok"))
        self.assertEqual(sorted(state.errors), ["jobs", "persistentvolumes"])
        self.assertEqual(len(state.nodes), 2)


class TestCycleEvents(_Case):

    def test_notready_cordon_then_resolution_cancels_pending_policy(self):
        down = [_node_item("gpu-worker-01", "False"), _node_item("gpu-worker-02")]
        for i in range(10):
            self.assertEqual(self.cycle(T0 + i * 60, nodes=down)["fired"], 0)
        summary = self.cycle(T0 + 600, nodes=down)
        self.assertEqual((summary["fired"], summary["policies"]), (1, 3))
        [cordon] = [p for p in gateway.list_all() if p.policy_type == PolicyType.NODE_CORDON]
        self.assertEqual((cordon.status, cordon.target_node, cordon.trigger_rule),
                         (PolicyStatus.AWAITING_APPROVAL, "gpu-worker-01", "RULE-K8S-NODE-NOTREADY"))
        self.assertTrue(cordon.episode_id)

        summary = self.cycle(T0 + 660)
        self.assertEqual(summary["resolved"], 1)
        self.assertEqual(gateway.get(cordon.policy_id).status, PolicyStatus.CANCELLED)

    def test_cycle_persists_and_restart_resolves_with_same_episode(self):
        down = [_node_item("gpu-worker-01", "False"), _node_item("gpu-worker-02")]
        for i in range(11):
            self.cycle(T0 + i * 60, nodes=down)
        [cordon] = [p for p in gateway.list_all() if p.policy_type == PolicyType.NODE_CORDON]
        with open(config.STATE_COLLECTOR_STATE_PATH, encoding="utf-8") as fp:
            self.assertEqual(json.load(fp)["saved_at"], T0 + 600)
        state_rules.reset()
        self.assertEqual(state_rules.restore(config.STATE_COLLECTOR_STATE_PATH, T0 + 3600, 180), {cordon.episode_id})
        summary = self.cycle(T0 + 3660)
        self.assertEqual((summary["fired"], summary["resolved"]), (0, 1))
        self.assertEqual(gateway.get(cordon.policy_id).status, PolicyStatus.CANCELLED)

    def test_workload_findings_get_separate_targets(self):
        pods = [_pod_item("a", "Pending"), _pod_item("b", "Pending")]
        for i in range(16):
            summary = self.cycle(T0 + i * 60, pods=pods)
        self.assertEqual((summary["fired"], summary["policies"]), (2, 4))
        targets = sorted(p.target_node for p in gateway.list_all() if p.policy_type != PolicyType.DIAGNOSE)
        self.assertEqual(targets, ["aae-test/Pod/a", "aae-test/Pod/b"])

    def test_event_contract(self):
        finding = state_rules.StateFinding("RULE-K8S-POD-NOT-HEALTHY", ("#40",), "ANOM-SVC-01", "critical",
                                           "Pod", "p", "aae-test", "gpu-worker-01", "d", {"phase": "Pending"})
        ev = state_evaluator.finding_to_event(finding, "ep1", "firing", T0)
        self.assertEqual((ev["anomaly_id"], ev["episode_id"], ev["status"], ev["node_id"], ev["source_path"]),
                         ("RULE-K8S-POD-NOT-HEALTHY-ep1", "ep1", "firing", "aae-test/Pod/p", "api"))
        self.assertEqual((ev["evidence"]["pod"], ev["evidence"]["namespace"], ev["evidence"]["node"],
                          ev["evidence"]["manual_items"]), ("p", "aae-test", "gpu-worker-01", ["#40"]))

    def test_collection_failure_does_not_raise(self):
        with patch.object(k8s_state, "collect_state", side_effect=RuntimeError("boom")):
            summary = state_evaluator.run_state_cycle(T0)
        self.assertEqual(summary["errors"], {"cycle": "boom"})

    def test_disabled(self):
        with patch.object(config, "STATE_COLLECTOR_ENABLED", False), \
             patch.object(k8s_state, "collect_state") as collect:
            self.assertEqual(state_evaluator.run_state_cycle(T0), {"enabled": False})
        collect.assert_not_called()


class TestRecordAndNotify(_Case):

    def test_anomaly_events_row_and_critical_notification(self):
        pods = [_pod_item("a", "Failed")]
        with patch.object(config, "STATE_RECORD_TO_CLICKHOUSE", True), \
             patch.object(state_evaluator.anomaly_store, "insert_rows") as insert, \
             patch.object(state_evaluator.notifier, "notify_async") as notify:
            for i in range(16):
                self.cycle(T0 + i * 60, pods=pods)
            self.cycle(T0 + 16 * 60)
        rows = [c.args[1][0] for c in insert.call_args_list]
        self.assertEqual([(r["status"], r["alertname"]) for r in rows],
                         [("firing", "RULE-K8S-POD-NOT-HEALTHY"), ("resolved", "RULE-K8S-POD-NOT-HEALTHY")])
        self.assertEqual(insert.call_args.args[0], config.CLICKHOUSE_ANOMALY_TABLE)
        labels = rows[0]["labels"]
        self.assertEqual((labels["source"], labels["namespace"], labels["entity"], labels["manual_items"]),
                         ("aae-k8s-state", "aae-test", "Pod/a", "#40"))
        self.assertEqual(rows[0]["labels"]["episode_id"], rows[1]["labels"]["episode_id"])
        self.assertIsNone(rows[0]["ends_at"])
        state = [c for c in notify.call_args_list if c.args[0].startswith("[K8s 상태]")]
        self.assertEqual(len(state), 1)
        self.assertEqual(state[0].kwargs["level"], "critical")
        self.assertEqual([c.args[0].split(" ")[0] for c in notify.call_args_list if c not in state], ["승인"])

    def test_warning_is_not_notified_and_record_failure_is_swallowed(self):
        items = [{"metadata": {"name": "j", "namespace": "ns"}, "spec": {}, "status": {"failed": 1}}]

        def api(path, params=None):
            return items if path == "/apis/batch/v1/jobs" else fake_api()(path)
        with patch.object(config, "STATE_RECORD_TO_CLICKHOUSE", True), \
             patch.object(state_evaluator.anomaly_store, "insert_rows", side_effect=RuntimeError("ch down")), \
             patch.object(state_evaluator.notifier, "notify_async") as notify, \
             patch.object(k8s_state.k8s, "list_all", side_effect=api):
            summary = state_evaluator.run_state_cycle(T0)
        self.assertEqual((summary["fired"], summary["recorded"], summary["policies"]), (1, 0, 3))
        self.assertEqual([c.args[0].split(" ")[0] for c in notify.call_args_list], ["승인"])


class TestClusterStateApi(_Case):

    @classmethod
    def setUpClass(cls):
        cls._server = gateway_api.create_server(host="127.0.0.1", port=0)
        threading.Thread(target=cls._server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls._server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls._server.shutdown()
        cls._server.server_close()

    def test_last_summary_and_active_findings(self):
        items = [{"metadata": {"name": "pv1"}, "status": {"phase": "Failed"}}]

        def api(path, params=None):
            return items if path == "/api/v1/persistentvolumes" else fake_api()(path)
        with patch.object(k8s_state.k8s, "list_all", side_effect=api):
            state_evaluator.run_state_cycle(T0)
        with urllib.request.urlopen(self.base + "/cluster/state", timeout=5) as resp:
            body = json.loads(resp.read())
        self.assertTrue(body["enabled"])
        self.assertEqual(body["fired"], 1)
        self.assertEqual([f["rule_id"] for f in body["active_findings"]], ["RULE-K8S-PV-ERROR"])
        self.assertEqual(body["state"]["nodes"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
