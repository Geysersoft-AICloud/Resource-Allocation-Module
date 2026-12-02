import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from src import config
from src.dpe import active_anomalies as aa
from src.dpe import event_handler, state_evaluator
from src.gateway import api as gateway_api
from src.gateway import gateway
from src.heal import flow, reasons
from src.k8s import state as k8s_state
from src.k8s import virtual_state as vs
from src.models import HealStatus, PolicyStatus, PolicyType

T0 = 1_790_000_000.0


def _node_item(name, ready="True"):
    return {"metadata": {"name": name}, "spec": {},
            "status": {"conditions": [{"type": "Ready", "status": ready}],
                       "allocatable": {"pods": "110", "cpu": "4", "memory": "16Gi"}}}


def fake_api(path, params=None):
    if path == "/api/v1/nodes":
        return [_node_item("gpu-worker-01"), _node_item("gpu-worker-02")]
    return []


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

    def cycle(self, now):
        with patch.object(k8s_state.k8s, "list_all", side_effect=fake_api):
            return state_evaluator.run_state_cycle(now)

    def run_until_fired(self, scenario, limit=30):
        vs.inject(scenario, 60, now=T0)
        for i in range(limit):
            if self.cycle(T0 + i * 60)["fired"]:
                return i * 60, state_evaluator.last_state_summary()["active_findings"]
        self.fail(f"{scenario} 발화 안 함")


class TestDetection(_Case):

    def test_each_scenario_fires_its_rule_after_documented_for(self):
        cases = [("node-network-unavailable", "RULE-K8S-NODE-NETWORK-UNAVAILABLE", "#28", 120),
                 ("node-ready-flapping", "RULE-K8S-NODE-READY-FLAPPING", "#33", 180 + 900),
                 ("node-pod-capacity", "RULE-K8S-NODE-POD-CAPACITY", "#34", 120),
                 ("deployment-generation", "RULE-K8S-GENERATION-MISMATCH", "#47", 600),
                 ("statefulset-generation", "RULE-K8S-GENERATION-MISMATCH", "#48", 600),
                 ("cpu-overcommit", "RULE-K8S-OVERCOMMIT", "#66", 600),
                 ("memory-overcommit", "RULE-K8S-OVERCOMMIT", "#67", 600)]
        for scenario, rule, item, at in cases:
            with self.subTest(scenario=scenario):
                self.setUp()
                fired_at, active = self.run_until_fired(scenario)
                self.assertEqual(fired_at, at)
                self.assertEqual([(f["rule_id"], f["manual_items"]) for f in active], [(rule, [item])])
                self.tearDown()

    def test_flapping_does_not_fire_notready(self):
        self.run_until_fired("node-ready-flapping")
        rules = {f["rule_id"] for f in state_evaluator.last_state_summary()["active_findings"]}
        self.assertNotIn("RULE-K8S-NODE-NOTREADY", rules)

    def test_without_injection_nothing_fires(self):
        for i in range(20):
            self.assertEqual(self.cycle(T0 + i * 60)["fired"], 0)


class TestVirtualMarking(_Case):

    def test_event_and_record_are_marked_and_no_node_scaling(self):
        rows = []
        with patch.object(config, "STATE_RECORD_TO_CLICKHOUSE", True), \
             patch.object(state_evaluator.anomaly_store, "insert_rows", side_effect=lambda t, r: rows.extend(r)), \
             patch.object(event_handler.node_scaling, "for_event", return_value=[]) as scaling:
            self.run_until_fired("cpu-overcommit")
        self.assertEqual(rows[-1]["labels"]["test"], "aae-verify")
        self.assertTrue(json.loads(rows[-1]["raw_payload"])["evidence"]["virtual"])
        scaling.assert_not_called()

    def test_resolution_after_expiry_keeps_virtual_mark_and_cancels_policy(self):
        rows = []
        with patch.object(config, "STATE_RECORD_TO_CLICKHOUSE", True), \
             patch.object(state_evaluator.anomaly_store, "insert_rows", side_effect=lambda t, r: rows.extend(r)):
            vs.inject("node-network-unavailable", 5, now=T0)
            for i in range(3):
                self.cycle(T0 + i * 60)
            [cni] = [p for p in gateway.list_all() if p.policy_type != PolicyType.MONITOR_ONLY]
            summary = self.cycle(T0 + 300)
        self.assertEqual(summary["resolved"], 1)
        self.assertEqual(vs.active(T0 + 300), [])
        self.assertEqual(rows[-1]["status"], "resolved")
        self.assertEqual(rows[-1]["labels"]["test"], "aae-verify")
        self.assertEqual(gateway.get(cni.policy_id).status, PolicyStatus.CANCELLED)

    def test_overcommit_resolution_marked_even_after_clear(self):
        self.run_until_fired("cpu-overcommit")
        vs.clear()
        with patch.object(state_evaluator, "finding_to_event", wraps=state_evaluator.finding_to_event) as conv:
            self.assertEqual(self.cycle(T0 + 2000)["resolved"], 1)
        self.assertTrue(conv.call_args[0][4])

    def test_real_finding_is_not_virtual(self):
        rows = []
        down = lambda p, q=None: [_node_item("gpu-worker-01", "False"), _node_item("gpu-worker-02")] \
            if p == "/api/v1/nodes" else []
        with patch.object(config, "STATE_RECORD_TO_CLICKHOUSE", True), \
             patch.object(state_evaluator.anomaly_store, "insert_rows", side_effect=lambda t, r: rows.extend(r)), \
             patch.object(k8s_state.k8s, "list_all", side_effect=down):
            vs.inject("node-network-unavailable", 30, now=T0)
            for i in range(11):
                state_evaluator.run_state_cycle(T0 + i * 60)
        real = [r for r in rows if r["alertname"] == "RULE-K8S-NODE-NOTREADY"]
        self.assertEqual(len(real), 1)
        self.assertNotIn("test", real[0]["labels"])
        self.assertNotIn("virtual", json.loads(real[0]["raw_payload"])["evidence"])


class TestNotExecuted(_Case):

    def test_approved_virtual_policy_is_not_executed(self):
        self.run_until_fired("node-pod-capacity")
        [policy] = [p for p in gateway.list_all() if p.policy_type != PolicyType.MONITOR_ONLY]
        self.assertTrue(policy.target_node.startswith("verify-"))
        with patch.object(flow, "execute") as execute:
            result = flow.run_policy_flow(gateway.approve(policy.policy_id, approved_by="tester"))
        execute.assert_not_called()
        self.assertEqual(result.status, HealStatus.CANCELLED)
        stored = gateway.get(policy.policy_id)
        self.assertEqual((stored.status, reasons.code_of(stored.status_reason)), (PolicyStatus.CANCELLED, reasons.VIRTUAL_TARGET))

    def test_monitor_policy_runs_as_usual(self):
        self.run_until_fired("cpu-overcommit")
        [monitor] = gateway.list_all()
        self.assertEqual(monitor.policy_type, PolicyType.MONITOR_ONLY)
        self.assertIsNone(flow._skip_virtual(monitor))

    def test_real_policy_is_not_skipped(self):
        self.run_until_fired("node-pod-capacity")
        [policy] = [p for p in gateway.list_all() if p.policy_type != PolicyType.MONITOR_ONLY]
        policy.evidence = {k: v for k, v in policy.evidence.items() if k != "virtual"}
        self.assertIsNone(flow._skip_virtual(policy))


class TestInjectionApi(_Case):

    @classmethod
    def setUpClass(cls):
        cls._server = gateway_api.create_server(host="127.0.0.1", port=0)
        threading.Thread(target=cls._server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls._server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls._server.shutdown()
        cls._server.server_close()

    def post(self, path, body):
        req = urllib.request.Request(self.base + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_inject_list_clear(self):
        status, entry = self.post("/virtual-state", {"scenario": "deployment-generation"})
        self.assertEqual((status, entry["minutes"], entry["items"]), (201, 15, ["#47"]))
        self.assertTrue(entry["workload"].startswith("verify-"))
        with urllib.request.urlopen(self.base + "/virtual-state", timeout=5) as resp:
            body = json.loads(resp.read())
        self.assertEqual([a["id"] for a in body["active"]], [entry["id"]])
        self.assertEqual(len(body["scenarios"]), 7)
        self.assertEqual(self.post("/virtual-state/clear", {}), (200, {"cleared": [entry["id"]]}))
        self.assertEqual(vs.active(), [])

    def test_bad_requests(self):
        self.assertEqual(self.post("/virtual-state", {"scenario": "nope"})[0], 400)
        self.assertEqual(self.post("/virtual-state", {"scenario": "cpu-overcommit", "minutes": 0})[0], 400)
        self.assertEqual(self.post("/virtual-state", {"scenario": "cpu-overcommit", "minutes": "x"})[0], 400)
        self.assertEqual(self.post("/virtual-state", {"scenario": "cpu-overcommit",
                                                      "minutes": config.VIRTUAL_STATE_MAX_MINUTES + 1})[0], 400)
        self.assertEqual(vs.active(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
