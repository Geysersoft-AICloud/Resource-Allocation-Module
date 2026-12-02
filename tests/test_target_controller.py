#!/usr/bin/env python3
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import unittest
from unittest.mock import patch

from src import config
from src.dpe import evaluator, node_scaling, target_controller as tc
from src.gateway import gateway
from src.gateway.store import _store, _store_lock
from src.models import NodeResource, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel
from test_node_scaling import Pool, _node

LOG = os.path.join(_isolate.TMPDIR, "target-controller.jsonl")


def _pool4(serving=("gpu-worker-01", "gpu-worker-02", "gpu-worker-03", "gpu-worker-04")):
    names = ["gpu-worker-01", "gpu-worker-02", "gpu-worker-03", "gpu-worker-04"]
    return [_node(n) if n in serving else _node(n, state="out-of-service", schedulable=False) for n in names]


class Base(unittest.TestCase):
    def setUp(self):
        tc.reset()
        with _store_lock:
            _store.clear()
        self.patches = [patch.object(config, "RGS_TARGET_LOG_PATH", LOG),
                        patch.object(config, "DPE_TARGET_DRY_RUN", False)]
        for p in self.patches:
            p.start()
        if os.path.exists(LOG):
            os.remove(LOG)

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def run_eval(self, nodes, lam, now):
        with Pool(nodes), patch.object(tc, "query_lambda", return_value=lam):
            return tc.evaluate(now=now)

    def last_log(self):
        with open(LOG, encoding="utf-8") as f:
            return json.loads(f.read().splitlines()[-1])


class TestModel(Base):
    def test_uhat_table_points(self):
        self.assertAlmostEqual(tc.uhat1(2.4), 78.71)
        self.assertAlmostEqual(tc.uhat1(4.5), 86.15)
        self.assertAlmostEqual(tc.uhat1(2.6), (78.71 + 81.69) / 2)
        self.assertAlmostEqual(tc.uhat1(0.2), 24.55 / 2)
        self.assertEqual(tc.uhat1(9.0), 89.64)

    def test_target_n_matches_simulation_boundaries(self):
        self.assertEqual(tc.target_n(4.0, 4), 1)
        self.assertEqual(tc.target_n(4.01, 4), 2)
        self.assertEqual(tc.target_n(7.0, 4), 2)
        self.assertEqual(tc.target_n(7.01, 4), 3)
        self.assertEqual(tc.target_n(9.54, 4), 3)
        self.assertEqual(tc.target_n(9.56, 4), 4)

    def test_guard_falls_back_to_nmax(self):
        self.assertEqual(tc.target_n(30.0, 4), 4)

    def test_hysteresis_needs_three_in_a_row(self):
        self.assertEqual(tc.decide(7.5, 2, 4), 2)
        self.assertEqual(tc.decide(7.5, 2, 4), 2)
        self.assertEqual(tc.decide(7.5, 2, 4), 3)
        self.assertIsNone(tc._state["streak"])

    def test_hysteresis_resets_when_ideal_returns_to_n(self):
        tc.decide(7.5, 2, 4); tc.decide(7.5, 2, 4)
        self.assertEqual(tc.decide(6.0, 2, 4), 2)
        self.assertIsNone(tc._state["streak"])
        self.assertEqual(tc.decide(7.5, 2, 4), 2)

    def test_guard_violation_skips_hysteresis(self):
        self.assertEqual(tc.decide(9.0, 2, 4), 3)


class TestEvaluate(Base):
    def test_hold_when_ideal_equals_n(self):
        out = self.run_eval(_pool4(), 10.9, now=1000)
        self.assertEqual(out, [])
        self.assertEqual(self.last_log()["decision"], "hold")

    def test_scale_in_after_three_cycles_targets_highest_names(self):
        nodes = _pool4()
        for t in (1000, 1060):
            self.assertEqual(self.run_eval(nodes, 5.0, now=t), [])
        out = self.run_eval(nodes, 5.0, now=1120)
        self.assertEqual([p.policy_type for p in out], [PolicyType.NODE_SCALE_IN] * 2)
        self.assertEqual(sorted(p.target_node for p in out), ["gpu-worker-03", "gpu-worker-04"])
        p = out[0]
        self.assertEqual(p.trigger_rule, tc.TRIGGER_RULE)
        self.assertEqual(p.risk_level, RiskLevel.HIGH)
        self.assertEqual(p.action_params["to_n"], 2)

    def test_guard_acts_on_first_cycle(self):
        nodes = _pool4(serving=("gpu-worker-01", "gpu-worker-02"))
        out = self.run_eval(nodes, 10.0, now=0)
        self.assertEqual(sorted(p.target_node for p in out), ["gpu-worker-03", "gpu-worker-04"])
        self.assertTrue(all(p.policy_type == PolicyType.NODE_SCALE_OUT for p in out))

    def test_cooldown_blocks_and_counts_streak(self):
        nodes = _pool4(serving=("gpu-worker-01", "gpu-worker-02"))
        self.run_eval(nodes, 10.0, now=0)
        with _store_lock:
            _store.clear()
        for t in (60, 120, 180):
            self.assertEqual(self.run_eval(_pool4(), 5.0, now=t), [])
        self.assertEqual(self.last_log()["skip"], "cooldown")
        self.assertIsNone(self.last_log()["streak"])
        for t in (240, 300):
            self.assertEqual(self.run_eval(_pool4(), 5.0, now=t), [])
        out = self.run_eval(_pool4(), 5.0, now=360)
        self.assertEqual(len(out), 2)

    def test_skip_while_scale_policy_executed_awaiting_feedback(self):
        p = PolicyCandidate(policy_id="POL-X", policy_type=PolicyType.NODE_SCALE_OUT, risk_level=RiskLevel.HIGH,
                            trigger_rule=tc.TRIGGER_RULE, description="x", target_node="gpu-worker-03",
                            status=PolicyStatus.EXECUTED)
        with _store_lock:
            _store[p.policy_id] = p
        out = self.run_eval(_pool4(serving=("gpu-worker-01",)), 10.0, now=0)
        self.assertEqual(out, [])
        self.assertEqual(self.last_log()["skip"], "scale_policy_active")

    def test_event_policy_awaiting_does_not_block_controller(self):
        p = PolicyCandidate(policy_id="POL-EV", policy_type=PolicyType.NODE_SCALE_IN, risk_level=RiskLevel.HIGH,
                            trigger_rule="EVENT-HostCPUIsUnderutilized", description="#16", target_node="gpu-worker-01",
                            status=PolicyStatus.AWAITING_APPROVAL)
        with _store_lock:
            _store[p.policy_id] = p
        out = self.run_eval(_pool4(serving=("gpu-worker-01", "gpu-worker-02")), 10.0, now=0)
        self.assertEqual(sorted(x.target_node for x in out), ["gpu-worker-03", "gpu-worker-04"])

    def test_suppress_event_node_scaling(self):
        ev = {"manual_items": ["#16"]}
        with Pool(_pool4()), patch.object(config, "RGS_SUPPRESS_EVENT_NODE_SCALING", True):
            self.assertEqual(node_scaling.for_event("gpu-worker-01", "low cpu", ev, {"trigger_rule": "EV"}), [])
        with Pool(_pool4()), patch.object(config, "RGS_SUPPRESS_EVENT_NODE_SCALING", False):
            out = node_scaling.for_event("gpu-worker-01", "low cpu", ev, {"trigger_rule": "EV"})
        self.assertEqual([x.policy_type for x in out], [PolicyType.NODE_SCALE_IN])

    def test_no_lambda_skips(self):
        out = self.run_eval(_pool4(), None, now=0)
        self.assertEqual(out, [])
        self.assertEqual(self.last_log()["skip"], "no_lambda")

    def test_dry_run_logs_but_creates_nothing(self):
        with patch.object(config, "DPE_TARGET_DRY_RUN", True):
            out = self.run_eval(_pool4(serving=("gpu-worker-01", "gpu-worker-02")), 10.0, now=0)
        self.assertEqual(out, [])
        log = self.last_log()
        self.assertEqual(log["decision"], "scale_out")
        self.assertTrue(log["dry_run"])
        self.assertEqual(log["mode"], "dry_run")

    def test_nmax_limited_by_labelled_workers(self):
        nodes = [_node("gpu-worker-01"), _node("gpu-worker-02"),
                 _node("gpu-worker-03", state="stopped", schedulable=False, ready=False, label=False)]
        out = self.run_eval(nodes, 10.0, now=0)
        self.assertEqual(out, [])
        self.assertEqual(self.last_log()["nmax"], 2)


class TestAutoApprove(Base):
    def _p(self, node="gpu-worker-03", rule=tc.TRIGGER_RULE, ptype=PolicyType.NODE_SCALE_OUT):
        return PolicyCandidate(policy_id=f"POL-{node}-{rule}-{ptype.value}", policy_type=ptype, risk_level=RiskLevel.HIGH,
                               trigger_rule=rule, description="x", target_node=node)

    def _cfg(self, nodes, rules):
        return [patch.object(config, "GATEWAY_AUTO_APPROVE_NODES", frozenset(nodes)),
                patch.object(config, "GATEWAY_AUTO_APPROVE_RULES", frozenset(rules))]

    def submit(self, policy, nodes, rules):
        ps = self._cfg(nodes, rules)
        for p in ps:
            p.start()
        try:
            return gateway.submit(policy)
        finally:
            for p in ps:
                p.stop()

    def test_off_by_default(self):
        self.assertEqual(gateway.submit(self._p()).status, PolicyStatus.AWAITING_APPROVAL)

    def test_experiment_policy_auto_approved(self):
        r = self.submit(self._p(), ["gpu-worker-03"], [tc.TRIGGER_RULE])
        self.assertEqual(r.status, PolicyStatus.AUTO_APPROVED)
        self.assertEqual(r.approved_by, "experiment:auto")

    def test_event_rule_not_auto_approved(self):
        r = self.submit(self._p(rule="EVENT-#8"), ["gpu-worker-03"], [tc.TRIGGER_RULE])
        self.assertEqual(r.status, PolicyStatus.AWAITING_APPROVAL)

    def test_other_node_not_auto_approved(self):
        r = self.submit(self._p(node="gpu-worker-09"), ["gpu-worker-03"], [tc.TRIGGER_RULE])
        self.assertEqual(r.status, PolicyStatus.AWAITING_APPROVAL)

    def test_non_scale_type_not_auto_approved(self):
        r = self.submit(self._p(ptype=PolicyType.NODE_CORDON), ["gpu-worker-03"], [tc.TRIGGER_RULE])
        self.assertEqual(r.status, PolicyStatus.AWAITING_APPROVAL)


class TestModeSwitch(Base):
    def _evaluate(self, mode):
        c = PolicyCandidate(policy_id="POL-S", policy_type=PolicyType.SCALE_OUT, risk_level=RiskLevel.MEDIUM,
                            trigger_rule="RULE-RES-GPU-SCALEOUT", description="x", target_node="gpu-worker-01")
        converted = PolicyCandidate(policy_id="POL-N", policy_type=PolicyType.NODE_SCALE_OUT, risk_level=RiskLevel.HIGH,
                                    trigger_rule="RULE-RES-GPU-SCALEOUT", description="y", target_node="gpu-worker-03")
        node = NodeResource(name="gpu-worker-01", ready=True, cpu_allocatable="4", memory_allocatable="16Gi",
                            gpu_allocatable=1)
        evaluator.reset_streaks()
        with patch.object(config, "DPE_CONTROLLER_MODE", mode), \
                patch.object(evaluator.k8s, "list_nodes", return_value=[node]), \
                patch.object(evaluator.k8s, "list_pods", return_value=[]), \
                patch.object(evaluator.k8s, "get_latest_gpu_utilization", return_value=95.0), \
                patch.object(evaluator, "_filter_node_candidates", return_value=[c]), \
                patch.object(node_scaling, "from_polling", return_value=converted) as fp:
            return evaluator.evaluate_cluster(), fp

    def test_target_mode_keeps_polling_scale_out_as_record(self):
        out, fp = self._evaluate("target")
        self.assertFalse(fp.called)
        self.assertEqual([p.policy_type for p in out], [PolicyType.SCALE_OUT])

    def test_rule_mode_converts_as_before(self):
        out, fp = self._evaluate("rule")
        self.assertTrue(fp.called)
        self.assertEqual([p.policy_type for p in out], [PolicyType.NODE_SCALE_OUT])


if __name__ == "__main__":
    unittest.main()
