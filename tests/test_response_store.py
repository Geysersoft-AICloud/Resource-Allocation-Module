import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import unittest
from unittest.mock import patch

from src import config
from src.dpe import active_anomalies
from src.gateway import gateway
from src.heal import executor, reasons
from src.heal.flow import run_policy_flow
from src.integration import anomaly_store, response_store
from src.k8s import client as k8s
from src.models import ExecutionResult, HealStatus, PodInfo, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel


def _policy(ptype=PolicyType.POD_FORCE_DELETE, pid="POL-R1", risk=RiskLevel.MEDIUM, **kw):
    defaults = dict(target_node="gpu-demo/Pod/a", target_pod="a", target_namespace="gpu-demo",
                    evidence={"source_anomaly_id": "RULE-K8S-POD-NOT-HEALTHY-ep1"}, episode_id="ep1")
    defaults.update(kw)
    return PolicyCandidate(policy_id=pid, policy_type=ptype, risk_level=risk, trigger_rule="RULE-K8S-POD-NOT-HEALTHY",
                           description="t", rollback_possible=False, **defaults)


class TestBuildRow(unittest.TestCase):

    def test_dry_run_row(self):
        p = _policy()
        p.approved_by = "operator"
        r = ExecutionResult(execution_id="EXEC-1", policy=p, status=HealStatus.VERIFIED,
                            started_at="2026-10-08T05:00:00.000000+00:00", completed_at="2026-10-08T05:00:01.250000+00:00",
                            result={"action": "pod_force_delete", "mode": "dry_run", "verified": True,
                                    "reason": "DRY_RUN: 실행 범위(aae-test) 밖 1건: gpu-demo/a",
                                    "targets": [{"namespace": "gpu-demo", "pod": "a", "before": "Failed", "after": "not_deleted"}]})
        row = response_store.build_row(r, "verified")
        self.assertEqual({k: row[k] for k in ("policy_id", "policy_type", "risk_level", "anomaly_id", "episode_id", "target",
                                              "target_namespace", "approved_by", "mode", "heal_status", "policy_status",
                                              "verified", "duration_ms", "started_at")},
                         {"policy_id": "POL-R1", "policy_type": "pod_force_delete", "risk_level": "medium",
                          "anomaly_id": "RULE-K8S-POD-NOT-HEALTHY-ep1", "episode_id": "ep1", "target": "gpu-demo/Pod/a",
                          "target_namespace": "gpu-demo", "approved_by": "operator", "mode": "dry_run",
                          "heal_status": "verified", "policy_status": "verified", "verified": 1, "duration_ms": 1250,
                          "started_at": "2026-10-08 05:00:00.000"})
        self.assertEqual(reasons.code_of(row["reason"]), reasons.DRY_RUN)
        self.assertEqual(json.loads(row["targets"])[0]["after"], "not_deleted")
        self.assertEqual(json.loads(row["result"])["action"], "pod_force_delete")

    def test_failure_and_legacy_rows(self):
        failed = ExecutionResult(execution_id="E2", policy=_policy(), status=HealStatus.FAILED,
                                 error="POD_NOT_FOUND: gpu-demo/a", completed_at=None)
        row = response_store.build_row(failed, "failed")
        self.assertEqual((row["reason"], row["verified"], row["completed_at"], row["duration_ms"]),
                         ("POD_NOT_FOUND: gpu-demo/a", None, None, 0))
        cordon = ExecutionResult(execution_id="E3", policy=_policy(PolicyType.NODE_CORDON, risk=RiskLevel.HIGH),
                                 status=HealStatus.ROLLED_BACK, completed_at="2026-10-08T05:00:00+00:00",
                                 result={"verified": False, "verify_warning": "VERIFY_TIMEOUT: x", "rollback": "uncordon_done"})
        row = response_store.build_row(cordon, "rolled_back")
        self.assertEqual((row["mode"], row["verified"], row["rollback"], row["reason"]),
                         ("", 0, "uncordon_done", "VERIFY_TIMEOUT: x"))


    def test_recovery_uncordon_rows_join_the_recovered_episode(self):
        p = _policy(PolicyType.NODE_UNCORDON, episode_id=None, evidence={"recovered_episode_id": "ep-2", "cordon_policy_id": "POL-C"})
        self.assertEqual(response_store.build_row(ExecutionResult(execution_id="E4", policy=p, status=HealStatus.VERIFIED), "verified")["episode_id"], "ep-2")
        self.assertEqual(response_store.build_closed_row(p)["episode_id"], "ep-2")
        self.assertEqual(response_store.episode_of(_policy(episode_id=None, evidence={})), "")


@patch.object(config, "RESPONSE_RECORD_TO_CLICKHOUSE", True)
class TestRecord(unittest.TestCase):

    def _result(self, status=HealStatus.VERIFIED):
        return ExecutionResult(execution_id="E", policy=_policy(), status=status, result={})

    def test_inserts_one_row_into_configured_table(self):
        with patch.object(anomaly_store, "insert_rows") as insert:
            self.assertTrue(response_store.record(self._result(), "verified"))
        table, rows = insert.call_args.args
        self.assertEqual((table, len(rows), rows[0]["policy_status"]), (config.CLICKHOUSE_RESPONSE_TABLE, 1, "verified"))

    def test_disabled_skipped_and_failure(self):
        with patch.object(anomaly_store, "insert_rows") as insert:
            with patch.object(config, "RESPONSE_RECORD_TO_CLICKHOUSE", False):
                self.assertFalse(response_store.record(self._result(), "verified"))
            self.assertFalse(response_store.record(self._result(HealStatus.SKIPPED), "executing"))
        insert.assert_not_called()
        with patch.object(anomaly_store, "insert_rows", side_effect=RuntimeError("ClickHouse HTTP 500")):
            self.assertFalse(response_store.record(self._result(), "verified"))


@patch.object(config, "RESPONSE_RECORD_TO_CLICKHOUSE", True)
@patch.object(config, "ACTION_LIVE_NAMESPACES", frozenset({"aae-test"}))
class TestFlowRecords(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()
        active_anomalies.clear()

    def _approved(self, policy):
        gateway.submit(policy)
        return gateway.approve(policy.policy_id, approved_by="tester")

    def test_executed_policy_recorded_with_final_status(self):
        policy = self._approved(_policy())
        pod = PodInfo(name="a", namespace="gpu-demo", node_name="w1", phase="Failed", uid="u", owner_kind="ReplicaSet", owner_name="rs")
        with patch.object(anomaly_store, "insert_rows") as insert, patch.object(k8s, "get_pod", return_value=pod):
            run_policy_flow(policy)
        [row] = insert.call_args.args[1]
        self.assertEqual((row["policy_status"], row["mode"], row["approved_by"]), ("verified", "dry_run", "tester"))

    def test_cancelled_before_execution_is_recorded(self):
        policy = self._approved(_policy())
        active_anomalies.observe({"anomaly_id": "x", "episode_id": "ep1", "status": "firing"})
        active_anomalies.observe({"anomaly_id": "x", "episode_id": "ep1", "status": "resolved"})
        with patch.object(anomaly_store, "insert_rows") as insert:
            run_policy_flow(policy)
        [row] = insert.call_args.args[1]
        self.assertEqual((row["heal_status"], row["policy_status"]), ("cancelled", "cancelled"))
        self.assertEqual(reasons.code_of(row["reason"]), reasons.ANOMALY_RESOLVED)

    def test_manual_rollback_is_recorded(self):
        policy = _policy(PolicyType.NODE_CORDON, pid="POL-C", risk=RiskLevel.HIGH, target_node="gpu-worker-01")
        with patch.object(anomaly_store, "insert_rows") as insert, patch.object(k8s, "uncordon_node"), \
             patch.object(gateway, "mark_rolled_back"):
            executor.rollback_policy(policy, "admin", PolicyStatus.VERIFIED)
        [row] = insert.call_args.args[1]
        self.assertEqual((row["heal_status"], row["rollback"], row["policy_type"]), ("rolled_back", "uncordon_done", "node_cordon"))


@patch.object(config, "RESPONSE_RECORD_TO_CLICKHOUSE", True)
class TestClosedWithoutExecution(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()
        active_anomalies.clear()

    def rows(self, insert):
        return [r for call in insert.call_args_list for r in call.args[1]]

    def test_resolved_episode_cancels_and_records_each_waiting_policy(self):
        gateway.submit(_policy(pid="POL-A"))
        gateway.submit(_policy(PolicyType.NODE_CORDON, pid="POL-B", risk=RiskLevel.HIGH, target_node="verify-node-21"))
        gateway.submit(_policy(pid="POL-OTHER", episode_id="ep2"))
        with patch.object(anomaly_store, "insert_rows") as insert:
            cancelled = gateway.cancel_for_episode("ep1", reason="이상 해제됨 (탐지 모듈 resolved)")
        rows = self.rows(insert)
        self.assertEqual(sorted(p.policy_id for p in cancelled), ["POL-A", "POL-B"])
        self.assertEqual(sorted(r["policy_id"] for r in rows), ["POL-A", "POL-B"])
        row = next(r for r in rows if r["policy_id"] == "POL-B")
        self.assertEqual({k: row[k] for k in ("execution_id", "mode", "heal_status", "policy_status", "reason", "verified",
                                              "episode_id", "anomaly_id", "policy_type", "target", "duration_ms", "targets")},
                         {"execution_id": "", "mode": "", "heal_status": "", "policy_status": "cancelled",
                          "reason": "이상 해제됨 (탐지 모듈 resolved)", "verified": None, "episode_id": "ep1",
                          "anomaly_id": "RULE-K8S-POD-NOT-HEALTHY-ep1", "policy_type": "node_cordon",
                          "target": "verify-node-21", "duration_ms": 0, "targets": "[]"})
        self.assertEqual(json.loads(row["result"]), {"closed_without_execution": "cancelled",
                                                     "decided_by": "system:anomaly_resolved"})
        self.assertEqual(row["started_at"], response_store._ch_time(gateway.get("POL-B").created_at))

    def test_reject_records_with_actor_and_reason(self):
        gateway.submit(_policy(pid="POL-R"))
        with patch.object(anomaly_store, "insert_rows") as insert:
            gateway.reject("POL-R", reason="오탐", rejected_by="operator")
        [row] = self.rows(insert)
        self.assertEqual((row["policy_status"], row["reason"], json.loads(row["result"])["decided_by"]),
                         ("rejected", "오탐", "operator"))

    def test_queue_full_rejection_is_recorded(self):
        with patch.object(config, "DPE_MAX_PENDING_POLICIES", 0), patch.object(anomaly_store, "insert_rows") as insert:
            gateway.submit(_policy(pid="POL-Q"))
        [row] = self.rows(insert)
        self.assertEqual((row["policy_id"], row["policy_status"], json.loads(row["result"])["decided_by"]),
                         ("POL-Q", "rejected", "system:queue_full"))

    def test_cancel_right_before_execution_is_recorded_once(self):
        gateway.submit(_policy(pid="POL-F"))
        policy = gateway.approve("POL-F", approved_by="tester")
        active_anomalies.observe({"anomaly_id": "x", "episode_id": "ep1", "status": "firing"})
        active_anomalies.observe({"anomaly_id": "x", "episode_id": "ep1", "status": "resolved"})
        with patch.object(anomaly_store, "insert_rows") as insert:
            run_policy_flow(policy)
        self.assertEqual([r["heal_status"] for r in self.rows(insert)], ["cancelled"])

    def test_disabled_or_failing_store_does_not_break_decisions(self):
        gateway.submit(_policy(pid="POL-D"))
        with patch.object(config, "RESPONSE_RECORD_TO_CLICKHOUSE", False), patch.object(anomaly_store, "insert_rows") as insert:
            self.assertFalse(response_store.record_closed(gateway.get("POL-D")))
        insert.assert_not_called()
        with patch.object(anomaly_store, "insert_rows", side_effect=RuntimeError("ClickHouse HTTP 500")):
            self.assertEqual(gateway.reject("POL-D", reason="r").status, PolicyStatus.REJECTED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
