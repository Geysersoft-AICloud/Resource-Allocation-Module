import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from collections import Counter
from unittest.mock import patch

from src.dpe import delegation, diagnosis, event_handler, node_scaling, policy_map
from src.gateway import gateway
from src.heal import orchestrated, reasons
from src.heal.flow import complete_orchestrated
from src.integration import notifier, response_store
from src.k8s import client as k8s, workloads
from src.models import ExecutionResult, HealStatus, PolicyStatus, PolicyType, RiskLevel
from src.proxy import server


def _event(rule, items, node_id, episode="ep-1", **ev):
    return {"anomaly_id": f"{rule}-{episode}", "anomaly_type": rule, "severity": "warning", "node_id": node_id, "rule_id": rule,
            "description": "테스트", "evidence": {"manual_items": list(items), **ev}, "status": "firing", "episode_id": episode}


def _build(event):
    with patch.object(node_scaling, "for_event", return_value=[]), patch.object(k8s, "list_all", return_value=[]), \
         patch.object(k8s, "list_pods", return_value=[]), patch.object(k8s, "get_node", return_value=None), \
         patch.object(workloads, "get", return_value=None):
        return [p for p in event_handler.build_policies(event) if p.policy_type == PolicyType.DELEGATE_NOTICE and "csrs" not in p.action_params]


class TestTable(unittest.TestCase):

    def test_134_steps_by_reason(self):
        rows = [(item, s) for item, steps in delegation.DELEGATE_STEPS.items() for s in steps]
        self.assertEqual((len(delegation.DELEGATE_STEPS), len(rows)), (61, 134))
        kinds = Counter("기관" if s[2].startswith("실행 기관 몫 — ") else s[2] for _, s in rows)
        self.assertEqual(kinds, {"기관": 62, delegation.NODE_DIAG: 41, delegation.NODE_ACTION: 21, delegation.BLOCKED_WORKER_LOG: 9,
                                 delegation.BLOCKED_CONFIGMAP: 1})
        self.assertTrue(all(s[1] and s[3] and not s[3].startswith("delegate:") for _, s in rows))

    def test_disjoint_from_other_steps(self):
        mine = {(item, s[0]) for item, steps in delegation.DELEGATE_STEPS.items() for s in steps}
        diag = {(item, s[0]) for item, steps in diagnosis.DIAG_STEPS.items() for s in steps}
        acted = {(item, s) for item, steps in policy_map.ITEM_STEPS.items() for s, _ in steps}
        self.assertEqual(mine & diag, set())
        self.assertEqual(mine & acted, set())
        self.assertNotIn(("#35", "2"), mine)
        self.assertIn(("#35", "3"), mine)

    def test_requests_fit_proxy_limit(self):
        self.assertLessEqual(max(len(v) for v in delegation.DELEGATE_STEPS.values()) * 2, server.MAX_OPERATIONS)
        self.assertEqual([(d["item"], d["step"]) for d in delegation.steps_of({"#72", "#71"})][:1], [("#71", "1")])


class TestPolicy(unittest.TestCase):

    def test_one_low_policy_without_alert(self):
        [p] = _build(_event("RULE-K8S-JOB-FAILED", ["#53"], "aae-test/Job/j", entity_kind="Job", entity_name="j", namespace="aae-test"))
        self.assertEqual((p.risk_level, p.target_node, p.target_namespace, p.action_params["alert"]), (RiskLevel.LOW, "aae-test/Job/j", "aae-test", False))
        self.assertEqual([(d["item"], d["step"], d["category"]) for d in p.action_params["delegated"]],
                         [("#53", "2", delegation.BLOCKED_WORKER_LOG)])
        self.assertIn("미실행", p.description)

    def test_none_without_steps_virtual_or_own(self):
        self.assertEqual(_build(_event("RULE-K8S-QUOTA-EXCEEDED", ["#61"], "aae-test/ResourceQuota/q", entity_kind="ResourceQuota",
                                       entity_name="q", namespace="aae-test")), [])
        self.assertEqual(_build(_event("RULE-K8S-JOB-FAILED", ["#53"], "x", entity_kind="Job", entity_name="j", virtual=True)), [])
        self.assertEqual(_build(_event("RULE-K8S-JOB-FAILED", ["#53"], "aae-image-prepull/Job/j", entity_kind="Job", entity_name="j",
                                       namespace="aae-image-prepull")), [])

    def test_not_deduplicated_and_csr_notice_kept(self):
        gateway.clear_store()
        csr = {"metadata": {"name": "c1"}, "spec": {"signerName": "kubernetes.io/kube-apiserver-client-kubelet", "username": "system:node:w1"}, "status": {}}
        with patch.object(node_scaling, "for_event", return_value=[]), patch.object(k8s, "list_all", return_value=[csr]), \
             patch.object(k8s, "get_node", return_value=object()):
            for ep, rule, item in (("d2-e1", "RULE-KUBELET-CERT-RENEWAL", "#35"), ("d2-e2", "RULE-K8S-NODE-NOTREADY", "#27")):
                event_handler.handle_event(_event(rule, [item], "w1", episode=ep, node="w1"))
        notes = [p for p in gateway.list_all() if p.policy_type == PolicyType.DELEGATE_NOTICE]
        self.assertEqual(sorted(("csrs" in p.action_params, p.episode_id) for p in notes), [(False, "d2-e1"), (False, "d2-e2"), (True, "d2-e1")])


def _note_policy(items=("#53",), node="aae-test/Job/j"):
    [p] = _build(_event("RULE-X", list(items), node, entity_kind="Job", entity_name="j", namespace="aae-test"))
    return p


class TestExecution(unittest.TestCase):

    def test_ops_and_proxy_contract(self):
        p = _note_policy(("#71", "#72"), "APIServer/kube-apiserver")
        ops, targets, _ = orchestrated._plan(p)
        self.assertEqual(len(ops), len(delegation.steps_of(["#71", "#72"])))
        first = ops[0]
        self.assertEqual((first["op"], first["ref"]), ("delegate", "APIServer/kube-apiserver/#71-1"))
        self.assertTrue(first["step"].startswith("정의문서 #71 1 "))
        self.assertEqual(set(first["detail"]), {"할 일", "비고"})
        self.assertTrue(all(t["delegate"] and t["after"].startswith("미실행 — ") for t in targets))
        body = orchestrated.build_request(ExecutionResult(execution_id="EXEC-N", policy=p), p, ops)
        server.validate(body)
        results = [server.execute_op(op) for op in ops]
        self.assertTrue(all(r["status"] == "not_executed" for r in results))
        p.status = PolicyStatus.EXECUTED
        p.execution = {"request_id": "EXEC-N", "targets": [dict(t, mode="requested") for t in targets]}
        res = orchestrated.complete(p, {"request_id": "EXEC-N", "status": "not_executed", "results": results})
        self.assertEqual((res.status, res.result["mode"]), (HealStatus.VERIFIED, "none"))
        self.assertEqual(reasons.code_of(res.result["reason"]), reasons.REPORT_ONLY)
        self.assertIn(f"미실행 통지 {len(ops)}단계 — ", res.result["reason"])

    def test_flow_records_without_alert(self):
        gateway.clear_store()
        p = _note_policy()
        p.status = PolicyStatus.EXECUTED
        ops, targets, _ = orchestrated._plan(p)
        p.execution = {"request_id": "EXEC-F", "targets": [dict(t, mode="requested") for t in targets]}
        gateway._store[p.policy_id] = p
        fb = {"request_id": "EXEC-F", "status": "not_executed", "results": [server.execute_op(op) for op in ops]}
        with patch.object(response_store, "record") as rec, patch.object(notifier, "notify_async") as notify, \
             patch("src.heal.flow.REQUEST_RECORD_WAIT_SECONDS", 0):
            complete_orchestrated(p.policy_id, fb)
        self.assertEqual(gateway.get(p.policy_id).status, PolicyStatus.VERIFIED)
        notify.assert_not_called()
        rec.assert_called_once()


if __name__ == "__main__":
    unittest.main()
