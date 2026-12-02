import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import unittest
from unittest.mock import patch

from src import config
from src.dpe import delegation, diagnosis, event_handler, guidance, node_scaling, policy_map
from src.gateway import gateway
from src.heal import reasons
from src.heal.executor import execute
from src.heal.validator import verify
from src.integration import notifier
from src.k8s import client as k8s, workloads
from src.models import HealStatus, PodInfo, PolicyType, RiskLevel

QUOTA_EV = {"entity_kind": "ResourceQuota", "entity_name": "q", "namespace": "aae-test", "resources": ["requests.memory"],
            "hard": {"requests.memory": "1Gi", "pods": "10"}, "used": {"requests.memory": "972Mi", "pods": "2"}}


def _event(rule, items, node_id, episode="ep-1", **ev):
    evidence = {"manual_items": list(items), **ev} if items is not None else dict(ev)
    return {"anomaly_id": f"{rule}-{episode}", "anomaly_type": rule, "severity": "warning", "node_id": node_id, "rule_id": rule,
            "description": "테스트", "evidence": evidence, "status": "firing", "episode_id": episode}


def _gpu_pod(name, ns="team-a", owner=("ReplicaSet", "web-7d9"), phase="Running", gpu=1):
    return PodInfo(name=name, namespace=ns, node_name="gpu-worker-01", phase=phase, gpu_requested=gpu, owner_kind=owner[0], owner_name=owner[1])


def _parent(kind, ns, name):
    return {("ReplicaSet", "web-7d9"): {"metadata": {"ownerReferences": [{"kind": "Deployment", "name": "web", "controller": True}]}},
            ("Job", "train-29001"): {"metadata": {"ownerReferences": [{"kind": "CronJob", "name": "train", "controller": True}]}},
            ("Job", "once"): {"metadata": {}}}.get((kind, name))


def _ns_pod(name, containers, phase="Running"):
    return {"metadata": {"name": name}, "status": {"phase": phase},
            "spec": {"containers": [{"name": c, "resources": {"requests": req}} for c, req in containers]}}


def _guides(event, pods=(), ns_pods=(), list_pods_error=None):
    lp = patch.object(k8s, "list_pods", side_effect=list_pods_error) if list_pods_error else patch.object(k8s, "list_pods", return_value=list(pods))
    with patch.object(node_scaling, "for_event", return_value=[]), lp, patch.object(k8s, "list_all", return_value=list(ns_pods)), \
         patch.object(k8s, "get_node", return_value=None), patch.object(workloads, "get", side_effect=_parent):
        return event_handler.build_policies(event)


def _only_guide(policies):
    return [p for p in policies if p.policy_type == PolicyType.GUIDE_NOTICE]


class TestTable(unittest.TestCase):

    def test_four_steps_not_in_other_tables(self):
        mine = {(item, s) for item, steps in guidance.GUIDE_STEPS.items() for s, _ in steps}
        self.assertEqual(mine, {("#8", "1"), ("#9", "1"), ("#69", "1"), ("#69", "2")})
        self.assertEqual(set(guidance.TEXTS), {f"{i}-{s}" for i, s in mine})
        others = ({(i, s[0]) for i, steps in delegation.DELEGATE_STEPS.items() for s in steps}
                  | {(i, s[0]) for i, steps in diagnosis.DIAG_STEPS.items() for s in steps}
                  | {(i, s) for i, steps in policy_map.ITEM_STEPS.items() for s, _ in steps})
        self.assertEqual(mine & others, set())

    def test_alert_items(self):
        self.assertEqual(node_scaling.items_of({"source_anomaly_type": "ALERT-GPU-MEMCOPY-HIGH"}), {"#9"})
        self.assertEqual(node_scaling.items_of({"source_anomaly_type": "ALERT-GPU-LOW-UTIL"}), {"#8"})
        self.assertEqual(node_scaling.items_of({"source_anomaly_type": "ALERT-SYNTHETIC-GPU-MEMCOPY-HIGH"}), set())
        self.assertEqual(node_scaling.items_of({"source_anomaly_type": "ALERT-GPU-MEMCOPY-HIGH", "manual_items": ["#3"]}), {"#3"})

    def test_gpu_pods_filter(self):
        pods = [_gpu_pod("a"), _gpu_pod("b", phase="Pending"), _gpu_pod("c", gpu=0), _gpu_pod("d", owner=("DaemonSet", "dcgm"))]
        with patch.object(k8s, "list_pods", return_value=pods):
            self.assertEqual([p.name for p in node_scaling.gpu_pods("gpu-worker-01")], ["a"])
            self.assertEqual(node_scaling.running_gpu_pods("gpu-worker-01"), ["team-a/a"])


class TestGpuOwners(unittest.TestCase):

    def test_owner_chain_and_grouping(self):
        pods = [_gpu_pod("web-7d9-x"), _gpu_pod("web-7d9-y"), _gpu_pod("train-29001-z", ns="team-b", owner=("Job", "train-29001")),
                _gpu_pod("once-q", ns="team-b", owner=("Job", "once")), _gpu_pod("solo", ns="team-c", owner=("", ""))]
        [p] = _only_guide(_guides(_event("ALERT-GPU-LOW-UTIL", None, "gpu-worker-01", source_anomaly_type="ALERT-GPU-LOW-UTIL"), pods))
        self.assertEqual((p.risk_level, p.target_node, p.action_params["items"]), (RiskLevel.LOW, "gpu-worker-01", ["#8"]))
        [g] = p.action_params["guides"]
        self.assertEqual((g["item"], g["step"]), ("#8", "1"))
        self.assertEqual(g["to"], ["team-a · Deployment/web", "team-b · CronJob/train", "team-b · Job/once", "team-c · Pod/solo"])
        self.assertIn("team-a · Deployment/web: team-a/web-7d9-x, team-a/web-7d9-y", g["lines"])
        self.assertIn("노드 gpu-worker-01의 GPU가 쓰이지 않고", g["text"])
        self.assertIn("안내 단계 1개", p.description)

    def test_memcopy_alert_makes_guide_and_d2_notice(self):
        ev = _event("ALERT-GPU-MEMCOPY-HIGH", None, "gpu-worker-01", source_anomaly_type="ALERT-GPU-MEMCOPY-HIGH")
        policies = _guides(ev, [_gpu_pod("web-7d9-x")])
        [g] = _only_guide(policies)[0].action_params["guides"]
        self.assertEqual((g["item"], g["step"]), ("#9", "1"))
        self.assertIn("num_workers", g["text"])
        self.assertIn("pin_memory=True", g["text"])
        [note] = [p for p in policies if p.policy_type == PolicyType.DELEGATE_NOTICE]
        self.assertEqual([(d["item"], d["step"]) for d in note.action_params["delegated"]], [("#9", "2"), ("#9", "3")])

    def test_none_without_gpu_pods_or_on_read_failure(self):
        ev = _event("ALERT-GPU-LOW-UTIL", None, "gpu-worker-01", source_anomaly_type="ALERT-GPU-LOW-UTIL")
        self.assertEqual(_only_guide(_guides(ev, [_gpu_pod("idle", gpu=0)])), [])
        with self.assertLogs("src.dpe.guidance", "WARNING"):
            policies = _guides(ev, list_pods_error=k8s.K8sApiError("boom", status=500))
        self.assertEqual(_only_guide(policies), [])
        self.assertTrue(policies)


class TestQuota(unittest.TestCase):

    def test_two_steps_with_usage_and_top_containers(self):
        ns_pods = [_ns_pod("big", [("app", {"memory": "512Mi", "cpu": "1"}), ("side", {"memory": "64Mi"})]),
                   _ns_pod("mid", [("app", {"memory": "256Mi"})]), _ns_pod("done", [("app", {"memory": "4Gi"})], phase="Succeeded"),
                   *[_ns_pod(f"s{i}", [("app", {"memory": f"{i}Mi"})]) for i in range(1, 5)]]
        [p] = _only_guide(_guides(_event("RULE-K8S-QUOTA-ALMOST-FULL", ["#69"], "aae-test/ResourceQuota/q", **QUOTA_EV), ns_pods=ns_pods))
        one, two = p.action_params["guides"]
        self.assertEqual([(g["item"], g["step"]) for g in (one, two)], [("#69", "1"), ("#69", "2")])
        self.assertEqual(one["to"], ["aae-test 네임스페이스(테넌트)"])
        self.assertIn("ResourceQuota q 사용률이 90%를 넘었습니다 — requests.memory 972Mi/1Gi(95%)", one["text"])
        self.assertEqual(two["lines"], ["requests.memory: big/app 512Mi, mid/app 256Mi, big/side 64Mi, s4/app 4Mi, s3/app 3Mi"])
        self.assertEqual(p.target_namespace, "aae-test")

    def test_count_only_quota_and_read_failure(self):
        ev = dict(QUOTA_EV, resources=["pods"])
        [p] = _only_guide(_guides(_event("RULE-K8S-QUOTA-ALMOST-FULL", ["#69"], "aae-test/ResourceQuota/q", **ev)))
        self.assertEqual(p.action_params["guides"][1]["lines"], ["쿼터 항목에 컨테이너 Request로 정해지는 값이 없다(pods·개수 등)"])
        with patch.object(node_scaling, "for_event", return_value=[]), patch.object(k8s, "list_all", side_effect=k8s.K8sApiError("forbidden", status=403)):
            [p] = _only_guide(event_handler.build_policies(_event("RULE-K8S-QUOTA-ALMOST-FULL", ["#69"], "aae-test/ResourceQuota/q", **QUOTA_EV)))
        self.assertTrue(p.action_params["guides"][1]["lines"][0].startswith("컨테이너 목록을 읽지 못함 — "))

    def test_none_for_virtual_own_or_other_items(self):
        self.assertEqual(_only_guide(_guides(_event("RULE-K8S-QUOTA-ALMOST-FULL", ["#69"], "x", virtual=True, **QUOTA_EV))), [])
        self.assertEqual(_only_guide(_guides(_event("RULE-K8S-QUOTA-ALMOST-FULL", ["#69"], "x", **dict(QUOTA_EV, namespace="aae-image-prepull")))), [])
        self.assertEqual(_only_guide(_guides(_event("RULE-K8S-QUOTA-FULL", ["#68"], "x", **QUOTA_EV))), [])


class TestExecution(unittest.TestCase):

    def setUp(self):
        notifier.reset_outbox_state()
        if os.path.exists(config.NOTIFY_OUTBOX_PATH):
            os.remove(config.NOTIFY_OUTBOX_PATH)
        notifier.reset_outbox_state()

    def test_records_one_note_per_step_and_verifies(self):
        gateway.clear_store()
        [p] = _only_guide(_guides(_event("RULE-K8S-QUOTA-ALMOST-FULL", ["#69"], "aae-test/ResourceQuota/q", episode="d3-x1", **QUOTA_EV),
                                  ns_pods=[_ns_pod("big", [("app", {"memory": "512Mi"})])]))
        gateway.submit(p)
        result = verify(execute(p))
        self.assertEqual((result.status, result.result["mode"], result.result["verified"]), (HealStatus.VERIFIED, "none", True))
        self.assertEqual(reasons.code_of(result.result["reason"]), reasons.REPORT_ONLY)
        self.assertIn("안내 알림 2건 — 알림 기록에 남김(외부 발송 꺼짐)", result.result["reason"])
        self.assertEqual([(t["ref"], t["kind"], t["mode"]) for t in result.result["targets"]], [("#69-1", "Guide", "recorded"), ("#69-2", "Guide", "recorded")])
        notes = notifier.read_outbox()
        self.assertEqual(len(notes), 2)
        self.assertTrue(all(n["subject"].split()[-1] == p.policy_id for n in notes))
        self.assertEqual({(n["level"], n["result"], n["fields"]["episode"], n["fields"]["to"]) for n in notes},
                         {("info", "send_disabled", "d3-x1", "aae-test 네임스페이스(테넌트)")})
        self.assertIn("big/app 512Mi", [n for n in notes if n["fields"]["step"] == "2"][0]["text"])

    def test_not_deduplicated_per_event(self):
        gateway.clear_store()
        with patch.object(notifier, "notify", return_value=True):
            for ep in ("d3-e1", "d3-e2"):
                with patch.object(node_scaling, "for_event", return_value=[]), patch.object(k8s, "list_all", return_value=[]), \
                     patch.object(k8s, "list_pods", return_value=[]), patch.object(k8s, "get_node", return_value=None):
                    event_handler.handle_event(_event("RULE-K8S-QUOTA-ALMOST-FULL", ["#69"], "aae-test/ResourceQuota/q", episode=ep, **QUOTA_EV))
        guides = [p for p in gateway.list_all() if p.policy_type == PolicyType.GUIDE_NOTICE]
        self.assertEqual(sorted(p.episode_id for p in guides), ["d3-e1", "d3-e2"])
        self.assertEqual(json.loads(json.dumps(guides[0].action_params))["items"], ["#69"])


if __name__ == "__main__":
    unittest.main()
