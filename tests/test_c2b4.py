import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from src import config
from src.dpe import node_scaling, policy_map, step_policies
from src.dpe.event_handler import build_policies
from src.gateway import api, gateway
from src.heal import orchestrated, reasons, validator, workload_actions
from src.heal.flow import complete_orchestrated
from src.integration import notifier, orchestrator, response_store
from src.k8s import client as k8s, workloads
from src.models import ExecutionResult, HealStatus, NodeResource, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel

CLIENT = "kubernetes.io/kube-apiserver-client-kubelet"
SERVING = "kubernetes.io/kubelet-serving"


def _event(rule, items, node_id, **ev):
    return {"anomaly_id": f"{rule}-x", "anomaly_type": rule, "severity": "warning", "node_id": node_id, "rule_id": rule,
            "description": "테스트", "evidence": {"manual_items": list(items), **ev}, "status": "firing", "episode_id": "ep-1"}


def _node(name="gpu-worker-01"):
    return NodeResource(name=name, ready=True, cpu_allocatable="4", memory_allocatable="16Gi", gpu_allocatable=1)


def _build(event, objs=None, list_all=None, get_node=None):
    objs = objs or {}
    with patch.object(workloads, "get", side_effect=lambda kind, ns, name: objs.get((kind, name))), \
         patch.object(k8s, "list_all", side_effect=list_all or (lambda *a, **k: [])), \
         patch.object(k8s, "list_pods", return_value=[]), \
         patch.object(k8s, "get_node", side_effect=get_node or (lambda name: None)), \
         patch.object(node_scaling, "for_event", return_value=[]):
        return build_policies(event)


def _of(policies, ptype):
    return [p for p in policies if p.policy_type == ptype]


def _csr_notices(policies):
    return [p for p in _of(policies, PolicyType.DELEGATE_NOTICE) if "csrs" in p.action_params]


class TestRegistered(unittest.TestCase):

    def test_steps_and_types(self):
        self.assertEqual(policy_map.ITEM_STEPS["#35"], (("2", policy_map.NOTIFY_PENDING_CSR),))
        self.assertEqual(policy_map.ITEM_STEPS["#36"], (("3a", policy_map.NOTIFY_PENDING_CSR),))
        self.assertEqual(policy_map.ITEM_STEPS["#48"], (("3b", policy_map.RECREATE_STATEFULSET),))
        self.assertEqual(policy_map.ITEM_STEPS["#39"], (("2", policy_map.PREPULL_IMAGES),))
        for t in (PolicyType.DELEGATE_NOTICE, PolicyType.STATEFULSET_RECREATE, PolicyType.IMAGE_PREPULL):
            self.assertIn(t, orchestrated.TYPES)
        self.assertIn(PolicyType.STATEFULSET_RECREATE, workload_actions.TYPES)


def _csr(name, user, signer=CLIENT, conditions=None):
    return {"metadata": {"name": name, "creationTimestamp": "2026-10-19T00:00:00Z"}, "spec": {"username": user, "signerName": signer},
            "status": {"conditions": conditions} if conditions else {}}


CSRS = [_csr("csr-b", "system:node:gpu-worker-01"), _csr("csr-a", "system:node:gpu-worker-01"),
        _csr("csr-done", "system:node:gpu-worker-01", conditions=[{"type": "Approved"}]),
        _csr("csr-other", "system:node:gpu-worker-02"), _csr("csr-boot", "system:bootstrap:abc123"),
        _csr("csr-serving", "system:node:gpu-worker-01", signer=SERVING)]


class TestCsrNotice(unittest.TestCase):

    def test_pending_filter(self):
        with patch.object(k8s, "list_all", return_value=CSRS):
            self.assertEqual([c["name"] for c in step_policies.pending_csrs(CLIENT, "gpu-worker-01")], ["csr-a", "csr-b"])
            self.assertEqual([c["name"] for c in step_policies.pending_csrs(CLIENT)], ["csr-a", "csr-b", "csr-other"])
            self.assertEqual([c["name"] for c in step_policies.pending_csrs(SERVING, "gpu-worker-01")], ["csr-serving"])

    def test_policy(self):
        ev = _event("RULE-KUBELET-CERT-RENEWAL", ["#35"], "gpu-worker-01")
        [p] = _csr_notices(_build(ev, list_all=lambda *a, **k: CSRS, get_node=lambda n: _node(n)))
        self.assertEqual((p.risk_level, p.target_node, p.rollback_possible), (RiskLevel.LOW, "gpu-worker-01", False))
        params = p.action_params
        self.assertEqual((params["item"], params["step"], params["signer"]), ("#35", "2", CLIENT))
        self.assertEqual([c["name"] for c in params["csrs"]], ["csr-a", "csr-b"])
        self.assertIn("승인하지 않고", p.description)
        [s] = _csr_notices(_build(_event("RULE-KUBELET-CERT-RENEWAL", ["#36"], "gpu-worker-01"), list_all=lambda *a, **k: CSRS,
                         get_node=lambda n: _node(n)))
        self.assertEqual((s.action_params["step"], s.action_params["signer"], [c["name"] for c in s.action_params["csrs"]]),
                         ("3a", SERVING, ["csr-serving"]))

    def test_none_without_pending(self):
        done = [c for c in CSRS if c["metadata"]["name"] in ("csr-done", "csr-boot")]
        ev = _event("RULE-KUBELET-CERT-RENEWAL", ["#35"], "gpu-worker-01")
        self.assertEqual(_csr_notices(_build(ev, list_all=lambda *a, **k: done, get_node=lambda n: _node(n))), [])


def _delegate_policy(pid="POL-N"):
    return PolicyCandidate(policy_id=pid, policy_type=PolicyType.DELEGATE_NOTICE, risk_level=RiskLevel.LOW, trigger_rule="RULE-KUBELET-CERT-RENEWAL",
                           description="정의문서 #35 2 대기 CSR", target_node="gpu-worker-01", episode_id="ep-1",
                           action_params={"item": "#35", "step": "2", "category": "운영자 확인(보안)", "what": "대기 kubelet CSR 승인",
                                          "signer": CLIENT, "csrs": [{"name": "csr-a"}]})


class TestDelegate(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def test_request(self):
        p = _delegate_policy()
        with patch.object(orchestrator, "dispatch", return_value={"accepted": True}) as dispatch:
            r = orchestrated.request(ExecutionResult(execution_id="EXEC-N", policy=p), p)
        [op] = dispatch.call_args.args[0]["operations"]
        self.assertEqual((op["op"], op["ref"], op["category"], op["node"]), ("delegate", "gpu-worker-01/#35-2", "운영자 확인(보안)", "gpu-worker-01"))
        self.assertIn("#35 2", op["step"])
        self.assertEqual(op["detail"]["csrs"], [{"name": "csr-a"}])
        self.assertEqual((r.status, r.result["targets"][0]["mode"]), (HealStatus.SUCCESS, "requested"))

    def _executed(self):
        p = _delegate_policy()
        p.status = PolicyStatus.EXECUTED
        p.execution = {"action": "delegate_notice", "mode": "requested", "request_id": "EXEC-N", "awaiting_feedback": True,
                       "targets": [{"ref": "gpu-worker-01/#35-2", "kind": "Delegate", "namespace": "", "name": "대기 kubelet CSR 승인",
                                    "field": "delegated", "before": ["csr-a"], "after": "미실행", "delegate": True, "mode": "requested"}]}
        return p

    def test_not_executed_is_the_result(self):
        fb = {"request_id": "EXEC-N", "status": "not_executed",
              "results": [{"ref": "gpu-worker-01/#35-2", "applied": False, "status": "not_executed", "reason": "실행 기관 몫 · 미실행"}]}
        r = orchestrated.complete(self._executed(), fb)
        self.assertEqual((r.status, r.result["verified"], r.result["mode"]), (HealStatus.VERIFIED, True, "none"))
        self.assertEqual(r.result["targets"][0]["mode"], "not_executed")
        self.assertEqual(reasons.code_of(r.result["reason"]), reasons.REPORT_ONLY)

    def test_failure_or_missing_stays_failed(self):
        for fb in ({"request_id": "EXEC-N", "status": "failed", "results": [{"ref": "gpu-worker-01/#35-2", "status": "failed", "error": "x"}]},
                   {"request_id": "EXEC-N", "status": "not_executed", "results": []}):
            with self.subTest(status=fb["status"]):
                self.assertEqual(orchestrated.complete(self._executed(), fb).status, HealStatus.FAILED)

    def test_flow_records_notice(self):
        gateway._store["POL-N"] = self._executed()
        fb = {"request_id": "EXEC-N", "status": "not_executed",
              "results": [{"ref": "gpu-worker-01/#35-2", "applied": False, "status": "not_executed", "reason": "실행 기관 몫 · 미실행"}]}
        with patch.object(response_store, "record"), patch.object(notifier, "notify_async") as notify, \
             patch("src.heal.flow.REQUEST_RECORD_WAIT_SECONDS", 0):
            complete_orchestrated("POL-N", fb)
        self.assertEqual(gateway.get("POL-N").status, PolicyStatus.VERIFIED)
        self.assertEqual((notify.call_args.args[0], notify.call_args.kwargs["level"]), ("미실행 통지 POL-N", "warning"))


class TestApiNotExecuted(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.GatewayApiHandler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _post(self, body):
        req = urllib.request.Request(self.base + "/feedback/orchestrator", data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code

    def test_accepted(self):
        gateway.clear_store()
        p = _delegate_policy("POL-API")
        p.status, p.execution = PolicyStatus.EXECUTED, {"request_id": "EXEC-API", "awaiting_feedback": True}
        gateway._store["POL-API"] = p
        done = threading.Event()
        with patch("src.gateway.api.complete_orchestrated", side_effect=lambda *a: done.set()):
            self.assertEqual(self._post({"policy_id": "POL-API", "request_id": "EXEC-API", "status": "not_executed"}), 202)
            self.assertTrue(done.wait(5))
        self.assertEqual(self._post({"policy_id": "POL-API", "request_id": "EXEC-API", "status": "skipped"}), 400)


def _sts(uid="uid-db", gen=3, obs=2, owners=None):
    meta = {"name": "db", "namespace": "aae-test", "uid": uid, "generation": gen, "resourceVersion": "77", "creationTimestamp": "t",
            "labels": {"app": "db"}, "annotations": {"note": "x"}, "managedFields": [{"m": 1}]}
    if owners:
        meta["ownerReferences"] = owners
    return {"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": meta,
            "spec": {"replicas": 2, "serviceName": "db", "selector": {"matchLabels": {"app": "db"}}, "template": {"spec": {"containers": []}}},
            "status": {"observedGeneration": obs, "replicas": 2}}


def _sts_event():
    return _event("RULE-K8S-GENERATION-MISMATCH", ["#48"], "aae-test/StatefulSet/db", entity_kind="StatefulSet", entity_name="db",
                  namespace="aae-test")


def _recreate_policy(pid="POL-S"):
    return PolicyCandidate(policy_id=pid, policy_type=PolicyType.STATEFULSET_RECREATE, risk_level=RiskLevel.HIGH,
                           trigger_rule="RULE-K8S-GENERATION-MISMATCH", description="정의문서 #48 3b", target_node="aae-test/StatefulSet/db",
                           target_namespace="aae-test", episode_id="ep-1",
                           action_params={"item": "#48", "step": "3b", "kind": "StatefulSet", "name": "db", "uid": "uid-db",
                                          "recheck": "rollback_failed"})


def _rollback(status, episode="ep-1", target="aae-test/StatefulSet/db"):
    p = PolicyCandidate(policy_id=f"POL-RB-{status.value}-{episode}", policy_type=PolicyType.WORKLOAD_ROLLBACK, risk_level=RiskLevel.HIGH,
                        trigger_rule="t", description="3a", target_node=target, target_namespace="aae-test", episode_id=episode)
    p.status = status
    return p


class TestStatefulSetRecreate(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def test_policy_with_rollback(self):
        pols = _build(_sts_event(), {("StatefulSet", "db"): _sts()})
        [p] = _of(pols, PolicyType.STATEFULSET_RECREATE)
        self.assertEqual((p.risk_level, p.target_node, p.target_namespace, p.rollback_possible), (RiskLevel.HIGH, "aae-test/StatefulSet/db", "aae-test", False))
        self.assertEqual((p.action_params["uid"], p.action_params["recheck"], p.action_params["step"]), ("uid-db", "rollback_failed", "3b"))
        self.assertEqual(len(_of(pols, PolicyType.WORKLOAD_ROLLBACK)), 1)

    def test_none(self):
        for sts in (None, _sts(obs=3), _sts(owners=[{"kind": "Foo", "name": "op", "controller": True}])):
            with self.subTest(sts=bool(sts)):
                self.assertEqual(_of(_build(_sts_event(), {("StatefulSet", "db"): sts}), PolicyType.STATEFULSET_RECREATE), [])

    def test_recheck(self):
        cases = [([], _sts(), "실행된 기록이 없다"), ([_rollback(PolicyStatus.AWAITING_APPROVAL)], _sts(), "실행된 기록이 없다"),
                 ([_rollback(PolicyStatus.FAILED, episode="ep-2")], _sts(), "실행된 기록이 없다"),
                 ([_rollback(PolicyStatus.FAILED, target="aae-test/StatefulSet/other")], _sts(), "실행된 기록이 없다"),
                 ([_rollback(PolicyStatus.FAILED)], _sts(uid="uid-new"), "없다(지워졌거나"),
                 ([_rollback(PolicyStatus.FAILED)], _sts(obs=3), "풀렸다"),
                 ([_rollback(PolicyStatus.FAILED)], _sts(), ""), ([_rollback(PolicyStatus.VERIFIED)], _sts(), "")]
        for tried, sts, want in cases:
            with self.subTest(tried=[t.status.value for t in tried], want=want):
                gateway.clear_store()
                for t in tried:
                    gateway._store[t.policy_id] = t
                with patch.object(workloads, "get", return_value=sts):
                    got = step_policies.recheck(_recreate_policy())
                self.assertTrue(got == "" if want == "" else want in got, got)

    def test_plan_saves_spec_then_orphan_delete(self):
        gateway._store["RB"] = _rollback(PolicyStatus.FAILED)
        with patch.object(workloads, "get", return_value=_sts()):
            ops, targets, extra = orchestrated._plan(_recreate_policy())
        self.assertEqual([(o["op"], o["ref"], o["kind"], o["propagation"]) for o in ops], [("delete", "aae-test/StatefulSet/db", "StatefulSet", "Orphan")])
        self.assertEqual(targets[0]["uid"], "uid-db")
        with open(extra["backup"], encoding="utf-8") as fp:
            self.assertEqual(json.load(fp)["metadata"]["uid"], "uid-db")
        stage = extra["next_stage"]
        self.assertEqual(stage["wait_gone"], {"kind": "StatefulSet", "namespace": "aae-test", "name": "db", "uid": "uid-db"})
        [op] = stage["operations"]
        self.assertEqual((op["op"], op["ref"], op["field"]), ("create", "aae-test/StatefulSet/db/recreate", "recreated"))
        body = op["body"]
        self.assertEqual(set(body["metadata"]), {"name", "namespace", "labels", "annotations"})
        self.assertEqual(body["metadata"]["annotations"], {"note": "x", "aae/recreated-by": "POL-S"})
        self.assertEqual((body["spec"]["serviceName"], "status" in body), ("db", False))
        self.assertEqual(stage["targets"][0]["before"], {"uid": "uid-db"})

    def test_plan_skips_without_failed_rollback(self):
        with patch.object(workloads, "get", return_value=_sts()), patch.object(orchestrator, "dispatch") as dispatch:
            r = orchestrated.request(ExecutionResult(execution_id="E", policy=_recreate_policy()), _recreate_policy())
        dispatch.assert_not_called()
        self.assertEqual((r.status, r.result["mode"]), (HealStatus.SUCCESS, "none"))
        self.assertIn("3a를 먼저", r.result["reason"])

    @patch.object(config, "ACTION_RECREATE_WAIT_SECONDS", 0)
    def test_wait_gone(self):
        ref = {"kind": "StatefulSet", "namespace": "aae-test", "name": "db", "uid": "uid-db"}
        with patch.object(workloads, "get", side_effect=[_sts(), None]), patch("src.heal.workload_actions.time.sleep"), \
             patch.object(config, "ACTION_RECREATE_WAIT_SECONDS", 5):
            self.assertEqual(workload_actions.wait_gone(ref), "")
        with patch.object(workloads, "get", return_value=_sts(uid="uid-x")):
            self.assertIn("누가 먼저", workload_actions.wait_gone(ref))
        with patch.object(workloads, "get", return_value=_sts()):
            self.assertIn("사라지지 않았다", workload_actions.wait_gone(ref))

    def test_check_recreated(self):
        t = {"kind": "StatefulSet", "namespace": "aae-test", "name": "db", "field": "recreated", "before": {"uid": "uid-db"}, "after": {}}
        for sts, ok in ((_sts(uid="uid-new", gen=1, obs=1), True), (_sts(uid="uid-new", gen=1, obs=0), False), (_sts(gen=3, obs=3), False), (None, False)):
            with self.subTest(ok=ok):
                with patch.object(workloads, "get", return_value=sts):
                    self.assertEqual(workload_actions.check(t), ok)

    def test_complete_does_not_verify_first_stage(self):
        p = _recreate_policy()
        p.status = PolicyStatus.EXECUTED
        p.execution = {"request_id": "E", "next_stage": {"wait_gone": {}, "operations": [], "targets": []},
                       "targets": [{"ref": "aae-test/StatefulSet/db", "kind": "StatefulSet", "namespace": "aae-test", "name": "db", "uid": "uid-db",
                                    "field": "deleted", "before": {}, "after": "deleted", "mode": "requested"}]}
        with patch.object(orchestrated, "verify") as verify:
            r = orchestrated.complete(p, {"request_id": "E", "status": "success", "results": [{"ref": "aae-test/StatefulSet/db", "applied": True}]})
        verify.assert_not_called()
        self.assertEqual((r.status, "verified" in r.result, r.result["targets"][0]["mode"]), (HealStatus.SUCCESS, False, "live"))

    def _staged(self):
        gateway._store["RB"] = _rollback(PolicyStatus.FAILED)
        p = _recreate_policy()
        gateway.submit(p)
        p = gateway.approve("POL-S", approved_by="tester")
        with patch.object(workloads, "get", return_value=_sts()), patch.object(orchestrator, "dispatch", return_value={"accepted": True}), \
             patch.object(response_store, "record"):
            from src.heal.flow import run_policy_flow
            r = run_policy_flow(p)
        return r

    def test_two_stage_flow(self):
        r = self._staged()
        stored = gateway.get("POL-S")
        self.assertEqual((stored.status, stored.execution["request_id"]), (PolicyStatus.EXECUTED, r.execution_id))
        fb1 = {"request_id": r.execution_id, "status": "success", "results": [{"ref": "aae-test/StatefulSet/db", "applied": True}]}
        sent, seen = [], []

        def dispatch(body, url):
            sent.append(body)
            seen.append(gateway.get("POL-S").execution.get("request_id"))
            return {"accepted": True}
        with patch.object(workloads, "get", return_value=None), patch("src.heal.workload_actions.time.sleep"), \
             patch.object(orchestrator, "dispatch", side_effect=dispatch), \
             patch.object(response_store, "record"), patch("src.heal.flow.REQUEST_RECORD_WAIT_SECONDS", 0):
            mid = complete_orchestrated("POL-S", fb1)
        self.assertEqual(mid.status, HealStatus.SUCCESS)
        self.assertEqual(seen, [f"{r.execution_id}-2"])
        [body] = sent
        self.assertEqual((body["request_id"], [o["op"] for o in body["operations"]]), (f"{r.execution_id}-2", ["create"]))
        stored = gateway.get("POL-S")
        self.assertEqual((stored.status, stored.execution["request_id"], "next_stage" in stored.execution),
                         (PolicyStatus.EXECUTED, f"{r.execution_id}-2", False))
        self.assertEqual([t["mode"] for t in stored.execution["targets"]], ["live", "requested"])
        fb2 = {"request_id": f"{r.execution_id}-2", "status": "success", "results": [{"ref": "aae-test/StatefulSet/db/recreate", "applied": True}]}
        with patch.object(workloads, "get", return_value=_sts(uid="uid-new", gen=1, obs=1)), patch.object(response_store, "record"), \
             patch("src.heal.flow.REQUEST_RECORD_WAIT_SECONDS", 0):
            complete_orchestrated("POL-S", fb2)
        self.assertEqual(gateway.get("POL-S").status, PolicyStatus.VERIFIED)

    def test_stage_two_not_sent_when_object_stays(self):
        r = self._staged()
        fb1 = {"request_id": r.execution_id, "status": "success", "results": [{"ref": "aae-test/StatefulSet/db", "applied": True}]}
        with patch.object(workloads, "get", return_value=_sts()), patch.object(config, "ACTION_RECREATE_WAIT_SECONDS", 0), \
             patch.object(orchestrator, "dispatch") as dispatch, patch.object(response_store, "record"), \
             patch.object(notifier, "notify_async") as notify, patch("src.heal.flow.REQUEST_RECORD_WAIT_SECONDS", 0):
            complete_orchestrated("POL-S", fb1)
        dispatch.assert_not_called()
        stored = gateway.get("POL-S")
        self.assertEqual(stored.status, PolicyStatus.FAILED)
        self.assertIn("지우기 전 spec:", stored.status_reason)
        self.assertEqual(notify.call_args.kwargs["level"], "critical")


POD_SPEC = {"nodeName": "gpu-worker-01", "initContainers": [{"name": "init", "image": "busybox:1.36.1"}],
            "containers": [{"name": "app", "image": "nvcr.io/nvidia/pytorch:24.01-py3"}, {"name": "side", "image": "nginx"}]}


def _src_pod(uid="uid-p", secrets=None, statuses=None):
    spec = dict(POD_SPEC)
    if secrets:
        spec["imagePullSecrets"] = secrets
    return {"metadata": {"name": "train-0", "namespace": "aae-test", "uid": uid}, "spec": spec,
            "status": {"phase": "Pending", "containerStatuses": statuses or [{"name": "app", "imageID": ""}, {"name": "side", "imageID": ""}]}}


def _ev(reason, path):
    return {"reason": reason, "involvedObject": {"fieldPath": path}}


EVENTS = [_ev("Pulling", "spec.initContainers{init}"), _ev("Pulled", "spec.initContainers{init}"),
          _ev("Pulling", "spec.containers{app}"), _ev("Scheduled", "")]


def _k8s_node(name, ready="True", disk="False", taints=None, unschedulable=False, images=()):
    return {"metadata": {"name": name}, "spec": {"taints": taints or [], "unschedulable": unschedulable},
            "status": {"conditions": [{"type": "Ready", "status": ready}, {"type": "DiskPressure", "status": disk}],
                       "allocatable": {"ephemeral-storage": "25Gi"}, "images": [{"names": list(images), "sizeBytes": 2 ** 30}]}}


NODES = [_k8s_node("gpu-worker-01"), _k8s_node("gpu-worker-02"), _k8s_node("gpu-worker-03", images=["nvcr.io/nvidia/pytorch:24.01-py3"]),
         _k8s_node("k3s-control", taints=[{"key": "node-role.kubernetes.io/control-plane", "effect": "NoSchedule"}]),
         _k8s_node("w-cordon", unschedulable=True), _k8s_node("w-notready", ready="False"), _k8s_node("w-disk", disk="True")]


def _lister(nodes=NODES, events=EVENTS):
    return lambda path, params=None: list(nodes) if path == "/api/v1/nodes" else list(events) if path.endswith("/events") else []


class TestImageRef(unittest.TestCase):

    def test_normalize(self):
        for raw, want in (("nginx", "docker.io/library/nginx:latest"), ("nginx:1.25", "docker.io/library/nginx:1.25"),
                          ("me/app:1", "docker.io/me/app:1"), ("docker.io/nginx", "docker.io/library/nginx:latest"),
                          ("registry.k8s.io/pause:3.10.1", "registry.k8s.io/pause:3.10.1"), ("localhost:5000/app", "localhost:5000/app:latest"),
                          ("nginx@sha256:ab", "docker.io/library/nginx@sha256:ab")):
            with self.subTest(raw=raw):
                self.assertEqual(step_policies.image_ref(raw), want)


class TestPrepullCondition(unittest.TestCase):

    def test_pulling_images(self):
        with patch.object(k8s, "list_all", side_effect=_lister()) as la:
            self.assertEqual(step_policies.pulling_images(_src_pod()), ["nvcr.io/nvidia/pytorch:24.01-py3"])
        self.assertEqual(la.call_args.args, ("/api/v1/namespaces/aae-test/events", {"fieldSelector": "involvedObject.uid=uid-p"}))
        with patch.object(k8s, "list_all", side_effect=_lister()):
            self.assertEqual(step_policies.pulling_images(_src_pod(statuses=[{"name": "app", "imageID": "sha256:x"}])), [])

    def test_nodes(self):
        with patch.object(k8s, "list_all", side_effect=_lister()):
            got = step_policies.prepull_nodes(["nvcr.io/nvidia/pytorch:24.01-py3"], "gpu-worker-01")
        self.assertEqual(got, [{"node": "gpu-worker-02", "allocatable": "25.00Gi", "images": "1.00Gi"}])

    def _event(self):
        return _event("RULE-K8S-POD-START-SLOW", ["#39"], "gpu-worker-01", entity_kind="Pod", entity_name="train-0", namespace="aae-test",
                      pod="train-0")

    def test_policy(self):
        [p] = _of(_build(self._event(), {("Pod", "train-0"): _src_pod()}, list_all=_lister()), PolicyType.IMAGE_PREPULL)
        self.assertEqual((p.risk_level, p.target_namespace, p.target_node), (RiskLevel.MEDIUM, "aae-image-prepull", "Image/nvcr.io/nvidia/pytorch:24.01-py3"))
        params = p.action_params
        self.assertEqual((params["images"], params["nodes"], params["pod"]),
                         (["nvcr.io/nvidia/pytorch:24.01-py3"], ["gpu-worker-02"], {"namespace": "aae-test", "name": "train-0", "uid": "uid-p"}))
        self.assertIn("DiskPressure", p.description)
        self.assertIn("gpu-worker-02 임시 저장소 allocatable 25.00Gi", p.description)

    def test_none(self):
        cases = {"비밀": ({("Pod", "train-0"): _src_pod(secrets=[{"name": "reg"}])}, _lister()),
                 "Pulling 아님": ({("Pod", "train-0"): _src_pod()}, _lister(events=[_ev("FailedMount", "")])),
                 "받을 노드 없음": ({("Pod", "train-0"): _src_pod()}, _lister(nodes=[NODES[0], NODES[2], NODES[3]])),
                 "Pod 없음": ({}, _lister())}
        for name, (objs, lister) in cases.items():
            with self.subTest(name):
                self.assertEqual(_of(_build(self._event(), objs, list_all=lister), PolicyType.IMAGE_PREPULL), [])


def _prepull_policy():
    return PolicyCandidate(policy_id="POL-PREPULL-ab12cd34", policy_type=PolicyType.IMAGE_PREPULL, risk_level=RiskLevel.MEDIUM,
                           trigger_rule="RULE-K8S-POD-START-SLOW", description="#39 2", target_node="Image/x", target_namespace="aae-image-prepull",
                           action_params={"item": "#39", "step": "2", "images": ["nvcr.io/nvidia/pytorch:24.01-py3"],
                                          "nodes": ["gpu-worker-02", "gpu-worker-03"], "pod": {"namespace": "aae-test", "name": "train-0", "uid": "uid-p"}})


class TestPrepullExecute(unittest.TestCase):

    def test_job_manifest(self):
        job = workload_actions.prepull_job("POL-PREPULL-AB12CD34", 1, "gpu-worker-02", ["a:1", "b:2"], "aae-test/train-0")
        meta, spec = job["metadata"], job["spec"]
        self.assertEqual((meta["name"], meta["namespace"], meta["labels"]["aae.io/prepull"]), ("aae-prepull-ab12cd34-1", "aae-image-prepull", "ab12cd34"))
        self.assertEqual((spec["backoffLimit"], spec["activeDeadlineSeconds"], spec["ttlSecondsAfterFinished"]),
                         (0, config.ACTION_IMAGE_PREPULL_SECONDS, config.ACTION_IMAGE_PREPULL_TTL_SECONDS))
        pod = spec["template"]["spec"]
        self.assertEqual((pod["nodeName"], pod["restartPolicy"], pod["automountServiceAccountToken"]), ("gpu-worker-02", "Never", False))
        self.assertEqual([(c["image"], c["command"], c["imagePullPolicy"]) for c in pod["containers"]],
                         [("a:1", ["sh", "-c", "exit 0"], "IfNotPresent"), ("b:2", ["sh", "-c", "exit 0"], "IfNotPresent")])
        self.assertNotIn("securityContext", pod)
        self.assertTrue(all(c["securityContext"] == {"allowPrivilegeEscalation": False} for c in pod["containers"]))

    def test_plan_rechecks_pod_and_nodes(self):
        with patch.object(workloads, "get", return_value=_src_pod()), patch.object(k8s, "list_all", side_effect=_lister()):
            ops, targets, _ = orchestrated._plan(_prepull_policy())
        self.assertEqual([(o["op"], o["kind"], o["namespace"], o["body"]["spec"]["template"]["spec"]["nodeName"]) for o in ops],
                         [("create", "Job", "aae-image-prepull", "gpu-worker-02")])
        self.assertEqual((targets[0]["field"], targets[0]["before"]), ("prepulled", {"node": "gpu-worker-02"}))
        for pod in (None, _src_pod(uid="uid-other")):
            with self.subTest(pod=bool(pod)):
                with patch.object(workloads, "get", return_value=pod):
                    with self.assertRaises(workload_actions.Skip):
                        workload_actions.plan_image_prepull(_prepull_policy())
        with patch.object(workloads, "get", return_value=_src_pod()), patch.object(k8s, "list_all", side_effect=_lister(nodes=[NODES[2]])):
            with self.assertRaises(workload_actions.Skip):
                workload_actions.plan_image_prepull(_prepull_policy())

    def test_prepulled(self):
        t = {"kind": "Job", "namespace": "aae-image-prepull", "name": "aae-prepull-ab12cd34-0", "field": "prepulled", "before": {"node": "w"},
             "after": {"images": ["a:1", "b:2"]}}
        two = {"containers": [{"name": "pull-0"}, {"name": "pull-1"}]}
        for statuses, ok in (([{"imageID": "sha256:a"}, {"imageID": "sha256:b"}], True), ([{"imageID": "sha256:a"}, {"imageID": ""}], False),
                             ([{"imageID": "sha256:a"}], False)):
            with self.subTest(ok=ok):
                with patch.object(workloads, "get", return_value={"metadata": {}}), \
                     patch.object(k8s, "list_all", return_value=[{"spec": two, "status": {"containerStatuses": statuses}}]) as la:
                    self.assertEqual(workload_actions.check(t), ok)
                self.assertEqual(la.call_args.args[1], {"labelSelector": "job-name=aae-prepull-ab12cd34-0"})

    def _result(self, targets):
        return ExecutionResult(execution_id="E", policy=_prepull_policy(), status=HealStatus.SUCCESS, result={"targets": targets})

    def test_verify_latches_and_reports_missing(self):
        targets = [{"name": "j0", "mode": "live", "before": {"node": "w1"}}, {"name": "j1", "mode": "live", "before": {"node": "w2"}}]
        calls = {"j0": 0, "j1": 0}

        def check(t):
            calls[t["name"]] += 1
            return calls["j0"] == 1 if t["name"] == "j0" else calls["j1"] >= 2
        with patch.object(workload_actions, "check", side_effect=check), patch("src.heal.validator.time.sleep"), \
             patch.object(config, "ACTION_IMAGE_PREPULL_SECONDS", 0.2):
            r = validator.verify(self._result(targets))
        self.assertEqual((r.status, r.result["verified"]), (HealStatus.VERIFIED, True))
        self.assertEqual(calls, {"j0": 1, "j1": 2})
        targets = [{"name": "j0", "mode": "live", "before": {"node": "w1"}}]
        with patch.object(workload_actions, "check", return_value=False), patch.object(config, "ACTION_IMAGE_PREPULL_SECONDS", 0):
            r = validator.verify(self._result(targets))
        self.assertEqual(r.result["verified"], False)
        self.assertIn("w1", r.result["verify_warning"])

    def test_feedback_deadline_covers_the_wait(self):
        gateway.clear_store()
        p = _prepull_policy()
        p.status, p.execution = PolicyStatus.EXECUTED, {"request_id": "EXEC-P", "targets": []}
        gateway._store[p.policy_id] = p
        seen = []

        def complete(policy, feedback):
            seen.append(gateway._parse_iso(gateway.get(p.policy_id).feedback_deadline) - __import__("time").time())
            return ExecutionResult(execution_id="EXEC-P", policy=policy, status=HealStatus.VERIFIED, result={"verified": True})
        with patch.object(orchestrated, "complete", side_effect=complete), patch.object(response_store, "record"), \
             patch("src.heal.flow.REQUEST_RECORD_WAIT_SECONDS", 0):
            complete_orchestrated(p.policy_id, {"request_id": "EXEC-P", "status": "success", "results": []})
        self.assertAlmostEqual(seen[0], config.ACTION_IMAGE_PREPULL_SECONDS + config.ORCHESTRATOR_FEEDBACK_TIMEOUT_SECONDS, delta=5)


class TestProxyContract(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def _body(self, policy, ops):
        return orchestrated.build_request(ExecutionResult(execution_id="EXEC-P", policy=policy), policy, ops)

    def test_validate_and_delegate_roundtrip(self):
        from src.proxy import server
        p = _delegate_policy()
        ops, targets, _ = orchestrated._plan(p)
        server.validate(self._body(p, ops))
        result = server.execute_op(ops[0])
        self.assertEqual((result["status"], result["applied"]), ("not_executed", False))
        p.status = PolicyStatus.EXECUTED
        p.execution = {"request_id": "EXEC-P", "targets": [dict(t, mode="requested") for t in targets]}
        self.assertEqual(orchestrated.complete(p, {"request_id": "EXEC-P", "status": "not_executed", "results": [result]}).status,
                         HealStatus.VERIFIED)
        with patch.object(workloads, "get", return_value=_src_pod()), patch.object(k8s, "list_all", side_effect=_lister()):
            ops, _, _ = orchestrated._plan(_prepull_policy())
        server.validate(self._body(_prepull_policy(), ops))
        gateway._store["RB"] = _rollback(PolicyStatus.FAILED)
        with patch.object(workloads, "get", return_value=_sts()):
            ops, _, extra = orchestrated._plan(_recreate_policy())
        server.validate(self._body(_recreate_policy(), ops))
        server.validate(self._body(_recreate_policy(), extra["next_stage"]["operations"]))


class TestOwnNamespace(unittest.TestCase):

    def test_job_failed_in_prepull_namespace(self):
        def ev(ns):
            return _event("RULE-K8S-JOB-FAILED", ["#53"], f"{ns}/Job/j", entity_kind="Job", entity_name="j", namespace=ns)
        with patch.object(step_policies, "for_event", return_value=["step"]) as steps:
            own = _build(ev("aae-image-prepull"))
        self.assertEqual([p.policy_type for p in own], [PolicyType.MONITOR_ONLY])
        steps.assert_not_called()
        self.assertEqual([p.policy_type for p in _build(ev("aae-test"))], [PolicyType.JOB_RERUN, PolicyType.DIAGNOSE, PolicyType.DELEGATE_NOTICE])


if __name__ == "__main__":
    unittest.main()
