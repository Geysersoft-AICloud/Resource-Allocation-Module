import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from unittest.mock import patch

from src import config
from src.dpe import diag_readers as r, diagnosis, event_handler, node_scaling
from src.gateway import gateway
from src.heal import reasons
from src.heal.flow import run_policy_flow
from src.integration import response_store
from src.k8s import client as k8s, workloads
from src.models import ExecutionResult, HealStatus, PolicyStatus, PolicyType, RiskLevel


def _event(rule, items, node_id, episode="ep-1", **ev):
    return {"anomaly_id": f"{rule}-{episode}", "anomaly_type": rule, "severity": "warning", "node_id": node_id, "rule_id": rule,
            "description": "테스트", "evidence": {"manual_items": list(items), **ev}, "status": "firing", "episode_id": episode}


def _build(event):
    with patch.object(node_scaling, "for_event", return_value=[]), patch.object(k8s, "list_all", return_value=[]), \
         patch.object(k8s, "list_pods", return_value=[]), patch.object(k8s, "get_node", return_value=None), \
         patch.object(workloads, "get", return_value=None):
        return [p for p in event_handler.build_policies(event) if p.policy_type == PolicyType.DIAGNOSE]


def _api(routes: dict, default=()):
    def list_all(path, params=None):
        key = max((k for k in routes if path.startswith(k)), key=len, default=None)
        value = routes.get(key, list(default)) if key else list(default)
        return value(path, params) if callable(value) else list(value)
    return list_all


class TestTable(unittest.TestCase):

    def test_48_steps_36_items(self):
        self.assertEqual((len(diagnosis.DIAG_STEPS), sum(len(v) for v in diagnosis.DIAG_STEPS.values())), (36, 48))
        self.assertTrue(all(callable(fn) for steps in diagnosis.DIAG_STEPS.values() for _, _, fn in steps))
        for item in ("#28", "#30", "#55", "#76"):
            self.assertNotIn(item, diagnosis.DIAG_STEPS)

    def test_steps_of_union_sorted(self):
        self.assertEqual([(i, s) for i, s, _, _ in diagnosis.steps_of({"#72", "#71"})], [("#71", "3"), ("#72", "2")])
        self.assertEqual([(i, s) for i, s, _, _ in diagnosis.steps_of(["#74", "#73"])], [("#73", "1"), ("#73", "2"), ("#73", "3a"), ("#74", "3a")])
        self.assertEqual(diagnosis.steps_of(["#1", "#99"]), [])


class TestContext(unittest.TestCase):

    def test_state_collector_and_alert(self):
        c = diagnosis.context({"entity_kind": "Pod", "entity_name": "p", "namespace": "aae-test", "node": "w1"})
        self.assertEqual((c.kind, c.name, c.namespace, c.node), ("Pod", "p", "aae-test", "w1"))
        c = diagnosis.context({"labels": {"statefulset": "db", "namespace": "ns", "node": "w2"}})
        self.assertEqual((c.kind, c.name, c.namespace, c.node), ("StatefulSet", "db", "ns", "w2"))
        c = diagnosis.context({"entity_kind": "Node", "entity_name": "w3", "namespace": ""})
        self.assertEqual((c.kind, c.node), ("Node", "w3"))


class TestPolicy(unittest.TestCase):

    def test_one_low_policy_per_event(self):
        [p] = _build(_event("RULE-K8S-POD-NOT-HEALTHY", ["#40"], "aae-test/Pod/p", entity_kind="Pod", entity_name="p", namespace="aae-test"))
        self.assertEqual((p.risk_level, p.target_node, p.target_namespace, p.rollback_possible), (RiskLevel.LOW, "aae-test/Pod/p", "aae-test", False))
        self.assertEqual(p.action_params, {"items": ["#40"], "steps": ["#40-1"]})
        self.assertIn("클러스터를 바꾸지 않는다", p.description)
        [p] = _build(_event("RULE-K8S-API-ABSENT", ["#71", "#72"], "APIServer/kube-apiserver", entity_kind="APIServer"))
        self.assertEqual(p.action_params["steps"], ["#71-3", "#72-2"])

    def test_none_without_steps_virtual_or_own(self):
        self.assertEqual(_build(_event("RULE-K8S-NODE-NOTREADY", ["#27"], "w1", entity_kind="Node", entity_name="w1")), [])
        self.assertEqual(_build(_event("RULE-K8S-POD-NOT-HEALTHY", ["#40"], "x", entity_kind="Pod", entity_name="p", virtual=True)), [])
        self.assertEqual(_build(_event("RULE-K8S-JOB-FAILED", ["#53"], "aae-image-prepull/Job/j", entity_kind="Job", entity_name="j",
                                       namespace="aae-image-prepull")), [])

    def test_not_deduplicated_per_target(self):
        gateway.clear_store()
        with patch.object(node_scaling, "for_event", return_value=[]), patch.object(k8s, "list_all", return_value=[]), \
             patch.object(k8s, "get_node", return_value=None):
            for ep, rule, item in (("e1", "RULE-K8S-NODE-MEMORY-PRESSURE", "#31"), ("e2", "RULE-K8S-POD-EVICTED", "#37")):
                event_handler.handle_event(_event(rule, [item], "w1", episode=ep, entity_kind="Node", entity_name="w1", node="w1"))
        diag = [p for p in gateway.list_all() if p.policy_type == PolicyType.DIAGNOSE]
        self.assertEqual(sorted(p.action_params["steps"][0] for p in diag), ["#31-1", "#37-1"])
        self.assertTrue(all(p.status == PolicyStatus.AUTO_APPROVED for p in diag))


def _diag_policy(items, **evidence):
    [p] = _build(_event("RULE-X", items, "t", **evidence))
    return p


class TestExecute(unittest.TestCase):

    def test_each_step_isolated_and_cut(self):
        p = _diag_policy(["#73"], entity_kind="APIServer", entity_name="kube-apiserver")
        long = ["요약"] + [f"줄 {i} " + "가" * 300 for i in range(30)]
        steps = {"5xx 원인 로그": lambda c: long, "무응답 Webhook 파드": lambda c: (_ for _ in ()).throw(k8s.K8sApiError("K8s API 403 GET /x: forbidden")),
                 "etcd 상태 확인": lambda c: (_ for _ in ()).throw(r.NoTarget("이벤트에 노드가 없다"))}
        table = {"#73": tuple((s, t, steps[t]) for s, t, _ in diagnosis.DIAG_STEPS["#73"])}
        with patch.dict(diagnosis.DIAG_STEPS, table):
            res = diagnosis.execute(ExecutionResult(execution_id="E", policy=p), p)
        self.assertEqual((res.status, res.result["mode"], res.result["action"]), (HealStatus.SUCCESS, "none", "diagnose"))
        t = {x["ref"]: x for x in res.result["targets"]}
        self.assertEqual([x["mode"] for x in res.result["targets"]], ["read", "failed", "no_target"])
        self.assertEqual(len(t["#73-1"]["lines"]), config.DIAG_MAX_LINES)
        self.assertEqual(t["#73-1"]["lines"][-1], f"… {31 - config.DIAG_MAX_LINES}줄 더")
        self.assertTrue(all(len(x) <= config.DIAG_LINE_CHARS for x in t["#73-1"]["lines"]))
        self.assertIn("forbidden", t["#73-2"]["after"])
        self.assertEqual(t["#73-3a"]["after"], "대상 없음 — 이벤트에 노드가 없다")
        self.assertEqual(t["#73-1"]["kind"], "Diagnosis")
        self.assertEqual(reasons.code_of(res.result["reason"]), reasons.REPORT_ONLY)
        self.assertIn("읽음 1 · 대상 없음 1 · 읽지 못함 1", res.result["reason"])

    def test_unexpected_error_does_not_stop_others(self):
        p = _diag_policy(["#45"], entity_kind="Deployment", entity_name="d", namespace="ns")
        table = {"#45": (("1a", "a", lambda c: 1 / 0), ("2", "b", lambda c: ["ok"]))}
        with patch.dict(diagnosis.DIAG_STEPS, table):
            res = diagnosis.execute(ExecutionResult(execution_id="E", policy=p), p)
        self.assertEqual([(x["mode"], x["after"]) for x in res.result["targets"]], [("failed", "읽지 못함 — ZeroDivisionError"), ("read", "ok")])

    def test_flow_verified_and_recorded(self):
        gateway.clear_store()
        p = _diag_policy(["#61"], entity_kind="ResourceQuota", entity_name="q", namespace="aae-test")
        gateway.submit(p)
        rows = []
        quota = {"metadata": {"name": "q"}, "spec": {"hard": {"pods": "10", "requests.cpu": "1"}}, "status": {"used": {"pods": "10", "requests.cpu": "500m"}}}
        with patch.object(k8s, "list_all", side_effect=_api({"/api/v1/namespaces/aae-test/resourcequotas": [quota]})), \
             patch.object(response_store, "record", side_effect=lambda res, s: rows.append((res.result["targets"], s))):
            run_policy_flow(gateway.get(p.policy_id))
        self.assertEqual(gateway.get(p.policy_id).status, PolicyStatus.VERIFIED)
        [(targets, status)] = rows
        self.assertEqual(status, "verified")
        self.assertEqual(targets[0]["after"], "네임스페이스 aae-test: 쿼터 항목 2개 · 한도에 닿은 항목 1개")
        self.assertIn("q pods: 10/10 ← 한도", targets[0]["lines"])


def _node(name, labels=None, taints=None, unschedulable=False, cond=None, alloc=None):
    return {"metadata": {"name": name, "labels": labels or {}}, "spec": {"taints": taints or [], "unschedulable": unschedulable},
            "status": {"conditions": [{"type": k, "status": v} for k, v in (cond or {"Ready": "True"}).items()],
                       "allocatable": alloc or {"cpu": "4", "memory": "8Gi"}}}


def _pod(name, ns="aae-test", node="w1", phase="Running", ready=True, labels=None, host=False, statuses=None, spec=None, owner=None):
    meta = {"name": name, "namespace": ns, "labels": labels or {}}
    if owner:
        meta["ownerReferences"] = [{"kind": owner, "name": "o"}]
    return {"metadata": meta, "spec": {"nodeName": node, "hostNetwork": host, "containers": [{"name": "app"}], **(spec or {})},
            "status": {"phase": phase, "conditions": [{"type": "Ready", "status": "True" if ready else "False"}], "containerStatuses": statuses or []}}


class TestReaders(unittest.TestCase):

    def test_kubelet_reach(self):
        nodes = [_node("w1"), _node("cp")]

        def pods(path, params):
            node = params["fieldSelector"].split(",")[0].split("=")[1]
            return [_pod(f"{node}-p", node=node)]

        def text(path):
            if "w1-p" in path:
                raise k8s.K8sApiError("K8s API 연결 실패 /api/v1/namespaces/aae-test/pods/w1-p/log?tailLines=1: The read operation timed out")
            return "line"
        with patch.object(k8s, "list_all", side_effect=_api({"/api/v1/nodes": nodes, "/api/v1/pods": pods})), patch.object(k8s, "get_text", side_effect=text):
            out = r.kubelet_reach(r.Ctx(kind="Cluster"))
        self.assertEqual(out, ["kubelet 응답 1/2 노드(API 서버 → kubelet:10250 로그 중계로 확인)", "w1: 응답 없음 — The read operation timed out",
                               "cp: 응답함"])

    def test_node_taints(self):
        n = _node("w1", taints=[{"key": "node.kubernetes.io/memory-pressure", "effect": "NoSchedule"}], cond={"Ready": "True", "MemoryPressure": "True"})
        with patch.object(workloads, "get", return_value=n):
            out = r.node_taints(r.Ctx(kind="Node", name="w1", node="w1"))
        self.assertIn("memory-pressure taint — 새 Pod 배치 차단", out[0])
        self.assertIn("조건 MemoryPressure=True", out)

    def test_cilium_ipam(self):
        pods = [_pod("a"), _pod("b"), _pod("c"), _pod("h1", host=True), _pod("h2", host=True), _pod("done", phase="Succeeded")]
        with patch.object(k8s, "_request", return_value={"spec": {"ipam": {"podCIDRs": ["10.244.1.0/24"]}}}), \
             patch.object(k8s, "list_all", side_effect=_api({"/api/v1/pods": pods})):
            out = r.cilium_ipam(r.Ctx(kind="Node", name="w1", node="w1"))
        self.assertEqual(out[0], "노드 w1: Pod CIDR 10.244.1.0/24 — 쓸 수 있는 IP 254개 중 약 3개 사용, 약 251개 남음")
        with patch.object(k8s, "_request", side_effect=k8s.K8sApiError("404", status=404)):
            with self.assertRaises(r.NoTarget):
                r.cilium_ipam(r.Ctx(kind="Node", node="w9"))

    def test_csr(self):
        client = "kubernetes.io/kube-apiserver-client-kubelet"
        csrs = [{"metadata": {"name": "a", "creationTimestamp": "2026-10-20T00:00:00Z"}, "spec": {"signerName": client, "username": "system:node:w1"}, "status": {}},
                {"metadata": {"name": "b", "creationTimestamp": "2026-10-19T00:00:00Z"}, "spec": {"signerName": client, "username": "system:node:w2"},
                 "status": {"conditions": [{"type": "Approved"}]}},
                {"metadata": {"name": "c"}, "spec": {"signerName": "other", "username": "system:node:w1"}, "status": {}}]
        with patch.object(k8s, "list_all", return_value=csrs):
            out = r.csr(r.Ctx(node="w1"), client)
        self.assertEqual(out[0], f"signer {client}: CSR 2개 · 대기 1개(노드 w1 요청)")
        self.assertEqual(out[1:], ["a 요청자 system:node:w1 · 대기 · 10-20 09:00:00", "b 요청자 system:node:w2 · Approved · 10-19 09:00:00"])

    def test_node_evictions(self):
        evs = [{"reason": "Evicted", "source": {"host": "w1"}, "involvedObject": {"kind": "Pod", "name": "x", "namespace": "ns"}, "message": "low on ephemeral-storage",
                "lastTimestamp": "2026-10-20T01:00:00Z"},
               {"reason": "Evicted", "source": {"host": "w2"}, "involvedObject": {"kind": "Pod", "name": "y", "namespace": "ns"}, "message": "other node"}]

        def route(path, params=None):
            return evs if (params or {}).get("fieldSelector") == "reason=Evicted" else []
        with patch.object(k8s, "list_all", side_effect=route):
            out = r.node_evictions(r.Ctx(kind="Node", node="w1", evidence={"evicted_pods": ["ns/x"]}))
        self.assertEqual(out[0], "노드 w1: 퇴거된 Pod 1개 — ns/x")
        self.assertEqual(out[1:], ["10-20 10:00:00 Evicted ×1 Pod/x: low on ephemeral-storage"])

    def test_pod_describe_and_status(self):
        pod = _pod("p", phase="Pending", ready=False, statuses=[
            {"name": "app", "restartCount": 2, "state": {"waiting": {"reason": "ContainerCreating"}},
             "lastState": {"terminated": {"reason": "OOMKilled", "exitCode": 137, "finishedAt": "2026-10-20T00:00:00Z"}}}],
            spec={"containers": [{"name": "app", "resources": {"limits": {"memory": "64Mi"}}}]})
        evs = [{"reason": "Pulling", "type": "Normal", "message": 'Pulling image "x"', "lastTimestamp": "2026-10-20T00:01:00Z"}]
        with patch.object(workloads, "get", return_value=pod), patch.object(k8s, "list_all", return_value=evs) as la:
            out = r.pod_describe(r.Ctx(kind="Pod", name="p", namespace="aae-test"))
            st = r.pod_status(r.Ctx(kind="Pod", name="p", namespace="aae-test"))
        self.assertEqual(out[0], "Pod aae-test/p: Pending · 노드 w1 · 재시작 2")
        self.assertIn("컨테이너 app: 대기 ContainerCreating", out)
        self.assertIn("10-20 09:01:00 Pulling ×1: Pulling image \"x\"", out)
        self.assertEqual(la.call_args_list[0].args[1], {"fieldSelector": "involvedObject.kind=Pod,involvedObject.name=p"})
        self.assertEqual(st[0], "Pod aae-test/p: 종료 기록 1개 · 코드 137 1개")
        self.assertIn("memory limit 64Mi", st[1])
        with self.assertRaises(r.NoTarget):
            r.pod_describe(r.Ctx(kind="Node", name="w1"))

    def test_pod_events_spec_names_only(self):
        pod = _pod("p", spec={"containers": [{"name": "app", "ports": [{"hostPort": 8080}]}],
                              "volumes": [{"secret": {"secretName": "db-pass"}}, {"configMap": {"name": "cfg"}}]})
        with patch.object(workloads, "get", return_value=pod), patch.object(k8s, "list_all", return_value=[]):
            out = r.pod_events_spec(r.Ctx(kind="Pod", name="p", namespace="aae-test"))
        self.assertEqual(out, ["Pod aae-test/p: hostPort app:8080/TCP · ConfigMap cfg · Secret db-pass(이름만) · PVC -"])

    def test_workload_pods_revision(self):
        sts = {"metadata": {"name": "db", "namespace": "ns"}, "spec": {"replicas": 2, "selector": {"matchLabels": {"app": "db"}}},
               "status": {"updateRevision": "r2", "currentRevision": "r1"}}
        pods = [_pod("db-0", ns="ns", labels={"controller-revision-hash": "r2"}), _pod("db-1", ns="ns", ready=False, labels={"controller-revision-hash": "r1"})]
        with patch.object(workloads, "get", return_value=sts), patch.object(k8s, "list_all", side_effect=_api({"/api/v1/namespaces/ns/pods": pods})) as la:
            out = r.workload_pods(r.Ctx(kind="StatefulSet", name="db", namespace="ns"))
        self.assertEqual(la.call_args.args[1], {"labelSelector": "app=db"})
        self.assertEqual(out[0], "StatefulSet ns/db: Pod 2개 · 준비 1 · 목표 2 · 목표 리비전 r2 · 현재 리비전 r1")
        self.assertEqual(out[2], "db-1: Running · 준비 안 됨 · 노드 w1 · 재시작 0 · 이전 리비전 r1")

    def test_controller_manager_logs(self):
        cm = _pod("kube-controller-manager-cp", ns="kube-system", node="cp", owner="Node")
        other = _pod("kube-controller-manager-fake", ns="kube-system", owner="ReplicaSet")
        logs = "I1020 ok\nE1020 sync ns/db failed\nW1020 warn other\nI1020 ns/db synced\n"
        with patch.object(k8s, "list_all", return_value=[other, cm]), patch.object(k8s, "get_text", return_value=logs):
            errs = r.controller_manager(r.Ctx())
            mine = r.controller_manager(r.Ctx(kind="StatefulSet", name="db", namespace="ns"), grep=True)
        self.assertTrue(errs[0].startswith("kube-controller-manager kube-controller-manager-cp: Running"))
        self.assertEqual(errs[1:], ["E1020 sync ns/db failed", "W1020 warn other"])
        self.assertEqual(mine[1:], ["E1020 sync ns/db failed", "I1020 ns/db synced"])
        with patch.object(k8s, "list_all", return_value=[other]):
            with self.assertRaises(r.NoTarget):
                r.controller_manager(r.Ctx())

    def test_webhooks(self):
        with patch.object(k8s, "list_all", return_value=[]):
            self.assertEqual(r.webhooks(r.Ctx()), ["webhook 0개 — API 서버 요청을 가로채는 webhook이 없다"])
        cfg = {"metadata": {"name": "v"}, "webhooks": [{"name": "w.x", "failurePolicy": "Fail", "timeoutSeconds": 5,
                                                         "clientConfig": {"service": {"namespace": "ns", "name": "svc"}}}]}
        slices = [{"endpoints": [{"conditions": {"ready": True}}, {"conditions": {"ready": False}}]}]
        routes = {"/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations": [cfg], "/apis/discovery.k8s.io": slices}
        with patch.object(k8s, "list_all", side_effect=_api(routes)):
            out = r.webhooks(r.Ctx(), endpoints=True)
        self.assertEqual(out[1], "검증 v/w.x: failurePolicy Fail · timeout 5s · Service ns/svc · 엔드포인트 2개 · 준비 1개")

    def test_ds_vs_nodes(self):
        ds = {"metadata": {"name": "agent", "namespace": "ns"}, "spec": {"selector": {"matchLabels": {"app": "agent"}},
                                                                          "template": {"spec": {"nodeSelector": {"gpu": "true"}}}}}
        nodes = [_node("w1", labels={"gpu": "true"}), _node("w2")]
        pods = [_pod("a1", ns="ns", node="w1"), _pod("a2", ns="ns", node="w2")]
        with patch.object(workloads, "get", return_value=ds), patch.object(k8s, "list_all", side_effect=_api({"/api/v1/nodes": nodes, "/api/v1/namespaces/ns/pods": pods})):
            out = r.ds_vs_nodes(r.Ctx(kind="DaemonSet", name="agent", namespace="ns"))
        self.assertIn("잘못 배치 1곳", out[0])
        self.assertEqual(out[2], "w2: 돌아야 함 아니오 · Pod 있음 ← 잘못 배치")
        nodes[0]["spec"]["taints"] = [{"key": "k", "effect": "NoSchedule"}]
        with patch.object(workloads, "get", return_value=ds), patch.object(k8s, "list_all", side_effect=_api({"/api/v1/nodes": nodes, "/api/v1/namespaces/ns/pods": pods})):
            out = r.ds_vs_nodes(r.Ctx(kind="DaemonSet", name="agent", namespace="ns"))
        self.assertEqual(out[1], "w1: 돌아야 함 아니오 · Pod 있음 (NoSchedule taint — 새 배치만 막고 떠 있는 Pod는 그대로)")

    def test_capacity(self):
        nodes = [_node("w1", alloc={"cpu": "4", "memory": "8Gi"}), _node("w2", alloc={"cpu": "2", "memory": "4Gi"})]
        pods = [_pod("a", node="w1", spec={"containers": [{"resources": {"requests": {"cpu": "1", "memory": "1Gi"}}}]}),
                _pod("b", node="w1", phase="Succeeded", spec={"containers": [{"resources": {"requests": {"cpu": "2"}}}]})]
        with patch.object(k8s, "list_all", side_effect=_api({"/api/v1/nodes": nodes, "/api/v1/pods": pods})):
            out = r.capacity(r.Ctx())
            cpu = r.capacity(r.Ctx(), cpu_only=True)
        self.assertEqual(out[0], "노드 2대 — cpu 요청 합 1000/6000m · 가장 큰 노드가 빠지면 allocatable 2000m · memory 요청 합 1024/12288Mi")
        self.assertEqual(out[1], "w1: cpu 요청 1000/4000m(25%) · memory 1024/8192Mi(12%)")
        self.assertEqual(cpu[1], "w1: cpu 요청 1000/4000m(25%)")

    def test_api_server_reads(self):
        metrics = "# HELP x\napiserver_requested_deprecated_apis{resource=\"endpoints\"} 1\napiserver_requested_deprecated_apis{resource=\"a\"} 3\nother 9\n"
        with patch.object(k8s, "get_text", return_value=metrics):
            out = r.metrics(r.Ctx(), "apiserver_requested_deprecated_apis")
            none = r.metrics(r.Ctx(), "apiserver_flowcontrol_rejected_requests_total")
        self.assertEqual(out, ["apiserver_requested_deprecated_apis 시계열 2개", 'apiserver_requested_deprecated_apis{resource="a"} 3',
                               'apiserver_requested_deprecated_apis{resource="endpoints"} 1'])
        self.assertEqual(none, ["apiserver_flowcontrol_rejected_requests_total 시계열 0개 — 기록 없음(0)"])
        with patch.object(k8s, "get_text", return_value="[+]ping ok\n[+]etcd ok\n[-]etcd-readiness failed\nreadyz check failed"):
            self.assertEqual(r.readyz(r.Ctx())[0], "readyz 실패 1개 · etcd 검사 2개")
        api = _pod("kube-apiserver-cp", ns="kube-system", owner="Node")
        logs = "I ok\nE1020 etcd timeout\nW1020 bind: address already in use\nE1020 handler error\n"
        with patch.object(k8s, "list_all", return_value=[api]), patch.object(k8s, "get_text", return_value=logs):
            self.assertEqual(r.apiserver_logs(r.Ctx())[1:], ["E1020 etcd timeout", "W1020 bind: address already in use"])
            self.assertEqual(r.apiserver_logs(r.Ctx(), errors_only=True)[1:], ["E1020 etcd timeout", "E1020 handler error"])

    def test_quotas_and_jobs(self):
        job = {"metadata": {"name": "j", "namespace": "ns"}, "spec": {"backoffLimit": 0},
               "status": {"failed": 1, "conditions": [{"type": "Failed", "status": "True", "reason": "BackoffLimitExceeded"}]}}
        with patch.object(workloads, "get", return_value=job), patch.object(k8s, "list_all", return_value=[]):
            out = r.job_describe(r.Ctx(kind="Job", name="j", namespace="ns"))
        self.assertEqual(out[0], "Job ns/j: backoffLimit 0 · activeDeadlineSeconds 없음 · completions 1 · 실행 0 · 성공 0 · 실패 1")
        self.assertEqual(out[1], "조건 Failed=True BackoffLimitExceeded")
        with self.assertRaises(r.NoTarget):
            r.quotas(r.Ctx())


class TestReadersWithoutLiveTarget(unittest.TestCase):

    STS = {"metadata": {"name": "db", "namespace": "ns", "generation": 3}, "status": {"observedGeneration": 2},
           "spec": {"serviceName": "db-h", "selector": {"matchLabels": {"app": "db"}}, "updateStrategy": {"type": "RollingUpdate"},
                    "volumeClaimTemplates": [{"metadata": {"name": "data"}}]}}

    def test_sts_pvcs_endpoints_spec(self):
        pvcs = [{"metadata": {"name": "data-db-0", "namespace": "ns"}, "spec": {"volumeName": "pv0", "resources": {"requests": {"storage": "1Gi"}}},
                 "status": {"phase": "Bound"}},
                {"metadata": {"name": "data-db-1", "namespace": "ns"}, "spec": {}, "status": {"phase": "Pending"}},
                {"metadata": {"name": "data-other-0", "namespace": "ns"}, "spec": {}, "status": {"phase": "Pending"}}]
        slices = [{"endpoints": [{"conditions": {"ready": True}}]}]
        routes = {"/api/v1/namespaces/ns/persistentvolumeclaims": pvcs, "/apis/discovery.k8s.io": slices,
                  "/api/v1/namespaces/ns/events": lambda p, q: [{"reason": "ProvisioningFailed", "message": q["fieldSelector"].rsplit("=", 1)[1]}]}
        with patch.object(workloads, "get", return_value=self.STS), patch.object(k8s, "list_all", side_effect=_api(routes)):
            out = r.pvcs(r.Ctx(kind="StatefulSet", name="db", namespace="ns"))
            eps = r.pvc_endpoints(r.Ctx(kind="StatefulSet", name="db", namespace="ns"))
            pending = r.pvcs(r.Ctx(kind="Job", name="j", namespace="ns"))
        self.assertEqual(out[0], "StatefulSet ns/db: PVC 2개")
        self.assertEqual(out[1], "PVC data-db-0: Bound · 볼륨 pv0 · StorageClass - · 요청 1Gi")
        self.assertEqual(len(out), 4)
        self.assertTrue(out[3].endswith("ProvisioningFailed ×1: data-db-1"))
        self.assertEqual(eps[1], "Service ns/db-h: 엔드포인트 1개 · 준비 1개")
        self.assertEqual(pending[0], "네임스페이스 ns: Pending PVC 2개")
        with patch.object(workloads, "get", return_value=self.STS), patch.object(k8s, "list_all", return_value=[]), \
             patch.object(k8s, "get_text", return_value="I x\n"):
            spec = r.sts_spec(r.Ctx(kind="StatefulSet", name="db", namespace="ns"))
        self.assertIn("세대 3 · 관측 2 · updateStrategy RollingUpdate · 불변 필드 serviceName db-h · volumeClaimTemplates data", spec[0])
        self.assertEqual(spec[1], "컨트롤러 로그 없음 — kube-controller-manager Pod가 보이지 않는다(정적 Pod 미러 없음)")

    def test_jobs_and_cron(self):
        job = {"metadata": {"name": "j", "namespace": "ns"}, "spec": {"selector": {"matchLabels": {"job-name": "j"}}}, "status": {}}
        pods = [_pod("j-a", ns="ns", phase="Pending", ready=False), _pod("j-b", ns="ns", phase="Succeeded", ready=False)]
        with patch.object(workloads, "get", return_value=job), patch.object(k8s, "list_all", side_effect=_api({"/api/v1/namespaces/ns/pods": pods})):
            out = r.unready_pods(r.Ctx(kind="Job", name="j", namespace="ns"))
        self.assertEqual(out[0], "Job ns/j: Pod 2개 중 준비 안 됨 1개")
        self.assertTrue(out[1].startswith("Pod ns/j-a: Pending"))
        cron = {"metadata": {"name": "c", "namespace": "ns"}, "status": {"lastScheduleTime": "2026-10-20T00:00:00Z"}}
        jobs = [{"metadata": {"name": "c-1", "ownerReferences": [{"kind": "CronJob", "name": "c"}]},
                 "status": {"startTime": "2026-10-20T00:00:00Z", "failed": 1, "conditions": [{"type": "Failed", "status": "True"}]}},
                {"metadata": {"name": "x-1", "ownerReferences": [{"kind": "CronJob", "name": "x"}]}, "status": {}}]
        with patch.object(workloads, "get", return_value=cron), patch.object(k8s, "list_all", return_value=jobs):
            out = r.cron_jobs(r.Ctx(kind="CronJob", name="c", namespace="ns"))
        self.assertEqual(out, ["CronJob ns/c: 하위 Job 1개 · 실패 1 · 마지막 스케줄 10-20 09:00:00 · 마지막 성공 -",
                               "c-1: Failed · 시작 10-20 09:00:00 · 실패 Pod 1"])

    def test_hpa_and_pv(self):
        hpa = {"spec": {"scaleTargetRef": {"kind": "Deployment", "name": "web"}, "maxReplicas": 5, "metrics": [{}]},
               "status": {"currentReplicas": 5, "conditions": [{"type": "ScalingActive", "status": "False", "reason": "FailedGetResourceMetric"}]}}
        with patch.object(workloads, "get", return_value=hpa), patch.object(k8s, "list_all", return_value=[]):
            out = r.hpa_describe(r.Ctx(kind="HorizontalPodAutoscaler", name="h", namespace="ns"))
        self.assertEqual(out[1], "조건 ScalingActive=False FailedGetResourceMetric")
        pv = {"spec": {"claimRef": {"namespace": "ns", "name": "c"}, "storageClassName": "local"}, "status": {"phase": "Failed", "reason": "Recycle"}}
        with patch.object(k8s, "_request", return_value=pv), patch.object(k8s, "list_all", return_value=[]) as la:
            out = r.pv_describe(r.Ctx(kind="PersistentVolume", name="pv0"))
        self.assertTrue(out[0].startswith("PV pv0: Failed Recycle"))
        self.assertIn("바인딩 ns/c · StorageClass local", out[0])
        self.assertEqual(la.call_args.args, ("/api/v1/events", {"fieldSelector": "involvedObject.kind=PersistentVolume,involvedObject.name=pv0"}))

    def test_daemonset_node_resources_and_ports(self):
        ds = {"metadata": {"name": "agent", "namespace": "ns"},
              "spec": {"template": {"spec": {"containers": [{"ports": [{"hostPort": 9100}]}]}}}}
        rows = [{"node": "w1", "pod": "agent-x", "shortage": False, "reason": "Pending", "resources": []},
                {"node": "w2", "pod": "agent-y", "shortage": False, "reason": "Pending", "resources": []}]
        node = {"status": {"allocatable": {"cpu": "2", "memory": "1Gi"}}}
        port = {"containers": [{"ports": [{"hostPort": 9100}]}]}
        pods = {"w1": [_pod("agent-x", node="w1", spec=port),
                       _pod("exporter", node="w1", spec={"containers": [{"ports": [{"hostPort": 9100}], "resources": {"requests": {"cpu": "500m"}}}]})],
                "w2": [_pod("agent-y", node="w2", spec=port)]}

        def list_all(path, params=None):
            sel = (params or {}).get("fieldSelector", "")
            return pods[sel.split("=")[1]] if sel else pods["w1"] + pods["w2"]
        with patch.object(workloads, "get", side_effect=lambda k, ns, n: ds if k == "DaemonSet" else node), \
             patch("src.dpe.step_policies.daemonset_nodes", return_value=(rows, 2)), patch.object(k8s, "list_all", side_effect=list_all):
            out = r.node_alloc_hostport(r.Ctx(kind="DaemonSet", name="agent", namespace="ns"))
        self.assertEqual(out, ["DaemonSet ns/agent: 준비 안 된 노드 2곳 · DaemonSet hostPort 9100",
                               "w1: cpu 요청 500/2000m · memory 0/1024Mi · hostPort 충돌 9100",
                               "w2: cpu 요청 0/2000m · memory 0/1024Mi · hostPort 충돌 없음"])

    def test_cluster_quotas_and_priority(self):
        quotas = [{"metadata": {"name": "a", "namespace": "n1"}, "spec": {"hard": {"requests.cpu": "2"}}, "status": {"used": {"requests.cpu": "1"}}},
                  {"metadata": {"name": "b", "namespace": "n2"}, "spec": {"hard": {"cpu": "8"}}, "status": {}},
                  {"metadata": {"name": "c", "namespace": "n3"}, "spec": {"hard": {"pods": "5"}}, "status": {}}]
        with patch.object(k8s, "list_all", side_effect=_api({"/api/v1/resourcequotas": quotas, "/api/v1/nodes": [_node("w1")]})):
            out = r.quotas_cluster(r.Ctx())
        self.assertEqual(out, ["CPU 쿼터 2개 · hard 합 10코어 · 클러스터 allocatable 4코어", "n2/b cpu: hard 8 · used ?", "n1/a requests.cpu: hard 2 · used 1"])
        pcs = [{"metadata": {"name": "low"}, "value": -100, "preemptionPolicy": "Never"}]
        pods = [_pod("a", spec={"priorityClassName": "low"}), _pod("b"), _pod("c", phase="Failed")]
        pods[1]["status"]["qosClass"] = "BestEffort"
        with patch.object(k8s, "list_all", side_effect=_api({"/apis/scheduling.k8s.io": pcs, "/api/v1/pods": pods})):
            out = r.priority(r.Ctx())
        self.assertEqual(out, ["PriorityClass 1개 · 실행 중 Pod의 BestEffort 1개", "low: 값 -100 · 선점 Never · 기본 아니오 · Pod 1개",
                               "PriorityClass 없음: Pod 1개"])


if __name__ == "__main__":
    unittest.main()
