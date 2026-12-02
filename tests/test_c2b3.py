import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from unittest.mock import patch

from src.dpe import node_scaling, step_policies
from src.dpe.event_handler import build_policies
from src.heal import orchestrated, workload_actions
from src.k8s import client as k8s, workloads
from src.models import ExecutionResult, HealStatus, PolicyCandidate, PolicyType, RiskLevel


def _c(name, req=None, lim=None):
    res = {}
    if req is not None:
        res["requests"] = dict(req)
    if lim is not None:
        res["limits"] = dict(lim)
    return {"name": name, "resources": res}


def _wl(kind, name, containers, uid=None, ns="aae-test"):
    return {"kind": kind, "metadata": {"name": name, "namespace": ns, "uid": uid or f"uid-{name}"},
            "spec": {"template": {"spec": {"containers": containers}}}}


APP = _wl("Deployment", "app", [_c("app", {"cpu": "10m", "memory": "16Mi"}, {"cpu": "100m", "memory": "64Mi"}),
                               _c("side", {"cpu": "5m"}),
                               _c("only-limit", None, {"cpu": "200m"}),
                               _c("same", {"cpu": "0.1"}, {"cpu": "100m"})])
BIG = _wl("Deployment", "big", [_c("app", {"cpu": "10m", "memory": "16Mi", "ephemeral-storage": "30Gi"}, {"cpu": "100m", "memory": "64Mi"})])
SCHED = "0/3 nodes are available: 1 node(s) had untolerated taint {node-role.kubernetes.io/control-plane: }, 2 Insufficient ephemeral-storage."


def _pod(name="big-x", phase="Pending", msg=SCHED, uid=None):
    conds = [{"type": "PodScheduled", "status": "False", "message": msg}] if msg else []
    return {"metadata": {"name": name, "namespace": "aae-test", "uid": uid or f"uid-{name}"}, "status": {"phase": phase, "conditions": conds}}


class TestRequestsChanges(unittest.TestCase):

    def test_to_limits(self):
        self.assertEqual(workloads.requests_changes(APP, "to_limits"),
                         {"app": {"before": {"cpu": "10m", "memory": "16Mi"}, "after": {"cpu": "100m", "memory": "64Mi"}}})

    def test_lower_only_named_resources_and_only_if_smaller(self):
        self.assertEqual(workloads.requests_changes(BIG, "lower", ["ephemeral-storage"], 0.75),
                         {"app": {"before": {"ephemeral-storage": "30Gi"}, "after": {"ephemeral-storage": "23040Mi"}}})
        tiny = _wl("Deployment", "t", [_c("a", {"cpu": "1m", "memory": "1Mi"})])
        self.assertEqual(workloads.requests_changes(tiny, "lower", ["cpu", "memory"], 0.75), {})
        self.assertEqual(workloads.requests_changes(APP, "lower", ["ephemeral-storage"], 0.75), {})


class TestInsufficient(unittest.TestCase):

    def test_parse_and_lowerable(self):
        self.assertEqual(step_policies.insufficient(SCHED + " 1 Insufficient nvidia.com/gpu."), ["ephemeral-storage", "nvidia.com/gpu"])
        self.assertEqual(step_policies.pod_insufficient(_pod(msg="0/2 nodes are available: 2 Insufficient cpu, 2 Insufficient memory.")),
                         ["cpu", "memory"])
        self.assertEqual(step_policies.pod_insufficient(_pod(msg="0/2 nodes are available: 2 Insufficient nvidia.com/gpu.")), [])
        self.assertEqual(step_policies.pod_insufficient(_pod(msg="0/3 nodes are available: 3 node(s) didn't match Pod's node affinity.")), [])
        self.assertEqual(step_policies.pod_insufficient(_pod(phase="Running")), [])
        self.assertEqual(step_policies.pod_insufficient(None), [])


def _event(rule, items, node_id, **ev):
    return {"anomaly_id": f"{rule}-x", "anomaly_type": rule, "severity": "warning", "node_id": node_id, "rule_id": rule,
            "description": "테스트", "evidence": {"manual_items": list(items), **ev}, "status": "firing", "episode_id": "ep-1"}


def _only(policies):
    return [p for p in policies if p.policy_type == PolicyType.REQUESTS_ADJUST]


def _build(event, objs, owners=None, list_all=None):
    owners = owners or {}
    with patch.object(workloads, "get", side_effect=lambda kind, ns, name: objs.get((kind, name))), \
         patch.object(workloads, "owner_workload", side_effect=lambda ns, name: owners.get(name)), \
         patch.object(k8s, "list_all", side_effect=list_all or (lambda *a, **k: [])), \
         patch.object(k8s, "list_pods", return_value=[]), \
         patch.object(node_scaling, "for_event", return_value=[]):
        return build_policies(event)


class TestEvictedToLimits(unittest.TestCase):

    def _ev(self, pods):
        return _event("RULE-K8S-POD-EVICTED", ["#37"], "gpu-worker-01", entity_kind="Node", entity_name="gpu-worker-01", evicted_pods=pods)

    def test_policy(self):
        objs = {("Deployment", "app"): APP, ("StatefulSet", "db"): _wl("StatefulSet", "db", [_c("db", {"memory": "100Mi"}, {"memory": "200Mi"})])}
        owners = {"app-1": ("Deployment", "app", "app-rs"), "app-2": ("Deployment", "app", "app-rs"), "db-0": ("StatefulSet", "db", ""),
                  "ds-x": None}
        [p] = _only(_build(self._ev(["aae-test/app-1", "aae-test/app-2", "aae-test/db-0", "aae-test/ds-x"]), objs, owners))
        self.assertEqual((p.risk_level, p.target_node, p.target_namespace, p.rollback_possible), (RiskLevel.MEDIUM, "gpu-worker-01", "", False))
        self.assertEqual((p.action_params["item"], p.action_params["step"], p.action_params["mode"]), ("#37", "2", "to_limits"))
        self.assertEqual([(t["kind"], t["name"], t["uid"]) for t in p.action_params["targets"]],
                         [("Deployment", "app", "uid-app"), ("StatefulSet", "db", "uid-db")])
        self.assertEqual(p.action_params["targets"][1]["containers"], {"db": {"before": {"memory": "100Mi"}, "after": {"memory": "200Mi"}}})
        self.assertIn("aae-test/Deployment/app app cpu 10m→100m", p.description)
        self.assertNotIn("recheck", p.action_params)

    def test_none_without_pods_owner_or_change(self):
        self.assertEqual(_only(_build(self._ev([]), {})), [])
        self.assertEqual(_only(_build(self._ev(["aae-test/bare"]), {}, {"bare": None})), [])
        flat = {("Deployment", "f"): _wl("Deployment", "f", [_c("f", {"cpu": "100m"}, {"cpu": "100m"})])}
        self.assertEqual(_only(_build(self._ev(["aae-test/f-1"]), flat, {"f-1": ("Deployment", "f", "")})), [])


class TestPendingLower(unittest.TestCase):

    def _ev(self, phase="Pending", pod="big-x"):
        return _event("RULE-K8S-POD-NOT-HEALTHY", ["#40"], f"aae-test/Pod/{pod}", entity_kind="Pod", entity_name=pod,
                      namespace="aae-test", pod=pod, phase=phase)

    def test_policy(self):
        objs = {("Pod", "big-x"): _pod(), ("Deployment", "big"): BIG}
        [p] = _only(_build(self._ev(), objs, {"big-x": ("Deployment", "big", "big-rs")}))
        self.assertEqual((p.risk_level, p.target_node), (RiskLevel.MEDIUM, "aae-test/Deployment/big"))
        params = p.action_params
        self.assertEqual((params["item"], params["step"], params["mode"], params["factor"], params["resources"], params["recheck"]),
                         ("#40", "3a", "lower", 0.75, ["ephemeral-storage"], "insufficient_pod"))
        self.assertEqual(params["pod"], {"namespace": "aae-test", "name": "big-x", "uid": "uid-big-x"})
        self.assertEqual(params["targets"][0]["containers"], {"app": {"before": {"ephemeral-storage": "30Gi"}, "after": {"ephemeral-storage": "23040Mi"}}})

    def test_none_when_not_insufficient_or_not_pending_or_no_owner(self):
        owners = {"big-x": ("Deployment", "big", "big-rs")}
        cases = [({("Pod", "big-x"): _pod(msg="0/3 nodes are available: 3 node(s) didn't match Pod's node affinity."), ("Deployment", "big"): BIG}, owners, "Pending"),
                 ({("Pod", "big-x"): _pod(msg="2 Insufficient nvidia.com/gpu."), ("Deployment", "big"): BIG}, owners, "Pending"),
                 ({("Pod", "big-x"): _pod(), ("Deployment", "big"): BIG}, {}, "Pending"),
                 ({("Pod", "big-x"): _pod(), ("Deployment", "big"): BIG}, owners, "Failed")]
        for objs, own, phase in cases:
            with self.subTest(phase=phase, owners=bool(own)):
                self.assertEqual(_only(_build(self._ev(phase), objs, own)), [])


def _dspod(node, msg=None, ready=False):
    meta = {"name": f"ds-{node}", "ownerReferences": [{"kind": "DaemonSet", "name": "ds", "controller": True}]}
    spec = {"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
        {"matchFields": [{"key": "metadata.name", "operator": "In", "values": [node]}]}]}}}}
    conds = [{"type": "Ready", "status": "True" if ready else "False"}]
    if msg:
        conds.append({"type": "PodScheduled", "status": "False", "message": msg})
    else:
        spec = {"nodeName": node}
    return {"metadata": meta, "spec": spec, "status": {"phase": "Pending" if msg else "Running", "conditions": conds}}


DS = _wl("DaemonSet", "ds", [_c("agent", {"cpu": "10m", "ephemeral-storage": "30Gi"})])
NODES = [{"metadata": {"name": n, "labels": {}}, "spec": {}} for n in ("w1", "w2")]
SHORT = "0/3 nodes are available: 1 Insufficient ephemeral-storage."


def _ds_list(pods):
    return lambda path, params=None: list(NODES) if path == "/api/v1/nodes" else list(pods)


class TestDaemonSetLower(unittest.TestCase):

    def _ev(self):
        return _event("RULE-K8S-ROLLOUT-STUCK", ["#51"], "aae-test/DaemonSet/ds", entity_kind="DaemonSet", entity_name="ds", namespace="aae-test")

    def test_policy_all_nodes_short(self):
        pols = _build(self._ev(), {("DaemonSet", "ds"): DS}, list_all=_ds_list([_dspod("w1", SHORT), _dspod("w2", SHORT)]))
        [p] = _only(pols)
        self.assertEqual((p.target_node, p.action_params["step"], p.action_params["resources"], p.action_params["recheck"],
                          p.action_params["daemonset"]), ("aae-test/DaemonSet/ds", "3a", ["ephemeral-storage"], "daemonset_shortage", "aae-test/ds"))
        self.assertEqual(p.action_params["targets"][0]["containers"]["agent"]["after"], {"ephemeral-storage": "23040Mi"})
        self.assertEqual([x for x in pols if x.policy_type == PolicyType.NODE_CORDON], [])

    def test_none_without_shortage(self):
        pods = [_dspod("w1", ready=True), _dspod("w2", "0/3 nodes are available: 1 node(s) didn't have free ports for the requested pod ports.")]
        with patch.object(k8s, "get_node", return_value=None):
            self.assertEqual(_only(_build(self._ev(), {("DaemonSet", "ds"): DS}, list_all=_ds_list(pods))), [])


def _policy(params, target="aae-test/Deployment/big"):
    return PolicyCandidate(policy_id="POL-R", policy_type=PolicyType.REQUESTS_ADJUST, risk_level=RiskLevel.MEDIUM, trigger_rule="t",
                           description="t", target_node=target, target_namespace="", rollback_possible=False, action_params=params)


TARGETS = [{"kind": "Deployment", "namespace": "aae-test", "name": "app", "uid": "uid-app",
            "containers": {"app": {"before": {"cpu": "10m", "memory": "16Mi"}, "after": {"cpu": "100m", "memory": "64Mi"}}}},
           {"kind": "StatefulSet", "namespace": "aae-test", "name": "gone", "uid": "uid-gone",
            "containers": {"db": {"before": {"memory": "1Mi"}, "after": {"memory": "2Mi"}}}}]


class TestExecute(unittest.TestCase):

    def _get(self, objs):
        return lambda kind, ns, name: objs.get((kind, name))

    def test_plan_rechecks_values(self):
        edited = _wl("Deployment", "app", [_c("app", {"cpu": "10m", "memory": "20Mi"}, {"cpu": "100m", "memory": "64Mi"})])
        objs = {("Deployment", "app"): edited, ("StatefulSet", "gone"): _wl("StatefulSet", "gone", [_c("db", {"memory": "1Mi"})], uid="uid-new")}
        with patch.object(workloads, "get", side_effect=self._get(objs)):
            ops, targets, _ = orchestrated._plan(_policy({"mode": "to_limits", "targets": TARGETS}))
        self.assertEqual([(o["op"], o["ref"], o["body"], o["json_patch"]) for o in ops], [
            ("patch", "aae-test/Deployment/app", {"spec": {"template": {"spec": {"containers": [{"name": "app", "resources": {"requests": {"cpu": "100m"}}}]}}}}, False)])
        self.assertEqual((targets[0]["field"], targets[0]["before"], targets[0]["after"]), ("requests", {"app": {"cpu": "10m"}}, {"app": {"cpu": "100m"}}))

    def test_recheck_reason_is_no_candidates(self):
        policy = _policy({"mode": "lower", "recheck": "insufficient_pod", "pod": {"namespace": "aae-test", "name": "big-x", "uid": "uid-big-x"},
                          "resources": ["ephemeral-storage"], "targets": TARGETS})
        with patch.object(workloads, "get", side_effect=self._get({("Pod", "big-x"): _pod(phase="Running", msg=None)})):
            r = orchestrated.request(ExecutionResult(execution_id="E", policy=policy), policy)
        self.assertEqual((r.status, r.result["mode"]), (HealStatus.SUCCESS, "none"))
        self.assertIn("이제 배치됐거나", r.result["reason"])

    def test_check_requests(self):
        t = {"kind": "Deployment", "namespace": "aae-test", "name": "app", "field": "requests", "after": {"app": {"cpu": "100m"}}}
        for req, ok in (({"cpu": "0.1"}, True), ({"cpu": "10m"}, False)):
            with self.subTest(req=req):
                with patch.object(workloads, "get", return_value=_wl("Deployment", "app", [_c("app", req)])):
                    self.assertEqual(workload_actions.check(t), ok)

    def test_registered(self):
        self.assertIn(PolicyType.REQUESTS_ADJUST, orchestrated.TYPES)
        self.assertIn(PolicyType.REQUESTS_ADJUST, workload_actions.TYPES)


class TestRecheck(unittest.TestCase):

    def test_insufficient_pod(self):
        p = _policy({"recheck": "insufficient_pod", "resources": ["ephemeral-storage"], "pod": {"namespace": "aae-test", "name": "big-x", "uid": "uid-big-x"}})
        for pod, want in ((None, "없다"), (_pod(uid="uid-other"), "없다"), (_pod(phase="Running", msg=None), "이제 배치됐거나"),
                          (_pod(msg="2 Insufficient cpu."), "이제 배치됐거나"), (_pod(), "")):
            with self.subTest(want=want):
                with patch.object(workloads, "get", return_value=pod):
                    got = step_policies.recheck(p)
                self.assertTrue(got == "" if want == "" else want in got, got)

    def test_daemonset_shortage(self):
        p = _policy({"recheck": "daemonset_shortage", "resources": ["ephemeral-storage"], "daemonset": "aae-test/ds"})
        for pods, want in (([_dspod("w1", SHORT), _dspod("w2", ready=True)], ""), ([_dspod("w1", ready=True), _dspod("w2", ready=True)], "이제 없다"),
                           ([_dspod("w1", "1 Insufficient cpu."), _dspod("w2", ready=True)], "이제 없다")):
            with self.subTest(want=want):
                with patch.object(workloads, "get", return_value=DS), patch.object(k8s, "list_all", side_effect=_ds_list(pods)):
                    got = step_policies.recheck(p)
                self.assertTrue(got == "" if want == "" else want in got, got)


if __name__ == "__main__":
    unittest.main()
