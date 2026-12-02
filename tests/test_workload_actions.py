import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import copy
import unittest
from unittest.mock import patch

from src import config
from src.gateway import gateway
from src.heal import reasons, validator, workload_actions
from src.heal.flow import run_policy_flow
from src.k8s import client, workloads
from src.models import ExecutionResult, HealStatus, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel


def _policy(ptype, ns="aae-test", pod=None, params=None, pid="POL-W"):
    return PolicyCandidate(policy_id=pid, policy_type=ptype, risk_level=RiskLevel.MEDIUM, trigger_rule="RULE-TEST",
                           description="t", target_node=f"{ns}/X/x", target_pod=pod, target_namespace=ns,
                           rollback_possible=False, action_params=params or {})


def _run(policy):
    return workload_actions.execute(ExecutionResult(execution_id="EXEC-W", policy=policy), policy)


def _template(image="img:v1", memory="64Mi", hash_label=None):
    labels = {"app": "a"}
    if hash_label:
        labels["pod-template-hash"] = hash_label
    return {"metadata": {"labels": labels},
            "spec": {"containers": [{"name": "app", "image": image,
                                     "resources": {"limits": {"memory": memory}} if memory else {}}]}}


def _deploy(replicas=2, template=None, uid="dep-uid"):
    return {"metadata": {"name": "web", "uid": uid}, "spec": {"replicas": replicas, "template": template or _template()}}


def _rs(name, revision, image, uid="dep-uid"):
    return {"metadata": {"name": name, "annotations": {"deployment.kubernetes.io/revision": str(revision)},
                         "ownerReferences": [{"kind": "Deployment", "name": "web", "uid": uid, "controller": True}]},
            "spec": {"template": _template(image, hash_label=name.rsplit("-", 1)[1])}}


class _Fake:

    def __init__(self, objects):
        self.objects, self.patches = objects, []

    def get(self, kind, ns, name):
        return copy.deepcopy(self.objects.get((kind, ns, name)))

    def patch(self, kind, ns, name, body, json_patch=False):
        self.patches.append((kind, ns, name, body, json_patch))
        return {}


def _with(objects, owner=None, revisions=None):
    fake = _Fake(objects)
    ps = [patch.object(workloads, "get", side_effect=fake.get), patch.object(workloads, "patch", side_effect=fake.patch),
          patch.object(workloads, "owner_workload", return_value=owner)]
    if revisions is not None:
        ps.append(patch.object(workloads, "deployment_revisions", return_value=copy.deepcopy(revisions)))
        ps.append(patch.object(workloads, "statefulset_revisions", return_value=copy.deepcopy(revisions)))
    return fake, ps


class _Ctx:
    def __init__(self, ps):
        self.ps = ps

    def __enter__(self):
        for p in self.ps:
            p.start()

    def __exit__(self, *exc):
        for p in self.ps:
            p.stop()


@patch.object(config, "ACTION_LIVE_NAMESPACES", frozenset({"aae-test"}))
class TestExecution(unittest.TestCase):

    def test_memory_limit_dry_run_outside_scope(self):
        fake, ps = _with({("Deployment", "gpu-demo", "web"): _deploy()}, owner=("Deployment", "web", "web-1"))
        with _Ctx(ps):
            r = _run(_policy(PolicyType.MEMORY_LIMIT_RAISE, ns="gpu-demo", pod="web-1-x", params={"container": "app"}))
        self.assertEqual(fake.patches, [])
        [t] = r.result["targets"]
        self.assertEqual((t["mode"], t["applied"], t["before"], t["after"]), ("dry_run", False, "64Mi", "96Mi"))
        self.assertEqual(reasons.code_of(r.result["reason"]), reasons.DRY_RUN)
        self.assertIn("gpu-demo/Deployment/web", r.result["reason"])
        self.assertNotIn("body", t)

    def test_memory_limit_live_patches_only_that_container(self):
        fake, ps = _with({("Deployment", "aae-test", "web"): _deploy()}, owner=("Deployment", "web", "web-1"))
        with _Ctx(ps):
            r = _run(_policy(PolicyType.MEMORY_LIMIT_RAISE, pod="web-1-x", params={"container": "app"}))
        self.assertEqual(fake.patches, [("Deployment", "aae-test", "web", {"spec": {"template": {"spec": {"containers": [
            {"name": "app", "resources": {"limits": {"memory": "96Mi"}}}]}}}}, False)])
        self.assertEqual((r.status, r.result["mode"], r.result["targets"][0]["applied"]), (HealStatus.SUCCESS, "live", True))

    def test_memory_limit_without_limit_or_owner_is_skipped(self):
        for owner, deploy in ((("Deployment", "web", "web-1"), _deploy(template=_template(memory=None))), (None, _deploy())):
            fake, ps = _with({("Deployment", "aae-test", "web"): deploy}, owner=owner)
            with self.subTest(owner=owner), _Ctx(ps):
                r = _run(_policy(PolicyType.MEMORY_LIMIT_RAISE, pod="p", params={"container": "app"}))
            self.assertEqual((fake.patches, r.result["mode"]), ([], "none"))
            self.assertEqual(reasons.code_of(r.result["reason"]), reasons.NO_CANDIDATES)

    def test_replicas_only_for_deployment(self):
        fake, ps = _with({("Deployment", "aae-test", "web"): _deploy(replicas=2)}, owner=("Deployment", "web", "web-1"))
        with _Ctx(ps):
            r = _run(_policy(PolicyType.REPLICA_SCALE_OUT, pod="web-1-x"))
        self.assertEqual(fake.patches[0][3], {"spec": {"replicas": 3}})
        self.assertEqual((r.result["targets"][0]["before"], r.result["targets"][0]["after"]), (2, 3))
        fake, ps = _with({("StatefulSet", "aae-test", "db"): {"spec": {"replicas": 1}}}, owner=("StatefulSet", "db", ""))
        with _Ctx(ps):
            r = _run(_policy(PolicyType.REPLICA_SCALE_OUT, pod="db-0"))
        self.assertEqual((fake.patches, reasons.code_of(r.result["reason"])), ([], reasons.NO_CANDIDATES))

    def test_deployment_rollback_replaces_template_with_previous_revision(self):
        revs = [_rs("web-111", 1, "img:v1"), _rs("web-222", 2, "img:v2")]
        fake, ps = _with({("Deployment", "aae-test", "web"): _deploy(template=_template("img:v2"))},
                         owner=("Deployment", "web", "web-222"), revisions=revs)
        with _Ctx(ps):
            r = _run(_policy(PolicyType.WORKLOAD_ROLLBACK, pod="web-222-x", params={"via_pod": True}))
        [(kind, ns, name, body, json_patch)] = fake.patches
        self.assertTrue(json_patch)
        self.assertEqual(body[0]["op"], "replace")
        self.assertEqual(body[0]["path"], "/spec/template")
        self.assertNotIn("pod-template-hash", body[0]["value"]["metadata"]["labels"])
        self.assertEqual(body[0]["value"]["spec"]["containers"][0]["image"], "img:v1")
        t = r.result["targets"][0]
        self.assertEqual((t["before"]["revision"], t["after"]["revision"], t["after"]["images"]), ("2", "1", [["app", "img:v1"]]))
        self.assertEqual((t["before"]["containers"], t["after"]["containers"]),
                         ([["app", "img:v2", None, None]], [["app", "img:v1", None, None]]))

    def test_deployment_rollback_skips_when_not_the_new_revision_or_no_history(self):
        cases = [([_rs("web-111", 1, "a"), _rs("web-222", 2, "b")], "web-111"),
                 ([_rs("web-222", 2, "b")], "web-222")]
        for revs, pod_rs in cases:
            fake, ps = _with({("Deployment", "aae-test", "web"): _deploy()}, owner=("Deployment", "web", pod_rs), revisions=revs)
            with self.subTest(pod_rs=pod_rs, n=len(revs)), _Ctx(ps):
                r = _run(_policy(PolicyType.WORKLOAD_ROLLBACK, pod="p", params={"via_pod": True}))
            self.assertEqual((fake.patches, reasons.code_of(r.result["reason"])), ([], reasons.NO_CANDIDATES))

    @patch.object(client, "list_pods", return_value=[])
    def test_statefulset_rollback_applies_previous_controller_revision(self, _pods):
        def cr(name, rev, image):
            return {"metadata": {"name": name}, "revision": rev,
                    "data": {"spec": {"template": dict(_template(image), **{"$patch": "replace"})}}}
        revs = [cr("db-1", 1, "db:v1"), cr("db-2", 2, "db:v2"), cr("db-3", 3, "db:v3")]
        sts = {"metadata": {"name": "db", "uid": "s"}, "spec": {"template": _template("db:v2")},
               "status": {"updateRevision": "db-3", "currentRevision": "db-2"}}
        fake, ps = _with({("StatefulSet", "aae-test", "db"): sts}, revisions=revs)
        with _Ctx(ps):
            r = _run(_policy(PolicyType.WORKLOAD_ROLLBACK, params={"kind": "StatefulSet", "name": "db"}))
        [(_, _, _, body, json_patch)] = fake.patches
        self.assertFalse(json_patch)
        self.assertEqual(body, revs[1]["data"])
        self.assertEqual((r.result["targets"][0]["before"]["revision"], r.result["targets"][0]["after"]["revision"]), (3, 2))
        self.assertEqual(r.result["targets"][0]["after"]["containers"], [["app", "db:v2", None, None]])

    def test_rollout_restart_sets_restarted_at(self):
        fake, ps = _with({("Deployment", "aae-test", "web"): _deploy()})
        with _Ctx(ps):
            r = _run(_policy(PolicyType.ROLLOUT_RESTART, params={"name": "web"}))
        ann = fake.patches[0][3]["spec"]["template"]["metadata"]["annotations"]
        self.assertEqual(list(ann), ["kubectl.kubernetes.io/restartedAt"])
        self.assertEqual((r.result["targets"][0]["before"], r.result["targets"][0]["after"]),
                         ("", ann["kubectl.kubernetes.io/restartedAt"]))

    def test_hpa_max_plus_50_percent_at_least_1(self):
        for before, after in ((4, 6), (1, 2), (3, 5)):
            fake, ps = _with({("HorizontalPodAutoscaler", "aae-test", "h"): {"spec": {"maxReplicas": before}}})
            with self.subTest(before=before), _Ctx(ps):
                _run(_policy(PolicyType.HPA_MAX_RAISE, params={"name": "h"}))
            self.assertEqual(fake.patches[0][3], {"spec": {"maxReplicas": after}})
        fake, ps = _with({("HorizontalPodAutoscaler", "aae-test", "h"): {"spec": {"maxReplicas": 4}}})
        with patch.object(config, "ACTION_HPA_MAX_FACTOR", 1.0), _Ctx(ps):
            _run(_policy(PolicyType.HPA_MAX_RAISE, params={"name": "h"}))
        self.assertEqual(fake.patches[0][3], {"spec": {"maxReplicas": 5}})

    def test_quota_raises_only_exceeded_items_to_used_x_1_2(self):
        quota = {"spec": {"hard": {"pods": "10", "requests.cpu": "1", "limits.memory": "2Gi"}},
                 "status": {"used": {"pods": "12", "requests.cpu": "1100m", "limits.memory": "1Gi"}}}
        fake, ps = _with({("ResourceQuota", "aae-test", "q"): quota})
        with _Ctx(ps):
            r = _run(_policy(PolicyType.QUOTA_RAISE, params={"name": "q"}))
        self.assertEqual(fake.patches[0][3], {"spec": {"hard": {"pods": "15", "requests.cpu": "1320m"}}})
        self.assertEqual(r.result["targets"][0]["before"], {"pods": "10", "requests.cpu": "1"})

    def test_quota_not_exceeded_any_more_is_skipped(self):
        quota = {"spec": {"hard": {"pods": "10"}}, "status": {"used": {"pods": "10"}}}
        fake, ps = _with({("ResourceQuota", "aae-test", "q"): quota})
        with _Ctx(ps):
            r = _run(_policy(PolicyType.QUOTA_RAISE, params={"name": "q"}))
        self.assertEqual((fake.patches, reasons.code_of(r.result["reason"])), ([], reasons.NO_CANDIDATES))

    def test_pvc_expands_only_with_expandable_storage_class(self):
        pvc = {"spec": {"storageClassName": "gp3", "resources": {"requests": {"storage": "10Gi"}}}}
        for sc, expected in ((None, []), ({"allowVolumeExpansion": False}, []),
                             ({"allowVolumeExpansion": True}, [{"spec": {"resources": {"requests": {"storage": "15360Mi"}}}}])):
            objects = {("PersistentVolumeClaim", "aae-test", "data"): pvc}
            if sc is not None:
                objects[("StorageClass", "", "gp3")] = sc
            fake, ps = _with(objects)
            with self.subTest(sc=sc), _Ctx(ps):
                r = _run(_policy(PolicyType.PVC_EXPAND, params={"name": "data"}))
            self.assertEqual([p[3] for p in fake.patches], expected)
            if not expected:
                self.assertEqual(reasons.code_of(r.result["reason"]), reasons.NO_CANDIDATES)

    def test_missing_object_is_skipped(self):
        fake, ps = _with({})
        with _Ctx(ps):
            r = _run(_policy(PolicyType.HPA_MAX_RAISE, params={"name": "gone"}))
        self.assertEqual((r.status, reasons.code_of(r.result["reason"])), (HealStatus.SUCCESS, reasons.NO_CANDIDATES))

    def test_patch_error_fails_and_keeps_the_change(self):
        fake = _Fake({("HorizontalPodAutoscaler", "aae-test", "h"): {"spec": {"maxReplicas": 2}}})
        with patch.object(workloads, "get", side_effect=fake.get), \
             patch.object(workloads, "patch", side_effect=client.K8sApiError("K8s API 403", status=403)):
            r = _run(_policy(PolicyType.HPA_MAX_RAISE, params={"name": "h"}))
        self.assertEqual((r.status, reasons.code_of(r.error)), (HealStatus.FAILED, reasons.K8S_ERROR))
        self.assertEqual((r.result["targets"][0]["applied"], r.result["targets"][0]["after"]), (False, 3))


class TestQuantities(unittest.TestCase):

    def test_scale_quantity(self):
        self.assertEqual(workloads.scale_quantity("memory", "64Mi", 1.5), "96Mi")
        self.assertEqual(workloads.scale_quantity("requests.cpu", "1100m", 1.2), "1320m")
        self.assertEqual(workloads.scale_quantity("requests.storage", "10Gi", 1.5), "15360Mi")
        self.assertEqual(workloads.scale_quantity("pods", "12", 1.2), "15")
        self.assertEqual(workloads.scale_quantity("requests.cpu", "16.1", 1.5), "24150m")
        self.assertEqual(workloads.scale_quantity("requests.nvidia.com/gpu", "2", 1.2), "3")

    def test_same_quantity_ignores_units(self):
        self.assertTrue(workloads.same_quantity("memory", "96Mi", "100663296"))
        self.assertTrue(workloads.same_quantity("requests.cpu", "1", "1000m"))
        self.assertFalse(workloads.same_quantity("memory", "96Mi", "64Mi"))


class TestWorkloadLookups(unittest.TestCase):

    def _api(self, objects):
        def request(method, path, body=None, content_type=None):
            if path in objects:
                return copy.deepcopy(objects[path])
            raise client.K8sApiError(f"K8s API 404 {path}", status=404)
        return request

    def _pod(self, owner_kind, owner_name):
        return {"metadata": {"ownerReferences": [{"kind": owner_kind, "name": owner_name, "controller": True}]}}

    def test_owner_workload(self):
        base = "/apis/apps/v1/namespaces/ns"
        objects = {"/api/v1/namespaces/ns/pods/web-1-x": self._pod("ReplicaSet", "web-1"),
                   f"{base}/replicasets/web-1": self._pod("Deployment", "web"),
                   "/api/v1/namespaces/ns/pods/db-0": self._pod("StatefulSet", "db"),
                   "/api/v1/namespaces/ns/pods/job-x": self._pod("Job", "job")}
        with patch.object(client, "_request", side_effect=self._api(objects)):
            self.assertEqual(workloads.owner_workload("ns", "web-1-x"), ("Deployment", "web", "web-1"))
            self.assertEqual(workloads.owner_workload("ns", "db-0"), ("StatefulSet", "db", ""))
            self.assertIsNone(workloads.owner_workload("ns", "job-x"))
            self.assertIsNone(workloads.owner_workload("ns", "gone"))

    def test_deployment_revisions_sorted_and_owned(self):
        rss = [_rs("web-3", 10, "c"), _rs("web-1", 2, "a"), _rs("other-1", 5, "x", uid="other")]
        with patch.object(client, "list_all", return_value=rss) as list_all:
            revs = workloads.deployment_revisions("ns", _deploy())
        list_all.assert_called_once_with("/apis/apps/v1/namespaces/ns/replicasets")
        self.assertEqual([r["metadata"]["name"] for r in revs], ["web-1", "web-3"])

    def test_statefulset_revisions_sorted_and_owned(self):
        def cr(name, rev, uid="s"):
            return {"metadata": {"name": name, "ownerReferences": [{"uid": uid}]}, "revision": rev}
        with patch.object(client, "list_all", return_value=[cr("b", 2), cr("a", 1), cr("x", 3, uid="o")]):
            revs = workloads.statefulset_revisions("ns", {"metadata": {"uid": "s"}})
        self.assertEqual([r["metadata"]["name"] for r in revs], ["a", "b"])

    def test_patch_content_types(self):
        with patch.object(client, "_request", return_value={}) as req:
            workloads.patch("Deployment", "ns", "web", [{"op": "replace"}], json_patch=True)
            workloads.patch("HorizontalPodAutoscaler", "ns", "h", {"spec": {}})
        self.assertEqual(req.call_args_list[0].args[:2], ("PATCH", "/apis/apps/v1/namespaces/ns/deployments/web"))
        self.assertEqual(req.call_args_list[0].kwargs["content_type"], "application/json-patch+json")
        self.assertEqual(req.call_args_list[1].args[1], "/apis/autoscaling/v2/namespaces/ns/horizontalpodautoscalers/h")
        self.assertIsNone(req.call_args_list[1].kwargs["content_type"])


@patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0)
class TestVerify(unittest.TestCase):

    def _result(self, target, ptype=PolicyType.HPA_MAX_RAISE):
        return ExecutionResult(execution_id="EXEC-V", policy=_policy(ptype), status=HealStatus.SUCCESS,
                               result={"targets": [target]})

    def test_check_each_field(self):
        dep = _deploy(replicas=3, template=_template("img:v1", memory="96Mi"))
        dep["spec"]["template"]["metadata"]["annotations"] = {"kubectl.kubernetes.io/restartedAt": "T1"}
        objects = {("Deployment", "aae-test", "web"): dep,
                   ("HorizontalPodAutoscaler", "aae-test", "h"): {"spec": {"maxReplicas": 6}},
                   ("ResourceQuota", "aae-test", "q"): {"spec": {"hard": {"pods": "15", "requests.cpu": "1320m"}}},
                   ("PersistentVolumeClaim", "aae-test", "d"): {"spec": {"resources": {"requests": {"storage": "15Gi"}}}}}
        base = {"namespace": "aae-test", "mode": "live"}
        cases = [
            (dict(base, kind="Deployment", name="web", field="spec.replicas", after=3), dict(after=4)),
            (dict(base, kind="Deployment", name="web", field="containers[app].resources.limits.memory",
                  container="app", after="100663296"), dict(after="64Mi")),
            (dict(base, kind="Deployment", name="web", field="spec.template",
                  after={"containers": [["app", "img:v1", None, None]]}),
             dict(after={"containers": [["app", "img:v2", None, None]]})),
            (dict(base, kind="Deployment", name="crash", field="spec.template",
                  after={"containers": [["app", "img:v1", ["python3", "-c", "fail"], ["-v"]]]}),
             dict(after={"containers": [["app", "img:v1", None, None]]})),
            (dict(base, kind="Deployment", name="web", field="spec.template.metadata.annotations[kubectl.kubernetes.io/restartedAt]",
                  after="T1"), dict(after="T0")),
            (dict(base, kind="HorizontalPodAutoscaler", name="h", field="spec.maxReplicas", after=6), dict(after=5)),
            (dict(base, kind="ResourceQuota", name="q", field="spec.hard", after={"pods": "15", "requests.cpu": "1.32"}),
             dict(after={"pods": "16"})),
            (dict(base, kind="PersistentVolumeClaim", name="d", field="spec.resources.requests.storage", after="15360Mi"),
             dict(after="16Gi")),
        ]
        crash = _deploy(template=_template("img:v1"))
        crash["spec"]["template"]["spec"]["containers"][0].update(command=["python3", "-c", "fail"], args=["-v"])
        objects[("Deployment", "aae-test", "crash")] = crash
        fake = _Fake(objects)
        with patch.object(workloads, "get", side_effect=fake.get):
            for ok, bad in cases:
                with self.subTest(field=ok["field"]):
                    self.assertTrue(workload_actions.check(ok))
                    self.assertFalse(workload_actions.check(dict(ok, **bad)))
            self.assertFalse(workload_actions.check(dict(base, kind="Deployment", name="gone", field="spec.replicas", after=1)))

    def test_validator(self):
        target = {"namespace": "aae-test", "kind": "HorizontalPodAutoscaler", "name": "h", "field": "spec.maxReplicas", "after": 6}
        with patch.object(workload_actions, "check") as check:
            r = validator.verify(self._result(dict(target, mode="dry_run")))
            check.assert_not_called()
            self.assertEqual((r.status, r.result["verified"]), (HealStatus.VERIFIED, True))
        for ok, verified in ((True, True), (False, False)):
            with self.subTest(ok=ok), patch.object(workload_actions, "check", return_value=ok):
                r = validator.verify(self._result(dict(target, mode="live")))
            self.assertIs(r.result["verified"], verified)
        with patch.object(workload_actions, "check", side_effect=client.K8sApiError("down")):
            self.assertIsNone(validator.verify(self._result(dict(target, mode="live"))).result["verified"])


@patch.object(config, "ACTION_LIVE_NAMESPACES", frozenset({"aae-test"}))
class TestFlow(unittest.TestCase):

    def setUp(self):
        gateway.clear_store()

    def test_dry_run_quota_is_recorded_on_the_policy(self):
        quota = {"spec": {"hard": {"pods": "10"}}, "status": {"used": {"pods": "12"}}}
        policy = _policy(PolicyType.QUOTA_RAISE, ns="gpu-demo", params={"name": "q"}, pid="POL-Q1")
        policy.risk_level = RiskLevel.HIGH
        gateway.submit(policy)
        policy = gateway.approve("POL-Q1", approved_by="tester")
        fake, ps = _with({("ResourceQuota", "gpu-demo", "q"): quota})
        with _Ctx(ps):
            run_policy_flow(policy)
        stored = gateway.get("POL-Q1")
        self.assertEqual(fake.patches, [])
        self.assertEqual((stored.status, reasons.code_of(stored.status_reason)), (PolicyStatus.VERIFIED, reasons.DRY_RUN))
        t = stored.execution["targets"][0]
        self.assertEqual((t["ref"], t["before"], t["after"], t["mode"]),
                         ("gpu-demo/ResourceQuota/q", {"pods": "10"}, {"pods": "15"}, "dry_run"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
