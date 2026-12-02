import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import copy
import unittest
from unittest.mock import patch

from src import config
from src.dpe import active_anomalies as aa, event_handler, node_scaling, policy_map
from src.dpe.event_handler import build_policies, handle_event
from src.gateway import gateway
from src.heal import executor, flow, orchestrated, pod_actions, reasons, validator, workload_actions
from src.k8s import client as k8s, daemon_fit, workloads
from src.models import (
    ExecutionResult, HealStatus, NodeResource, PodInfo, PolicyCandidate, PolicyStatus, PolicyType, RiskLevel,
)


def _event(anomaly_type, evidence=None, node_id="gpu-worker-01", severity="warning", status="firing", episode="ep-1"):
    return {"anomaly_id": f"{anomaly_type}-x", "anomaly_type": anomaly_type, "severity": severity, "node_id": node_id,
            "rule_id": anomaly_type, "description": "테스트", "evidence": evidence or {}, "status": status, "episode_id": episode}


def _ent(kind, name, items, ns="aae-test"):
    return {"entity_kind": kind, "entity_name": name, "namespace": ns, "manual_items": items}


def _policy(ptype, ns="aae-test", pod=None, params=None, node="x", pid="POL-C"):
    return PolicyCandidate(policy_id=pid, policy_type=ptype, risk_level=RiskLevel.MEDIUM, trigger_rule="RULE-TEST",
                           description="t", target_node=node, target_pod=pod, target_namespace=ns,
                           rollback_possible=False, action_params=params or {})


def _pod(name, ns="aae-test", phase="Running", node="gpu-worker-02", owner=("Job", "j"), ready=True, labels=None):
    return PodInfo(name=name, namespace=ns, node_name=node, phase=phase, uid=f"uid-{name}", owner_kind=owner[0],
                   owner_name=owner[1], ready=ready, labels=labels or {})


def _only(policies):
    return [(p.policy_type, p.risk_level, p.target_node, p.action_params) for p in policies
            if p.policy_type not in (PolicyType.MONITOR_ONLY, PolicyType.DIAGNOSE, PolicyType.DELEGATE_NOTICE)]


class TestPolicies(unittest.TestCase):

    def test_item12_cordon_only_for_item12(self):
        self.assertEqual(_only(build_policies(_event("RULE-HOST-CPU-HIGH", {"manual_items": ["#12"]}))),
                         [(PolicyType.NODE_CORDON, RiskLevel.HIGH, "gpu-worker-01", {})])
        for items in (["#13"], ["#15"], []):
            with self.subTest(items=items):
                self.assertEqual(_only(build_policies(_event("RULE-HOST-CPU-HIGH", {"manual_items": items}))), [])
        with patch.dict(policy_map.ITEM_ACTIONS, {("RULE-HOST-CPU-HIGH", "#13"): policy_map.CORDON}):
            self.assertEqual(_only(build_policies(_event("RULE-HOST-CPU-HIGH", {"manual_items": ["#12", "#13"]}))), [])

    def test_state_collector_actions(self):
        cases = [
            ("RULE-K8S-DAEMONSET-MISSCHEDULED", _ent("DaemonSet", "ds", ["#49"]), PolicyType.MISSCHEDULED_POD_DELETE,
             RiskLevel.MEDIUM, "aae-test/DaemonSet/ds", {"name": "ds"}),
            ("RULE-K8S-CRONJOB-FAILING", _ent("CronJob", "c", ["#52"]), PolicyType.CRONJOB_RUN_ONCE,
             RiskLevel.MEDIUM, "aae-test/CronJob/c", {"name": "c"}),
            ("RULE-K8S-JOB-FAILED", _ent("Job", "j", ["#53"]), PolicyType.JOB_RERUN,
             RiskLevel.MEDIUM, "aae-test/Job/j", {"name": "j"}),
            ("RULE-K8S-CRONJOB-TOO-LONG", _ent("CronJob", "c", ["#56"]), PolicyType.CRONJOB_FORBID,
             RiskLevel.MEDIUM, "aae-test/CronJob/c", {"name": "c"}),
            ("RULE-K8S-QUOTA-FULL", _ent("ResourceQuota", "q", ["#68"]), PolicyType.QUOTA_RAISE,
             RiskLevel.HIGH, "aae-test/ResourceQuota/q", {"name": "q", "item": "#68"}),
            ("RULE-K8S-QUOTA-ALMOST-FULL", _ent("ResourceQuota", "q", ["#69"]), PolicyType.QUOTA_RAISE,
             RiskLevel.HIGH, "aae-test/ResourceQuota/q", {"name": "q", "item": "#69"}),
        ]
        for anomaly_type, ev, ptype, risk, target, params in cases:
            with self.subTest(anomaly_type=anomaly_type):
                [p] = [x for x in build_policies(_event(anomaly_type, ev, node_id=target))
                       if x.policy_type not in (PolicyType.DIAGNOSE, PolicyType.DELEGATE_NOTICE, PolicyType.GUIDE_NOTICE)]
                self.assertEqual((p.policy_type, p.risk_level, p.target_node, p.action_params), (ptype, risk, target, params))
                self.assertIn(ev["manual_items"][0], p.description)

    def test_alert_path_needs_object_labels(self):
        cases = [
            ("RULE-DAEMONSET-MISSCHEDULED", {"daemonset": "ds"}, PolicyType.MISSCHEDULED_POD_DELETE,
             RiskLevel.MEDIUM, "aae-test/DaemonSet/ds", {"name": "ds"}),
            ("RULE-JOB-SLOW-COMPLETION", {"job_name": "train"}, PolicyType.JOB_POD_KILL,
             RiskLevel.HIGH, "aae-test/Job/train", {"name": "train"}),
            ("RULE-CPU-THROTTLING", {"pod": "web-1", "container": "app"}, PolicyType.CPU_LIMIT_RAISE,
             RiskLevel.MEDIUM, "aae-test/Pod/web-1", {"container": "app"}),
        ]
        for anomaly_type, labels, ptype, risk, target, params in cases:
            with self.subTest(anomaly_type=anomaly_type):
                ev = {"labels": dict(labels, namespace="aae-test"), "namespace": "aae-test", "pod": labels.get("pod", "")}
                self.assertEqual(_only(build_policies(_event(anomaly_type, ev, node_id="unknown"))),
                                 [(ptype, risk, target, params)])
                bare = {"labels": {"namespace": "aae-test"}, "namespace": "aae-test", "pod": ""}
                self.assertEqual(_only(build_policies(_event(anomaly_type, bare, node_id="unknown"))), [])

    def test_cpu_limit_needs_container(self):
        ev = {"labels": {"namespace": "aae-test", "pod": "web-1"}, "namespace": "aae-test", "pod": "web-1"}
        self.assertEqual(_only(build_policies(_event("RULE-CPU-THROTTLING", ev))), [])

    def test_state_path_without_object_is_recorded(self):
        for anomaly_type in ("RULE-K8S-DAEMONSET-MISSCHEDULED", "RULE-K8S-CRONJOB-FAILING", "RULE-K8S-JOB-FAILED",
                             "RULE-K8S-CRONJOB-TOO-LONG"):
            with self.subTest(anomaly_type=anomaly_type):
                self.assertEqual(_only(build_policies(_event(anomaly_type, {"entity_kind": "Pod", "entity_name": "x"}))), [])


class _Fake:

    def __init__(self, objects):
        self.objects = objects

    def get(self, kind, ns, name):
        return copy.deepcopy(self.objects.get((kind, ns, name)))


def _plan(policy, objects, owner=None, pods=()):
    fake = _Fake(objects)
    with patch.object(workloads, "get", side_effect=fake.get), \
         patch.object(workloads, "owner_workload", return_value=owner), \
         patch.object(k8s, "list_pods", return_value=list(pods)):
        return workload_actions.plan(policy)


def _deploy(limits):
    return {"metadata": {"name": "web"},
            "spec": {"template": {"spec": {"containers": [{"name": "app", "image": "i", "resources": {"limits": limits}}]}}}}


def _cron(policy="Allow"):
    return {"metadata": {"name": "c", "uid": "cron-uid"},
            "spec": {"concurrencyPolicy": policy,
                     "jobTemplate": {"metadata": {"labels": {"aae/injected": "true"}},
                                     "spec": {"backoffLimit": 0, "template": {"spec": {"containers": [{"name": "app"}]}}}}}}


def _quota(hard, used):
    return {"metadata": {"name": "q"}, "spec": {"hard": hard}, "status": {"used": used}}


class TestPlans(unittest.TestCase):

    def test_cpu_limit_x1_5_like_memory(self):
        p = _policy(PolicyType.CPU_LIMIT_RAISE, pod="web-1", params={"container": "app"})
        change = _plan(p, {("Deployment", "aae-test", "web"): _deploy({"cpu": "100m", "memory": "64Mi"})},
                       owner=("Deployment", "web", "web-rs"))
        self.assertEqual((change["field"], change["before"], change["after"]),
                         ("containers[app].resources.limits.cpu", "100m", "150m"))
        self.assertEqual(change["body"]["spec"]["template"]["spec"]["containers"],
                         [{"name": "app", "resources": {"limits": {"cpu": "150m"}}}])
        with self.assertRaises(workload_actions.Skip):
            _plan(p, {("Deployment", "aae-test", "web"): _deploy({"memory": "64Mi"})}, owner=("Deployment", "web", "rs"))

    def test_cronjob_forbid(self):
        p = _policy(PolicyType.CRONJOB_FORBID, params={"name": "c"})
        change = _plan(p, {("CronJob", "aae-test", "c"): _cron("Allow")})
        self.assertEqual((change["field"], change["before"], change["after"], change["body"]),
                         ("spec.concurrencyPolicy", "Allow", "Forbid", {"spec": {"concurrencyPolicy": "Forbid"}}))
        with self.assertRaises(workload_actions.Skip):
            _plan(p, {("CronJob", "aae-test", "c"): _cron("Forbid")})

    def test_cronjob_run_once_is_like_kubectl_create_job_from(self):
        p = _policy(PolicyType.CRONJOB_RUN_ONCE, params={"name": "c"}, pid="POL-RUN")
        change = _plan(p, {("CronJob", "aae-test", "c"): _cron()})
        body = change["body"]
        self.assertEqual((change["op"], change["kind"], change["field"]), ("create", "Job", "created"))
        self.assertTrue(body["metadata"]["name"].startswith("c-aae-run-"))
        self.assertLessEqual(len(body["metadata"]["name"]), 63)
        self.assertEqual(body["metadata"]["ownerReferences"],
                         [{"apiVersion": "batch/v1", "kind": "CronJob", "name": "c", "uid": "cron-uid", "controller": True}])
        self.assertEqual(body["metadata"]["annotations"]["cronjob.kubernetes.io/instantiate"], "manual")
        self.assertEqual(body["metadata"]["labels"], {"aae/injected": "true"})
        self.assertEqual(body["spec"], _cron()["spec"]["jobTemplate"]["spec"])

    def test_job_rerun_drops_controller_selector_and_owner_finalizer_flag(self):
        job = {"metadata": {"name": "j", "labels": {"aae/injected": "true", "controller-uid": "u", "job-name": "j"},
                            "ownerReferences": [{"kind": "CronJob", "name": "c", "uid": "cu", "controller": True,
                                                 "blockOwnerDeletion": True}]},
               "spec": {"backoffLimit": 0, "selector": {"matchLabels": {"controller-uid": "u"}}, "manualSelector": False,
                        "template": {"metadata": {"labels": {"app": "j", "controller-uid": "u", "batch.kubernetes.io/job-name": "j",
                                                             "job-name": "j", "batch.kubernetes.io/controller-uid": "u"}},
                                     "spec": {"restartPolicy": "Never"}}},
               "status": {"failed": 1}}
        change = _plan(_policy(PolicyType.JOB_RERUN, params={"name": "j"}), {("Job", "aae-test", "j"): job})
        body = change["body"]
        self.assertNotIn("selector", body["spec"])
        self.assertNotIn("manualSelector", body["spec"])
        self.assertEqual(body["spec"]["template"]["metadata"]["labels"], {"app": "j"})
        self.assertEqual(body["metadata"]["labels"], {"aae/injected": "true"})
        self.assertEqual(body["metadata"]["ownerReferences"], [{"kind": "CronJob", "name": "c", "uid": "cu", "controller": True}])
        self.assertEqual(body["metadata"]["annotations"]["aae/rerun-of"], "j")
        self.assertNotIn("status", body)

    def test_quota_items_pick_by_definition_item(self):
        q = _quota({"requests.cpu": "10m", "requests.memory": "100Mi", "pods": "10"},
                   {"requests.cpu": "10m", "requests.memory": "95Mi", "pods": "4"})
        cases = [("#68", {"requests.cpu": "12m"}), ("#69", {"requests.cpu": "12m", "requests.memory": "114Mi"})]
        for item, after in cases:
            with self.subTest(item=item):
                change = _plan(_policy(PolicyType.QUOTA_RAISE, params={"name": "q", "item": item}), {("ResourceQuota", "aae-test", "q"): q})
                self.assertEqual(change["after"], after)
        with self.assertRaises(workload_actions.Skip):
            _plan(_policy(PolicyType.QUOTA_RAISE, params={"name": "q"}), {("ResourceQuota", "aae-test", "q"): q})

    def test_quota_below_threshold_at_approval_is_skipped(self):
        q = _quota({"requests.memory": "100Mi"}, {"requests.memory": "80Mi"})
        with self.assertRaises(workload_actions.Skip):
            _plan(_policy(PolicyType.QUOTA_RAISE, params={"name": "q", "item": "#69"}), {("ResourceQuota", "aae-test", "q"): q})


def _sts(status, generation=2):
    return {"metadata": {"name": "db", "uid": "s", "generation": generation},
            "spec": {"replicas": 2, "template": {"spec": {"containers": [{"name": "app", "image": "db:v1"}]}}},
            "status": dict({"observedGeneration": generation}, **status)}


def _revs():
    def cr(name, rev, image):
        return {"metadata": {"name": name}, "revision": rev,
                "data": {"spec": {"template": {"spec": {"containers": [{"name": "app", "image": image}]}, "$patch": "replace"}}}}
    return [cr("db-1", 1, "db:v1"), cr("db-2", 2, "registry.invalid/x:missing")]


class TestStatefulSetRollbackF1(unittest.TestCase):

    def _plan(self, pods):
        sts = _sts({"updateRevision": "db-2", "currentRevision": "db-1"})
        with patch.object(workloads, "get", side_effect=_Fake({("StatefulSet", "aae-test", "db"): sts}).get), \
             patch.object(workloads, "statefulset_revisions", return_value=_revs()), \
             patch.object(k8s, "list_pods", return_value=pods) as list_pods:
            ops, targets, extra = orchestrated._plan(_policy(PolicyType.WORKLOAD_ROLLBACK, params={"kind": "StatefulSet", "name": "db"}))
        return ops, targets, extra, list_pods

    def test_stuck_pod_is_evicted_after_the_patch(self):
        stuck = _pod("db-1", owner=("StatefulSet", "db"), phase="Pending", ready=False)
        ok = _pod("db-0", owner=("StatefulSet", "db"), ready=True)
        other = _pod("x-1", owner=("StatefulSet", "other"), phase="Pending", ready=False)
        ops, targets, extra, list_pods = self._plan([stuck, ok, other])
        self.assertEqual([(o["op"], o["ref"]) for o in ops], [("patch", "aae-test/StatefulSet/db"), ("evict", "aae-test/db-1")])
        self.assertEqual(ops[1]["uid"], "uid-db-1")
        self.assertEqual(extra["stuck_pods"], ["aae-test/db-1"])
        self.assertEqual(list_pods.call_args.kwargs["label_selector"], "controller-revision-hash=db-2")

    def test_no_stuck_pod_means_patch_only(self):
        ops, _, extra, _ = self._plan([_pod("db-0", owner=("StatefulSet", "db"))])
        self.assertEqual([o["op"] for o in ops], ["patch"])
        self.assertEqual(extra, {})

    def test_rolled_out(self):
        done = {"updateRevision": "db-1", "currentRevision": "db-1", "readyReplicas": 2, "updatedReplicas": 2}
        self.assertTrue(workload_actions.rolled_out(_sts(done)))
        for broken in ({"readyReplicas": 1}, {"currentRevision": "db-2"}, {"updatedReplicas": 1}, {"observedGeneration": 1}):
            with self.subTest(broken=broken):
                self.assertFalse(workload_actions.rolled_out(_sts(dict(done, **broken))))

    def test_check_waits_for_rollout_not_just_template(self):
        target = {"kind": "StatefulSet", "namespace": "aae-test", "name": "db", "field": "spec.template",
                  "after": {"containers": [["app", "db:v1", None, None]]}}
        half = _sts({"updateRevision": "db-1", "currentRevision": "db-1", "readyReplicas": 1, "updatedReplicas": 1})
        with patch.object(workloads, "get", return_value=half):
            self.assertFalse(workload_actions.check(target))
        full = _sts({"updateRevision": "db-1", "currentRevision": "db-1", "readyReplicas": 2, "updatedReplicas": 2})
        with patch.object(workloads, "get", return_value=full):
            self.assertTrue(workload_actions.check(target))

    def test_validator_checks_evicted_pod_and_uses_rollout_deadline(self):
        sts_target = {"kind": "StatefulSet", "namespace": "aae-test", "name": "db", "field": "spec.template", "mode": "live",
                      "after": {"containers": [["app", "db:v1", None, None]]}}
        pod_target = {"namespace": "aae-test", "pod": "db-1", "uid": "uid-db-1", "mode": "live"}
        policy = _policy(PolicyType.WORKLOAD_ROLLBACK, params={"kind": "StatefulSet", "name": "db"})
        full = _sts({"updateRevision": "db-1", "currentRevision": "db-1", "readyReplicas": 2, "updatedReplicas": 2})
        recreated = _pod("db-1", owner=("StatefulSet", "db"))
        recreated.uid = "uid-new"
        result = ExecutionResult(execution_id="E", policy=policy, status=HealStatus.SUCCESS,
                                 result={"targets": [sts_target, pod_target]})
        with patch.object(workloads, "get", return_value=full), patch.object(k8s, "list_pods", return_value=[recreated]):
            self.assertEqual(validator.verify(result).status, HealStatus.VERIFIED)
        still = _pod("db-1", owner=("StatefulSet", "db"))
        still.uid = "uid-db-1"
        result = ExecutionResult(execution_id="E", policy=policy, status=HealStatus.SUCCESS,
                                 result={"targets": [dict(sts_target), dict(pod_target)]})
        with patch.object(workloads, "get", return_value=full), patch.object(k8s, "list_pods", return_value=[still]), \
             patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0), patch.object(config, "ACTION_ROLLOUT_VERIFY_SECONDS", 0):
            self.assertFalse(validator.verify(result).result["verified"])
        half = _sts({"updateRevision": "db-1", "currentRevision": "db-1", "readyReplicas": 1, "updatedReplicas": 1})
        result = ExecutionResult(execution_id="E", policy=policy, status=HealStatus.SUCCESS,
                                 result={"targets": [dict(sts_target)]})
        with patch.object(workloads, "get", return_value=half), \
             patch.object(config, "HEAL_VERIFY_TIMEOUT_SECONDS", 0), patch.object(config, "ACTION_ROLLOUT_VERIFY_SECONDS", 0):
            r = validator.verify(result)
        self.assertFalse(r.result["verified"])
        self.assertIn("롤아웃", r.result["verify_warning"])


class TestOrchestratedCreate(unittest.TestCase):

    def test_create_op_for_job_actions(self):
        with patch.object(workloads, "get", side_effect=_Fake({("CronJob", "aae-test", "c"): _cron()}).get):
            ops, targets, _ = orchestrated._plan(_policy(PolicyType.CRONJOB_RUN_ONCE, params={"name": "c"}))
        [op] = ops
        self.assertEqual((op["op"], op["kind"], op["namespace"]), ("create", "Job", "aae-test"))
        self.assertEqual(op["body"]["metadata"]["name"], op["name"])
        self.assertNotIn("json_patch", op)
        self.assertEqual(targets[0]["ref"], f"aae-test/Job/{op['name']}")

    def test_created_job_is_checked_by_existence(self):
        target = {"kind": "Job", "namespace": "aae-test", "name": "c-aae-run-1", "field": "created", "after": {"job": "c-aae-run-1"}}
        with patch.object(workloads, "get", return_value={"metadata": {"name": "c-aae-run-1"}}):
            self.assertTrue(workload_actions.check(target))
        with patch.object(workloads, "get", return_value=None):
            self.assertFalse(workload_actions.check(target))

    def test_cpu_limit_check_reads_cpu(self):
        target = {"kind": "Deployment", "namespace": "aae-test", "name": "web", "container": "app",
                  "field": "containers[app].resources.limits.cpu", "after": "150m"}
        with patch.object(workloads, "get", return_value=_deploy({"cpu": "0.15", "memory": "64Mi"})):
            self.assertTrue(workload_actions.check(target))
        with patch.object(workloads, "get", return_value=_deploy({"cpu": "100m", "memory": "150m"})):
            self.assertFalse(workload_actions.check(target))

    def test_proxy_accepts_the_create_and_patch_ops(self):
        from src.proxy import server
        with patch.object(workloads, "get", side_effect=_Fake({("CronJob", "aae-test", "c"): _cron()}).get):
            ops, _, _ = orchestrated._plan(_policy(PolicyType.CRONJOB_RUN_ONCE, params={"name": "c"}))
            ops += orchestrated._plan(_policy(PolicyType.CRONJOB_FORBID, params={"name": "c"}))[0]
        for op in ops:
            server._validate_op(op)


def _node(name="gpu-worker-02", labels=None, taints=None):
    return {"metadata": {"name": name, "labels": labels or {"kubernetes.io/hostname": name}}, "spec": {"taints": taints or []}}


def _ds(spec=None):
    return {"metadata": {"name": "ds"}, "spec": {"template": {"spec": spec or {}}}}


class TestDaemonFit(unittest.TestCase):

    def test_untolerated_noschedule_taint_means_should_not_run(self):
        taint = [{"key": "aae-inject", "value": "misscheduled", "effect": "NoSchedule"}]
        self.assertIs(daemon_fit.should_run(_ds(), _node(taints=taint)), False)
        tol = {"tolerations": [{"key": "aae-inject", "operator": "Equal", "value": "misscheduled", "effect": "NoSchedule"}]}
        self.assertIs(daemon_fit.should_run(_ds(tol), _node(taints=taint)), True)
        self.assertIs(daemon_fit.should_run(_ds({"tolerations": [{"operator": "Exists"}]}), _node(taints=taint)), True)

    def test_keep_running_ignores_noschedule_only(self):
        nosched = [{"key": "aae-inject", "value": "misscheduled", "effect": "NoSchedule"}]
        noexec = [{"key": "aae-inject", "value": "misscheduled", "effect": "NoExecute"}]
        self.assertIs(daemon_fit.should_run(_ds(), _node(taints=nosched), keep_running=True), True)
        self.assertIs(daemon_fit.should_run(_ds(), _node(taints=noexec)), False)
        self.assertIs(daemon_fit.should_run(_ds(), _node(taints=noexec), keep_running=True), False)
        self.assertIs(daemon_fit.should_run(_ds({"nodeSelector": {"gpu": "t4"}}), _node(labels={"gpu": "a100"}), keep_running=True), False)
        self.assertIsNone(daemon_fit.should_run(_ds(), None, keep_running=True))

    def test_controller_tolerations_are_counted(self):
        for key in ("node.kubernetes.io/unschedulable", "node.kubernetes.io/memory-pressure"):
            with self.subTest(key=key):
                self.assertIs(daemon_fit.should_run(_ds(), _node(taints=[{"key": key, "effect": "NoSchedule"}])), True)
        net = [{"key": "node.kubernetes.io/network-unavailable", "effect": "NoSchedule"}]
        self.assertIs(daemon_fit.should_run(_ds(), _node(taints=net)), False)
        self.assertIs(daemon_fit.should_run(_ds({"hostNetwork": True}), _node(taints=net)), True)
        self.assertIs(daemon_fit.should_run(_ds(), _node(taints=[{"key": "k", "effect": "PreferNoSchedule"}])), True)

    def test_selector_and_affinity(self):
        self.assertIs(daemon_fit.should_run(_ds({"nodeSelector": {"gpu": "t4"}}), _node(labels={"gpu": "a100"})), False)
        self.assertIs(daemon_fit.should_run(_ds({"nodeSelector": {"gpu": "t4"}}), _node(labels={"gpu": "t4"})), True)

        def aff(*terms):
            return _ds({"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": list(terms)}}}})
        t4 = {"matchExpressions": [{"key": "gpu", "operator": "In", "values": ["t4"]}]}
        name = {"matchFields": [{"key": "metadata.name", "operator": "In", "values": ["gpu-worker-02"]}]}
        self.assertIs(daemon_fit.should_run(aff(t4), _node(labels={"gpu": "a100"})), False)
        self.assertIs(daemon_fit.should_run(aff(t4, name), _node(labels={"gpu": "a100"})), True)
        self.assertIs(daemon_fit.should_run(aff({}), _node()), False)
        odd = {"matchExpressions": [{"key": "gpu", "operator": "Weird", "values": ["t4"]}]}
        self.assertIsNone(daemon_fit.should_run(aff(odd), _node(labels={"gpu": "t4"})))
        self.assertIsNone(daemon_fit.should_run(_ds(), None))


@patch.object(config, "ACTION_LIVE_NAMESPACES", frozenset({"*"}))
class TestPodActions(unittest.TestCase):

    def _run(self, policy):
        return pod_actions.execute(ExecutionResult(execution_id="E", policy=policy), policy)

    def test_misscheduled_deletes_only_pods_that_may_not_keep_running(self):
        gpu = {"pool": "gpu"}
        nodes = [_node("w1", labels=gpu), _node("w2", labels=gpu, taints=[{"key": "aae-inject", "value": "misscheduled", "effect": "NoSchedule"}]),
                 _node("w3", labels={"pool": "cpu"}), _node("w4", labels=gpu, taints=[{"key": "aae-inject", "effect": "NoExecute"}])]
        pods = [_pod(f"ds-{n}", node=n, owner=("DaemonSet", "ds")) for n in ("w1", "w2", "w3", "w4")]
        pods += [_pod("other", node="w3", owner=("DaemonSet", "other")),
                 _pod("ds-x", node="gone-node", owner=("DaemonSet", "ds"))]
        with patch.object(workloads, "get", return_value=_ds({"nodeSelector": gpu})), patch.object(k8s, "list_all", return_value=nodes), \
             patch.object(k8s, "list_pods", return_value=pods), patch.object(k8s, "delete_pod") as delete:
            r = self._run(_policy(PolicyType.MISSCHEDULED_POD_DELETE, params={"name": "ds"}))
        self.assertEqual([c.args[0] for c in delete.call_args_list], ["ds-w3", "ds-w4"])
        self.assertEqual([t["pod"] for t in r.result["targets"]], ["ds-w3", "ds-w4"])
        self.assertEqual(r.result["undecided"], ["aae-test/ds-x@gone-node"])

    def test_misscheduled_without_wrong_pod_or_daemonset_is_no_candidates(self):
        with patch.object(workloads, "get", return_value=_ds()), patch.object(k8s, "list_all", return_value=[_node()]), \
             patch.object(k8s, "list_pods", return_value=[_pod("ds-b", owner=("DaemonSet", "ds"))]), \
             patch.object(k8s, "delete_pod") as delete:
            r = self._run(_policy(PolicyType.MISSCHEDULED_POD_DELETE, params={"name": "ds"}))
        delete.assert_not_called()
        self.assertEqual(reasons.code_of(r.result["reason"]), reasons.NO_CANDIDATES)
        with patch.object(workloads, "get", return_value=None), patch.object(k8s, "delete_pod") as delete:
            r = self._run(_policy(PolicyType.MISSCHEDULED_POD_DELETE, params={"name": "ds"}))
        delete.assert_not_called()
        self.assertIn("없음", r.result["reason"])

    def test_job_pod_kill_only_running_pods_of_that_job(self):
        pods = [_pod("j-run"), _pod("j-done", phase="Succeeded"), _pod("k-run", owner=("Job", "k"))]
        with patch.object(k8s, "list_pods", return_value=pods), patch.object(k8s, "delete_pod") as delete:
            r = self._run(_policy(PolicyType.JOB_POD_KILL, params={"name": "j"}))
        delete.assert_called_once_with("j-run", "aae-test", uid="uid-j-run", grace_period_seconds=None)
        self.assertEqual(r.status, HealStatus.SUCCESS)
        with patch.object(k8s, "list_pods", return_value=pods[1:]), patch.object(k8s, "delete_pod") as delete:
            r = self._run(_policy(PolicyType.JOB_POD_KILL, params={"name": "j"}))
        delete.assert_not_called()
        self.assertEqual(reasons.code_of(r.result["reason"]), reasons.NO_CANDIDATES)


def _cordon(pid="POL-CORDON-1", node="gpu-worker-01", episode="ep-1", status=PolicyStatus.VERIFIED):
    p = PolicyCandidate(policy_id=pid, policy_type=PolicyType.NODE_CORDON, risk_level=RiskLevel.HIGH,
                        trigger_rule="RULE-GPU-DRIVER-RECOVERY", description="c", target_node=node, episode_id=episode)
    gateway.submit(p)
    with gateway._store_lock:
        gateway._store[pid].status = status
    return p


class TestRecoveryUncordon(unittest.TestCase):

    def setUp(self):
        aa.clear(); gateway.clear_store()

    def tearDown(self):
        aa.clear(); gateway.clear_store()

    def _resolved(self, anomaly_type="RULE-GPU-DRIVER-RECOVERY", episode="ep-1", evidence=None):
        handle_event(_event(anomaly_type, evidence, severity="critical", status="firing", episode=episode))
        return handle_event(_event(anomaly_type, evidence, severity="critical", status="resolved", episode=episode))

    def test_resolved_recovery_with_executed_cordon_makes_uncordon(self):
        _cordon()
        [p] = self._resolved()
        self.assertEqual((p.policy_type, p.risk_level, p.target_node, p.episode_id),
                         (PolicyType.NODE_UNCORDON, RiskLevel.MEDIUM, "gpu-worker-01", None))
        self.assertEqual((p.evidence["recovered_episode_id"], p.evidence["cordon_policy_id"]), ("ep-1", "POL-CORDON-1"))
        self.assertIn("헬스체크", p.description)
        self.assertIsNone(flow._cancel_if_resolved(p))

    def test_no_uncordon_without_executed_cordon_of_that_episode(self):
        cases = [dict(status=PolicyStatus.AWAITING_APPROVAL), dict(status=PolicyStatus.ROLLED_BACK),
                 dict(episode="ep-other"), dict(node="gpu-worker-02")]
        for kw in cases:
            with self.subTest(**{k: str(v) for k, v in kw.items()}):
                gateway.clear_store(); aa.clear()
                _cordon(**kw)
                self.assertEqual([p.policy_type for p in self._resolved()], [])

    def test_only_types_with_uncordon_on_resolve_and_not_virtual(self):
        _cordon()
        self.assertEqual(self._resolved(anomaly_type="RULE-GPU-XID-FATAL"), [])
        gateway.clear_store(); aa.clear()
        _cordon()
        self.assertEqual(self._resolved(evidence={"virtual": True}), [])


class TestUncordonExecution(unittest.TestCase):

    def setUp(self):
        aa.clear(); gateway.clear_store()

    def tearDown(self):
        aa.clear(); gateway.clear_store()

    def _run(self, node, active=()):
        policy = _policy(PolicyType.NODE_UNCORDON, node="gpu-worker-01", pid="POL-UN")
        gateway.submit(policy)
        gateway.approve("POL-UN", approved_by="t")
        snapshot = [{"anomaly_type": t, "severity": "critical"} for t in active]
        with patch.object(k8s, "get_node", return_value=node), patch.object(k8s, "uncordon_node") as uncordon, \
             patch.object(aa, "snapshot", return_value=snapshot):
            r = executor.execute(gateway.get("POL-UN"))
        return r, uncordon

    def _node(self, unschedulable=True, state=""):
        return NodeResource(name="gpu-worker-01", cpu_allocatable="4", memory_allocatable="16Gi", gpu_allocatable=1,
                            gpu_requested=0, ready=True, unschedulable=unschedulable, scale_state=state)

    def test_uncordons_a_cordoned_in_service_node(self):
        r, uncordon = self._run(self._node())
        uncordon.assert_called_once_with("gpu-worker-01")
        self.assertEqual(r.result["mode"], "live")
        with patch.object(k8s, "get_node", return_value=self._node(unschedulable=False)):
            self.assertEqual(validator.verify(r).status, HealStatus.VERIFIED)

    def test_rechecks_before_uncordon(self):
        cases = [(self._node(state="out-of-service"), (), "스케일링"),
                 (self._node(), ("RULE-GPU-XID-FATAL",), "다시 활성"),
                 (self._node(unschedulable=False), (), "이미")]
        for node, active, word in cases:
            with self.subTest(word=word):
                gateway.clear_store()
                r, uncordon = self._run(node, active)
                uncordon.assert_not_called()
                self.assertEqual((r.status, r.result["mode"], reasons.code_of(r.result["reason"])),
                                 (HealStatus.SUCCESS, "none", reasons.NO_CANDIDATES))
                self.assertIn(word, r.result["reason"])
                self.assertEqual(validator.verify(r).status, HealStatus.VERIFIED)

    def test_non_cordon_active_anomaly_does_not_block(self):
        r, uncordon = self._run(self._node(), active=("RULE-GPU-TEMP-HIGH",))
        uncordon.assert_called_once()


class TestNodeScalingF2(unittest.TestCase):

    def test_low_util_alert_counts_as_item8(self):
        self.assertEqual(node_scaling.items_of({"source_anomaly_type": "ALERT-GPU-LOW-UTIL"}), {"#8"})
        self.assertTrue(node_scaling.relevant({"source_anomaly_type": "ALERT-GPU-LOW-UTIL"}))
        self.assertEqual(node_scaling.items_of({"source_anomaly_type": "ALERT-GPU-XID-CRITICAL"}), set())
        self.assertEqual(node_scaling.items_of({"source_anomaly_type": "ALERT-GPU-LOW-UTIL", "manual_items": ["#9"]}), {"#9"})

    def test_empty_gpu_node_low_util_makes_scale_in(self):
        label = {config.NODE_SCALE_POOL_LABEL: config.NODE_SCALE_POOL_VALUE}

        def node(name):
            return {"metadata": {"name": name, "labels": dict(label), "annotations": {}}, "spec": {},
                    "status": {"allocatable": {"nvidia.com/gpu": "1"}, "conditions": [{"type": "Ready", "status": "True"}]}}
        aa.clear(); gateway.clear_store()
        try:
            with patch.object(k8s, "list_all", return_value=[node("gpu-worker-01"), node("gpu-worker-02")]), \
                 patch.object(k8s, "list_pods", return_value=[]):
                policies = build_policies(_event("ALERT-GPU-LOW-UTIL", {"labels": {}}, node_id="gpu-worker-02", severity="info"))
        finally:
            aa.clear(); gateway.clear_store()
        self.assertEqual([(p.policy_type, p.target_node) for p in policies if p.policy_type == PolicyType.NODE_SCALE_IN],
                         [(PolicyType.NODE_SCALE_IN, "gpu-worker-02")])


if __name__ == "__main__":
    unittest.main()
