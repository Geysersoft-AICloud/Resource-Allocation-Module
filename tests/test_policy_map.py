import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import unittest
from unittest.mock import patch

from src.dpe import policy_map
from src.dpe.event_handler import build_policies
from src.models import PolicyType, RiskLevel

_KNOWN_TYPES = [
    "RULE-GPU-TEMP-HIGH", "RULE-GPU-MEM-LEAK", "RULE-GPU-STALL", "RULE-POD-OOM",
    "RULE-GPU-METRIC-BLACKOUT", "RULE-PIPE-INTEGRITY",
    "ALERT-GPU-XID-CRITICAL", "ALERT-GPU-XID-WARNING", "ALERT-GPU-PCIE-REPLAY",
    "ALERT-GPU-POWER-SENSOR", "ALERT-GPU-LOW-UTIL", "ALERT-GPU-VRAM-OOM-RISK",
    "ALERT-GPU-MEMCOPY-HIGH",
    "RULE-GPU-VRAM-OOM-RISK", "RULE-GPU-THROTTLE", "RULE-GPU-PCIE-REPLAY", "RULE-GPU-POWER-SENSOR",
    "RULE-GPU-XID-FATAL", "RULE-GPU-XID-WARNING", "RULE-GPU-ROW-REMAP",
    "ALERT-SYNTHETIC-GPU-VRAM-OOM-RISK", "ALERT-SYNTHETIC-GPU-MEMCOPY-HIGH",
]
_CLASSIFIED_TYPES = [
    "RULE-POD-CRASHLOOP", "RULE-POD-NOT-HEALTHY", "RULE-POD-EVICTED",
    "RULE-NODE-NOT-READY", "RULE-NODE-PRESSURE", "RULE-KUBELET-DOWN",
    "RULE-JOB-FAILED", "RULE-JOB-NOT-STARTING", "RULE-JOB-SLOW-COMPLETION",
    "RULE-ROLLOUT-STUCK", "RULE-REPLICAS-MISMATCH", "RULE-GENERATION-MISMATCH",
    "RULE-DAEMONSET-MISSCHEDULED", "RULE-PV-ERROR", "RULE-PVC-PENDING",
    "RULE-VOLUME-FULL", "RULE-QUOTA-EXCEEDED", "RULE-QUOTA-FULL",
    "RULE-HPA-SCALE-INABILITY", "RULE-K8S-API-ABSENT", "RULE-K8S-API-ERRORS",
    "RULE-K8S-API-LATENCY", "RULE-HOST-CPU-HIGH", "RULE-HOST-OOM",
    "RULE-HOST-DISK-FULL", "RULE-NET-ERRORS", "RULE-NET-BOND-DEGRADED",
    "RULE-HW-EVENT", "RULE-COLLECTOR-DOWN",
]
_KNOWN_TYPES += _CLASSIFIED_TYPES
_D11_TYPES = ["RULE-HOST-UNDERUTILIZED", "RULE-HOST-DISK-IO", "RULE-KUBELET-CERT-RENEWAL", "RULE-KUBELET-PLEG-SLOW",
              "RULE-CPU-THROTTLING"]
_KNOWN_TYPES += _D11_TYPES + ["RULE-GPU-DRIVER-RECOVERY"]
_STATE_TYPES = [
    "RULE-K8S-NODE-NOTREADY", "RULE-K8S-NODE-READY-FLAPPING", "RULE-K8S-KUBELET-DOWN",
    "RULE-K8S-NODE-NETWORK-UNAVAILABLE", "RULE-K8S-NODE-MEMORY-PRESSURE", "RULE-K8S-NODE-DISK-PRESSURE",
    "RULE-K8S-NODE-POD-CAPACITY", "RULE-K8S-POD-NOT-HEALTHY", "RULE-K8S-STATEFULSET-DOWN",
    "RULE-K8S-REPLICAS-MISMATCH", "RULE-K8S-GENERATION-MISMATCH", "RULE-K8S-DAEMONSET-MISSCHEDULED",
    "RULE-K8S-ROLLOUT-STUCK", "RULE-K8S-CRONJOB-FAILING", "RULE-K8S-JOB-FAILED", "RULE-K8S-JOB-NOT-STARTING",
    "RULE-K8S-PV-ERROR", "RULE-K8S-PVC-PENDING", "RULE-K8S-QUOTA-EXCEEDED", "RULE-K8S-QUOTA-FULL",
    "RULE-K8S-QUOTA-ALMOST-FULL", "RULE-K8S-QUOTA-OVERCOMMIT", "RULE-K8S-OVERCOMMIT",
    "RULE-K8S-HPA-SCALE-INABILITY", "RULE-K8S-HPA-METRICS-UNAVAILABLE", "RULE-K8S-API-CLIENT-ERRORS",
    "RULE-K8S-POD-OOM", "RULE-K8S-POD-CRASHLOOP", "RULE-K8S-POD-EVICTED",
]
_STATE_TYPES += ["RULE-K8S-POD-START-SLOW", "RULE-K8S-CRONJOB-TOO-LONG"]
_KNOWN_TYPES += _STATE_TYPES
_CORDON_TYPES = ["RULE-GPU-XID-FATAL", "RULE-NODE-NOT-READY", "RULE-K8S-NODE-NOTREADY", "RULE-K8S-NODE-READY-FLAPPING",
                 "RULE-GPU-DRIVER-RECOVERY"]
_POD_ACTION_TYPES = {
    "RULE-K8S-POD-NOT-HEALTHY": policy_map.FORCE_DELETE_POD,
    "RULE-K8S-NODE-POD-CAPACITY": policy_map.CLEANUP_SUCCEEDED,
    "RULE-GPU-POWER-SENSOR": policy_map.RESTART_DCGM_EXPORTER,
    "RULE-K8S-NODE-NETWORK-UNAVAILABLE": policy_map.RESTART_CNI_AGENT,
}
_WORKLOAD_ACTION_TYPES = {
    "RULE-K8S-POD-OOM": policy_map.RAISE_MEMORY_LIMIT,
    "RULE-GPU-VRAM-OOM-RISK": policy_map.SCALE_OUT_REPLICAS,
    "RULE-K8S-POD-CRASHLOOP": policy_map.ROLLBACK_WORKLOAD,
    "RULE-K8S-ROLLOUT-STUCK": policy_map.ROLLBACK_WORKLOAD,
    "RULE-K8S-GENERATION-MISMATCH": policy_map.RESTART_OR_ROLLBACK,
    "RULE-K8S-HPA-SCALE-INABILITY": policy_map.RAISE_HPA_MAX,
    "RULE-HPA-SCALE-INABILITY": policy_map.RAISE_HPA_MAX,
    "RULE-K8S-QUOTA-EXCEEDED": policy_map.RAISE_QUOTA,
    "RULE-QUOTA-EXCEEDED": policy_map.RAISE_QUOTA,
    "RULE-VOLUME-FULL": policy_map.EXPAND_PVC,
}
_NODE_ACTION_TYPES = {
    "RULE-GPU-XID-FATAL": policy_map.CORDON_AND_DRAIN,
    "ALERT-GPU-LOW-UTIL": policy_map.EVICT_IDLE_POD,
}
_C2A_ACTION_TYPES = {
    "RULE-K8S-DAEMONSET-MISSCHEDULED": policy_map.DELETE_MISSCHEDULED,
    "RULE-DAEMONSET-MISSCHEDULED": policy_map.DELETE_MISSCHEDULED,
    "RULE-K8S-CRONJOB-FAILING": policy_map.CRONJOB_RUN_ONCE,
    "RULE-K8S-JOB-FAILED": policy_map.RERUN_JOB,
    "RULE-JOB-SLOW-COMPLETION": policy_map.KILL_DEADLOCK_JOB,
    "RULE-K8S-CRONJOB-TOO-LONG": policy_map.FORBID_CRONJOB_OVERLAP,
    "RULE-K8S-QUOTA-FULL": policy_map.RAISE_QUOTA,
    "RULE-K8S-QUOTA-ALMOST-FULL": policy_map.RAISE_QUOTA,
    "RULE-CPU-THROTTLING": policy_map.RAISE_CPU_LIMIT,
}
_ACTION_TYPES = {**_POD_ACTION_TYPES, **_WORKLOAD_ACTION_TYPES, **_NODE_ACTION_TYPES, **_C2A_ACTION_TYPES}


def _event(anomaly_type, severity="critical", evidence=None):
    return {
        "anomaly_id": "X-abc12345",
        "anomaly_type": anomaly_type,
        "severity": severity,
        "node_id": "gpu-worker-01",
        "rule_id": anomaly_type,
        "description": "테스트",
        "evidence": evidence or {},
    }


class TestHandlingTable(unittest.TestCase):

    def test_all_known_types_are_listed(self):
        self.assertEqual(sorted(policy_map.HANDLING_TABLE), sorted(_KNOWN_TYPES))

    def test_values_are_valid(self):
        actions = {policy_map.CORDON, policy_map.POD_RESTART, policy_map.MONITOR} | set(_ACTION_TYPES.values())
        for anomaly_type, handling in policy_map.HANDLING_TABLE.items():
            with self.subTest(anomaly_type=anomaly_type):
                self.assertIn(handling.action, actions)
                self.assertTrue(1 <= handling.priority <= 10)
                self.assertTrue(handling.grade)
                self.assertTrue(handling.scope)

    def test_unlisted_type_falls_back_to_default(self):
        for anomaly_type in ("ALERT-FIRING", "UNKNOWN", "SOMETHING-NEW"):
            with self.subTest(anomaly_type=anomaly_type):
                self.assertIs(policy_map.lookup(anomaly_type, "critical"), policy_map.DEFAULT)

    def test_only_low_util_pipeline_and_synthetic_do_not_hold_polling(self):
        not_holding = sorted(t for t, h in policy_map.HANDLING_TABLE.items() if not h.holds_polling)
        self.assertEqual(not_holding, sorted(["ALERT-GPU-LOW-UTIL", "ALERT-SYNTHETIC-GPU-MEMCOPY-HIGH",
                                              "ALERT-SYNTHETIC-GPU-VRAM-OOM-RISK", "RULE-PIPE-INTEGRITY"] + _STATE_TYPES))

    def test_classified_types_behave_like_default(self):
        d = policy_map.DEFAULT
        for t in [t for t in _CLASSIFIED_TYPES if t not in _CORDON_TYPES and t not in _ACTION_TYPES]:
            h = policy_map.lookup(t, "critical")
            self.assertEqual((h.action, h.priority, h.holds_polling), (d.action, d.priority, d.holds_polling), t)

    def test_observability_types_are_monitor_only_for_now(self):
        for t in ("RULE-GPU-METRIC-BLACKOUT", "RULE-PIPE-INTEGRITY"):
            self.assertEqual(policy_map.HANDLING_TABLE[t].action, policy_map.MONITOR)
        self.assertTrue(policy_map.HANDLING_TABLE["RULE-GPU-METRIC-BLACKOUT"].holds_polling)
        self.assertTrue(policy_map.DEFAULT.holds_polling)

    def test_required_severity_mismatch_falls_back_to_default(self):
        entry = policy_map.Handling("P1", "노드", policy_map.CORDON, 1, required_severity="critical")
        with patch.dict(policy_map.HANDLING_TABLE, {"TEST-SEVERITY": entry}):
            self.assertEqual(policy_map.lookup("TEST-SEVERITY", "CRITICAL").action, policy_map.CORDON)
            self.assertIs(policy_map.lookup("TEST-SEVERITY", "warning"), policy_map.DEFAULT)


class TestConfirmedActionsPinned(unittest.TestCase):

    def _summary(self, event):
        return [(p.policy_type, p.risk_level, p.priority) for p in build_policies(event)
                if p.policy_type not in (PolicyType.DIAGNOSE, PolicyType.DELEGATE_NOTICE, PolicyType.GUIDE_NOTICE)]

    def test_only_document_cordon_types_cordon(self):
        self.assertEqual(sorted(t for t, h in policy_map.HANDLING_TABLE.items()
                                if h.action in (policy_map.CORDON, policy_map.CORDON_AND_DRAIN)),
                         sorted(_CORDON_TYPES))
        for anomaly_type in _CORDON_TYPES:
            for severity in ("critical", "warning"):
                with self.subTest(anomaly_type=anomaly_type, severity=severity):
                    drain = [(PolicyType.NODE_DRAIN, RiskLevel.HIGH, 1)] if anomaly_type in _NODE_ACTION_TYPES else []
                    self.assertEqual(self._summary(_event(anomaly_type, severity=severity)), [
                        (PolicyType.NODE_CORDON, RiskLevel.HIGH, 1),
                        (PolicyType.MONITOR_ONLY, RiskLevel.LOW, 1),
                    ] + drain)

    def test_cordon_description_names_the_anomaly_type(self):
        for p in build_policies(_event("RULE-NODE-NOT-READY")):
            self.assertIn("RULE-NODE-NOT-READY", p.description)
            self.assertNotIn("과열", p.description)

    def test_former_cordon_and_restart_types_are_monitor(self):
        pod = {"pod": "wl-abc", "namespace": "gpu-demo"}
        for anomaly_type in ("RULE-GPU-TEMP-HIGH", "RULE-GPU-MEM-LEAK", "RULE-GPU-STALL", "RULE-POD-OOM"):
            with self.subTest(anomaly_type=anomaly_type):
                self.assertEqual(self._summary(_event(anomaly_type, evidence=pod)), [
                    (PolicyType.MONITOR_ONLY, RiskLevel.LOW, 5),
                ])

    def test_restart_path_still_works_for_a_restart_entry(self):
        entry = policy_map.Handling("P1", "Pod", policy_map.POD_RESTART, 3)
        with patch.dict(policy_map.HANDLING_TABLE, {"TEST-POD-RESTART": entry}):
            self.assertEqual(self._summary(_event("TEST-POD-RESTART", evidence={"pod": "wl-abc", "namespace": "ns"})),
                             [(PolicyType.POD_RESTART, RiskLevel.MEDIUM, 3)])
            self.assertEqual(self._summary(_event("TEST-POD-RESTART")), [(PolicyType.MONITOR_ONLY, RiskLevel.LOW, 2)])

    def test_pod_action_types(self):
        self.assertEqual({t: h.action for t, h in policy_map.HANDLING_TABLE.items()
                          if h.action not in (policy_map.MONITOR, policy_map.CORDON)}, _ACTION_TYPES)
        failed = {"pod": "a", "namespace": "aae-test", "phase": "Failed"}
        cases = [
            ("RULE-K8S-POD-NOT-HEALTHY", failed, PolicyType.POD_FORCE_DELETE),
            ("RULE-K8S-POD-NOT-HEALTHY", dict(failed, phase="Unknown"), PolicyType.POD_FORCE_DELETE),
            ("RULE-K8S-NODE-POD-CAPACITY", {}, PolicyType.POD_CLEANUP),
            ("RULE-GPU-POWER-SENSOR", {}, PolicyType.DAEMON_POD_RESTART),
            ("RULE-K8S-NODE-NETWORK-UNAVAILABLE", {}, PolicyType.DAEMON_POD_RESTART),
        ]
        for anomaly_type, evidence, ptype in cases:
            with self.subTest(anomaly_type=anomaly_type, evidence=evidence):
                self.assertEqual(self._summary(_event(anomaly_type, evidence=evidence)), [(ptype, RiskLevel.MEDIUM, 5)])

    def test_pending_pod_is_not_force_deleted(self):
        for evidence in ({"pod": "a", "namespace": "aae-test", "phase": "Pending"}, {"phase": "Failed"}):
            with self.subTest(evidence=evidence):
                self.assertEqual(self._summary(_event("RULE-K8S-POD-NOT-HEALTHY", evidence=evidence)),
                                 [(PolicyType.MONITOR_ONLY, RiskLevel.LOW, 5)])

    def test_pod_action_targets(self):
        [p] = build_policies(_event("RULE-K8S-POD-NOT-HEALTHY",
                                    evidence={"pod": "a", "namespace": "gpu-demo", "phase": "Failed"}))
        self.assertEqual((p.target_pod, p.target_namespace, p.rollback_possible), ("a", "gpu-demo", False))
        self.assertIn("정의문서 #40", p.description)
        [p] = build_policies(_event("RULE-GPU-POWER-SENSOR"))
        self.assertEqual((p.target_node, p.action_params["namespace"], p.action_params["label_selector"]),
                         ("gpu-worker-01", "kube-system", "app.kubernetes.io/name=dcgm-exporter"))
        [p] = build_policies(_event("RULE-K8S-NODE-NETWORK-UNAVAILABLE"))
        self.assertEqual(p.action_params["label_selector"], "k8s-app=cilium")

    def test_other_types_and_unknown_are_monitor_priority_5(self):
        others = [t for t in _KNOWN_TYPES if t not in _CORDON_TYPES and t not in _ACTION_TYPES]
        for anomaly_type in others + ["ALERT-FIRING", "SOMETHING-NEW"]:
            with self.subTest(anomaly_type=anomaly_type):
                self.assertEqual(self._summary(_event(anomaly_type)), [
                    (PolicyType.MONITOR_ONLY, RiskLevel.LOW, 5),
                ])


class TestWorkloadActions(unittest.TestCase):

    def _one(self, anomaly_type, evidence, node_id="gpu-worker-01"):
        e = _event(anomaly_type, evidence=evidence)
        e["node_id"] = node_id
        [p] = build_policies(e)
        return p

    def _summary(self, p):
        return (p.policy_type, p.risk_level, p.target_node, p.target_namespace, p.target_pod, p.action_params)

    def test_pod_based_actions(self):
        pod = {"entity_kind": "Pod", "entity_name": "a", "pod": "a", "namespace": "aae-test"}
        cases = [
            ("RULE-K8S-POD-OOM", dict(pod, container="app"),
             (PolicyType.MEMORY_LIMIT_RAISE, RiskLevel.MEDIUM, "aae-test/Pod/a", "aae-test", "a", {"container": "app"})),
            ("RULE-K8S-POD-CRASHLOOP", dict(pod, container="app"),
             (PolicyType.WORKLOAD_ROLLBACK, RiskLevel.HIGH, "aae-test/Pod/a", "aae-test", "a", {"via_pod": True})),
        ]
        for anomaly_type, evidence, expected in cases:
            with self.subTest(anomaly_type=anomaly_type):
                self.assertEqual(self._summary(self._one(anomaly_type, evidence, node_id="aae-test/Pod/a")), expected)
        p = self._one("RULE-GPU-VRAM-OOM-RISK", {"pod": "srv-1", "namespace": "aae-test"})
        self.assertEqual(self._summary(p), (PolicyType.REPLICA_SCALE_OUT, RiskLevel.MEDIUM, "gpu-worker-01",
                                            "aae-test", "srv-1", {}))

    def test_workload_object_actions(self):
        def ent(kind, name="w"):
            return {"entity_kind": kind, "entity_name": name, "namespace": "aae-test"}
        cases = [
            ("RULE-K8S-GENERATION-MISMATCH", ent("Deployment"), PolicyType.ROLLOUT_RESTART, RiskLevel.MEDIUM,
             "aae-test/Deployment/w", {"name": "w"}),
            ("RULE-K8S-GENERATION-MISMATCH", ent("StatefulSet"), PolicyType.WORKLOAD_ROLLBACK, RiskLevel.HIGH,
             "aae-test/StatefulSet/w", {"kind": "StatefulSet", "name": "w"}),
            ("RULE-K8S-ROLLOUT-STUCK", ent("StatefulSet"), PolicyType.WORKLOAD_ROLLBACK, RiskLevel.HIGH,
             "aae-test/StatefulSet/w", {"kind": "StatefulSet", "name": "w"}),
            ("RULE-K8S-HPA-SCALE-INABILITY", ent("HorizontalPodAutoscaler", "h"), PolicyType.HPA_MAX_RAISE,
             RiskLevel.MEDIUM, "aae-test/HorizontalPodAutoscaler/h", {"name": "h"}),
            ("RULE-K8S-QUOTA-EXCEEDED", ent("ResourceQuota", "q"), PolicyType.QUOTA_RAISE, RiskLevel.HIGH,
             "aae-test/ResourceQuota/q", {"name": "q", "item": "#61"}),
        ]
        for anomaly_type, evidence, ptype, risk, target, params in cases:
            with self.subTest(anomaly_type=anomaly_type, kind=evidence["entity_kind"]):
                p = self._one(anomaly_type, evidence, node_id=target)
                self.assertEqual((p.policy_type, p.risk_level, p.target_node, p.target_namespace, p.action_params),
                                 (ptype, risk, target, "aae-test", params))

    def test_alert_path_uses_alert_labels_and_same_target_as_state_path(self):
        cases = [
            ("RULE-HPA-SCALE-INABILITY", {"horizontalpodautoscaler": "h"}, PolicyType.HPA_MAX_RAISE,
             "aae-test/HorizontalPodAutoscaler/h"),
            ("RULE-QUOTA-EXCEEDED", {"resourcequota": "q", "resource": "pods"}, PolicyType.QUOTA_RAISE,
             "aae-test/ResourceQuota/q"),
            ("RULE-VOLUME-FULL", {"persistentvolumeclaim": "data"}, PolicyType.PVC_EXPAND,
             "aae-test/PersistentVolumeClaim/data"),
        ]
        for anomaly_type, labels, ptype, target in cases:
            with self.subTest(anomaly_type=anomaly_type):
                p = self._one(anomaly_type, {"labels": dict(labels, namespace="aae-test"), "namespace": "aae-test"},
                              node_id="10.0.0.1:8080")
                self.assertEqual((p.policy_type, p.target_node, p.target_namespace, p.action_params["name"]),
                                 (ptype, target, "aae-test", target.rsplit("/", 1)[1]))

    def test_events_without_a_target_are_monitored(self):
        cases = [
            ("RULE-K8S-POD-OOM", {"pod": "a", "namespace": "ns"}),
            ("RULE-GPU-VRAM-OOM-RISK", {}),
            ("RULE-K8S-ROLLOUT-STUCK", {"entity_kind": "DaemonSet", "entity_name": "d"}),
            ("RULE-K8S-GENERATION-MISMATCH", {"entity_kind": "ReplicaSet", "entity_name": "r"}),
            ("RULE-VOLUME-FULL", {"labels": {"namespace": "ns"}}),
            ("RULE-QUOTA-EXCEEDED", {}),
        ]
        for anomaly_type, evidence in cases:
            with self.subTest(anomaly_type=anomaly_type, evidence=evidence):
                self.assertEqual(self._one(anomaly_type, evidence).policy_type, PolicyType.MONITOR_ONLY)

    def test_node_actions(self):
        [_, _, drain] = build_policies(_event("RULE-GPU-XID-FATAL"))
        self.assertEqual((drain.policy_type, drain.risk_level, drain.target_node, drain.rollback_possible),
                         (PolicyType.NODE_DRAIN, RiskLevel.HIGH, "gpu-worker-01", False))
        self.assertIn("정의문서 #1 2단계", drain.description)
        p = self._one("ALERT-GPU-LOW-UTIL", {"pod": "idle-1", "namespace": "aae-test"})
        self.assertEqual(self._summary(p), (PolicyType.IDLE_POD_EVICT, RiskLevel.HIGH, "gpu-worker-01", "aae-test", "idle-1", {}))
        self.assertEqual(self._one("ALERT-GPU-LOW-UTIL", {}).policy_type, PolicyType.MONITOR_ONLY)

    def test_descriptions_name_the_document_item(self):
        p = self._one("RULE-K8S-QUOTA-EXCEEDED", {"entity_kind": "ResourceQuota", "entity_name": "q", "namespace": "n"})
        self.assertIn("정의문서 #61 3단계", p.description)
        p = self._one("RULE-K8S-GENERATION-MISMATCH", {"entity_kind": "StatefulSet", "entity_name": "s", "namespace": "n"})
        self.assertIn("정의문서 #48 3단계", p.description)


if __name__ == "__main__":
    unittest.main(verbosity=2)
