import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import re
import unittest

from src.dpe import policy_map, state_rules
from src.k8s.state import (ClusterState, ContainerState, CronJobState, HpaState, JobState, NodeState, PodState,
                           QuotaState, VolumeState, WorkloadState)

T0 = 1_790_000_000.0
POLL = 60.0


def node(name="n1", ready="True", unschedulable=False, pods=110, cpu=4000.0, mem=16 * 2**30, **conditions):
    return NodeState(name=name, ready=ready, conditions={"Ready": ready, **conditions}, allocatable_pods=pods,
                     allocatable_cpu_m=cpu, allocatable_mem_bytes=mem, unschedulable=unschedulable)


def pod(name="p1", ns="aae-test", phase="Running", node_name="n1", owner="ReplicaSet", deleting=False, cpu=10.0, mem=2**20):
    return PodState(name=name, namespace=ns, node=node_name, phase=phase, owner_kind=owner, cpu_request_m=cpu,
                    mem_request_bytes=mem, deleting=deleting)


def cluster(**kw) -> ClusterState:
    kw.setdefault("nodes", [node(), node("n2")])
    s = ClusterState(collected_at=T0, **kw)
    s.outcomes = s.outcomes or {k: "ok" for k in ("nodes", "pods", "deployments")}
    return s


class _Case(unittest.TestCase):
    def setUp(self):
        state_rules.reset()
        self.t = T0

    def tearDown(self):
        state_rules.reset()

    def poll(self, state: ClusterState, step: float = POLL):
        fired, resolved = state_rules.evaluate(state, self.t)
        self.t += step
        return [f.rule_id for f, _ in fired], [f.rule_id for f, _ in resolved]

    def first_fire_poll(self, state: ClusterState, rule_id: str, max_polls: int = 30) -> int | None:
        for i in range(1, max_polls + 1):
            fired, _ = self.poll(state)
            if rule_id in fired:
                return i
        return None


class TestDurationsFollowDocument(_Case):

    CASES = [
        ("RULE-K8S-NODE-NOTREADY", lambda: cluster(nodes=[node(ready="False")]), 11, "#27 for 10m"),
        ("RULE-K8S-KUBELET-DOWN", lambda: cluster(nodes=[node("a", ready="Unknown"), node("b")]), 16, "#30 for 15m"),
        ("RULE-K8S-NODE-NETWORK-UNAVAILABLE", lambda: cluster(nodes=[node(NetworkUnavailable="True")]), 3, "#28 for 2m"),
        ("RULE-K8S-NODE-MEMORY-PRESSURE", lambda: cluster(nodes=[node(MemoryPressure="True")]), 3, "#31 for 2m"),
        ("RULE-K8S-NODE-DISK-PRESSURE", lambda: cluster(nodes=[node(DiskPressure="True")]), 3, "#32 for 2m"),
        ("RULE-K8S-POD-NOT-HEALTHY", lambda: cluster(pods=[pod(phase="Pending")]), 16, "#40 for 15m"),
        ("RULE-K8S-STATEFULSET-DOWN",
         lambda: cluster(workloads=[WorkloadState("StatefulSet", "s", "ns", spec_replicas=2, ready_replicas=0, status_replicas=0)]),
         2, "#41 for 1m"),
        ("RULE-K8S-REPLICAS-MISMATCH",
         lambda: cluster(workloads=[WorkloadState("Deployment", "d", "ns", spec_replicas=2, available_replicas=1, generation=1, observed_generation=1)]),
         11, "#45 for 10m"),
        ("RULE-K8S-GENERATION-MISMATCH",
         lambda: cluster(workloads=[WorkloadState("Deployment", "d", "ns", spec_replicas=1, available_replicas=1, generation=3, observed_generation=2)]),
         11, "#47 for 10m"),
        ("RULE-K8S-DAEMONSET-MISSCHEDULED",
         lambda: cluster(workloads=[WorkloadState("DaemonSet", "ds", "ns", misscheduled=1, desired_scheduled=2, current_scheduled=2, number_ready=2)]),
         2, "#49 for 1m"),
        ("RULE-K8S-JOB-FAILED", lambda: cluster(jobs=[JobState("j", "ns", failed=1)]), 1, "#53 for 0s"),
        ("RULE-K8S-PV-ERROR", lambda: cluster(volumes=[VolumeState("PersistentVolume", "pv", "", "Failed")]), 1, "#57 for 0s"),
        ("RULE-K8S-PVC-PENDING", lambda: cluster(volumes=[VolumeState("PersistentVolumeClaim", "c", "ns", "Pending")]), 3, "#58 for 2m"),
        ("RULE-K8S-QUOTA-EXCEEDED",
         lambda: cluster(quotas=[QuotaState("q", "ns", hard={"pods": "2"}, used={"pods": "3"})]), 16, "#61 for 15m"),
        ("RULE-K8S-QUOTA-FULL",
         lambda: cluster(quotas=[QuotaState("q", "ns", hard={"pods": "2"}, used={"pods": "2"})]), 16, "#68 for 15m"),
        ("RULE-K8S-HPA-SCALE-INABILITY",
         lambda: cluster(hpas=[HpaState("h", "ns", max_replicas=3, desired_replicas=3, scaling_limited=True)]), 3, "#62 for 2m"),
        ("RULE-K8S-HPA-METRICS-UNAVAILABLE", lambda: cluster(hpas=[HpaState("h", "ns", scaling_active=False)]), 1, "#63 for 0s"),
    ]

    def test_fire_poll_matches_document(self):
        for rule_id, make, expected, doc in self.CASES:
            with self.subTest(rule=rule_id, doc=doc):
                state_rules.reset()
                self.assertEqual(self.first_fire_poll(make(), rule_id), expected)


class TestThresholdsFollowDocument(_Case):

    def fires(self, state, rule_id, polls=20) -> bool:
        return self.first_fire_poll(state, rule_id, polls) is not None

    def test_notready_includes_unknown(self):
        self.assertTrue(self.fires(cluster(nodes=[node(ready="Unknown"), node("b")]), "RULE-K8S-NODE-NOTREADY"))

    def test_all_kubelets_down_is_doc_29(self):
        fired, _ = state_rules.evaluate(cluster(nodes=[node("a", ready="Unknown"), node("b", ready="Unknown")]), self.t)
        for i in range(16):
            fired, _ = state_rules.evaluate(cluster(nodes=[node("a", ready="Unknown"), node("b", ready="Unknown")]), self.t + i * POLL)
            items = sorted(f.manual_items[0] for f, _ in fired if f.rule_id == "RULE-K8S-KUBELET-DOWN")
            if items:
                break
        self.assertEqual(items, ["#29", "#30", "#30"])

    def test_pod_capacity_over_90_percent_strict(self):
        at_90 = cluster(nodes=[node(pods=10)], pods=[pod(f"p{i}") for i in range(9)])
        self.assertFalse(self.fires(at_90, "RULE-K8S-NODE-POD-CAPACITY", 5))
        state_rules.reset()
        over = cluster(nodes=[node(pods=10)], pods=[pod(f"p{i}") for i in range(10)])
        self.assertEqual(self.first_fire_poll(over, "RULE-K8S-NODE-POD-CAPACITY"), 3)

    def test_failed_job_pod_counts_and_deleting_does_not(self):
        self.assertTrue(self.fires(cluster(pods=[pod(phase="Failed", owner="Job")]), "RULE-K8S-POD-NOT-HEALTHY"))
        state_rules.reset()
        self.assertFalse(self.fires(cluster(pods=[pod(phase="Pending", deleting=True)]), "RULE-K8S-POD-NOT-HEALTHY"))

    def test_replica_mismatch_is_inequality_not_shortage(self):
        more = cluster(workloads=[WorkloadState("ReplicaSet", "rs", "ns", spec_replicas=1, ready_replicas=2)])
        self.assertEqual(self.first_fire_poll(more, "RULE-K8S-REPLICAS-MISMATCH"), 11)
        state_rules.reset()
        sts = cluster(workloads=[WorkloadState("StatefulSet", "s", "ns", spec_replicas=3, ready_replicas=2, status_replicas=2,
                                               generation=1, observed_generation=1)])
        self.assertFalse(self.fires(sts, "RULE-K8S-REPLICAS-MISMATCH"))

    def test_statefulset_rollout_needs_both_conditions(self):
        done = WorkloadState("StatefulSet", "s", "ns", spec_replicas=2, ready_replicas=2, status_replicas=2, updated_replicas=2,
                             current_revision="a", update_revision="b", generation=1, observed_generation=1)
        self.assertFalse(self.fires(cluster(workloads=[done]), "RULE-K8S-ROLLOUT-STUCK"))
        state_rules.reset()
        done.updated_replicas = 1
        self.assertEqual(self.first_fire_poll(cluster(workloads=[done]), "RULE-K8S-ROLLOUT-STUCK"), 11)

    def test_daemonset_rollout_or_condition(self):
        ds = WorkloadState("DaemonSet", "ds", "ns", desired_scheduled=2, current_scheduled=1, number_ready=2)
        self.assertEqual(self.first_fire_poll(cluster(workloads=[ds]), "RULE-K8S-ROLLOUT-STUCK"), 11)

    def test_cronjob_success_missing(self):
        failing = CronJobState("c", "ns", active=0, last_schedule=T0 - 100, last_successful=T0 - 1000)
        self.assertEqual(self.first_fire_poll(cluster(cronjobs=[failing]), "RULE-K8S-CRONJOB-FAILING"), 1)
        for c in (CronJobState("c", "ns", active=1, last_schedule=T0 - 100, last_successful=T0 - 1000),
                  CronJobState("c", "ns", suspend=True, last_schedule=T0 - 100, last_successful=T0 - 1000),
                  CronJobState("c", "ns", last_schedule=T0 - 1000, last_successful=T0 - 100)):
            state_rules.reset()
            self.assertFalse(self.fires(cluster(cronjobs=[c]), "RULE-K8S-CRONJOB-FAILING", 2))

    def test_job_not_starting_after_600s_strict(self):
        exactly = JobState("j", "ns", start_time=T0 - 600)
        fired, _ = state_rules.evaluate(cluster(jobs=[exactly]), T0)
        self.assertNotIn("RULE-K8S-JOB-NOT-STARTING", [f.rule_id for f, _ in fired])
        fired, _ = state_rules.evaluate(cluster(jobs=[exactly]), T0 + 1)
        self.assertIn("RULE-K8S-JOB-NOT-STARTING", [f.rule_id for f, _ in fired])

    def test_quota_almost_full_open_interval(self):
        for used, expected in (("9", False), ("19", True), ("20", False)):
            with self.subTest(used=used):
                state_rules.reset()
                q = QuotaState("q", "ns", hard={"pods": "20"}, used={"pods": used})
                self.assertEqual(self.fires(cluster(quotas=[q]), "RULE-K8S-QUOTA-ALMOST-FULL"), expected)
        state_rules.reset()
        q = QuotaState("q", "ns", hard={"pods": "10"}, used={"pods": "9"})
        self.assertFalse(self.fires(cluster(quotas=[q]), "RULE-K8S-QUOTA-ALMOST-FULL"))

    def test_quota_overcommit_is_150_percent(self):
        nodes = [node("a", cpu=2000.0), node("b", cpu=2000.0)]
        at_150 = QuotaState("q", "ns", hard={"requests.cpu": "6"}, used={"requests.cpu": "0"})
        self.assertFalse(self.fires(cluster(nodes=nodes, quotas=[at_150]), "RULE-K8S-QUOTA-OVERCOMMIT", 8))
        state_rules.reset()
        over = QuotaState("q", "ns", hard={"requests.cpu": "6100m"}, used={"requests.cpu": "0"})
        self.assertEqual(self.first_fire_poll(cluster(nodes=nodes, quotas=[over]), "RULE-K8S-QUOTA-OVERCOMMIT"), 6)

    def test_requests_overcommit_uses_n_minus_1(self):
        nodes = [node("a", cpu=4000.0), node("b", cpu=2000.0)]
        pods = [pod("p1", cpu=1500.0), pod("p2", cpu=600.0)]
        self.assertEqual(self.first_fire_poll(cluster(nodes=nodes, pods=pods), "RULE-K8S-OVERCOMMIT"), 11)

    def test_flapping_needs_three_transitions_and_excludes_cordoned(self):
        ready = lambda i: "True" if i % 2 == 0 else "False"
        fired_at = None
        for i in range(25):
            fired, _ = self.poll(cluster(nodes=[node(ready=ready(i))]))
            if "RULE-K8S-NODE-READY-FLAPPING" in fired:
                fired_at = i
                break
        self.assertEqual(fired_at, 18)
        state_rules.reset()
        for i in range(25):
            fired, _ = self.poll(cluster(nodes=[node(ready=ready(i), unschedulable=True)]))
            self.assertNotIn("RULE-K8S-NODE-READY-FLAPPING", fired)

    def test_flapping_that_stops_does_not_fire(self):
        seq = ["True", "False", "True", "False"]
        for i in range(30):
            fired, _ = self.poll(cluster(nodes=[node(ready=seq[min(i, 3)])]))
            self.assertNotIn("RULE-K8S-NODE-READY-FLAPPING", fired)

    def test_api_rules(self):
        all_failed = cluster(outcomes={"nodes": "conn", "pods": 503})
        all_failed.errors = {"nodes": "x", "pods": "x"}
        self.assertEqual(self.first_fire_poll(all_failed, "RULE-K8S-API-ABSENT"), 11)
        state_rules.reset()
        some = cluster(outcomes={"nodes": "ok", "pods": 403, "deployments": "ok"})
        self.assertEqual(self.first_fire_poll(some, "RULE-K8S-API-CLIENT-ERRORS"), 3)


class TestLifecycle(_Case):

    def test_fires_once_and_resolves_with_same_episode(self):
        bad = cluster(volumes=[VolumeState("PersistentVolume", "pv", "", "Failed")])
        fired, _ = state_rules.evaluate(bad, T0)
        [(finding, episode)] = fired
        self.assertEqual(state_rules.evaluate(bad, T0 + 60), ([], []))
        _, resolved = state_rules.evaluate(cluster(), T0 + 120)
        self.assertEqual([(f.key, e) for f, e in resolved], [(finding.key, episode)])
        fired, _ = state_rules.evaluate(bad, T0 + 180)
        self.assertNotEqual(fired[0][1], episode)

    def test_condition_break_restarts_duration(self):
        bad, good = cluster(nodes=[node(ready="False")]), cluster()
        for _ in range(9):
            self.poll(bad)
        self.poll(good)
        self.assertEqual(self.first_fire_poll(bad, "RULE-K8S-NODE-NOTREADY"), 11)

    def test_collection_failure_keeps_active_and_pending(self):
        bad_pv = cluster(volumes=[VolumeState("PersistentVolume", "pv", "", "Failed")],
                         pods=[pod(phase="Pending")])
        self.poll(bad_pv)
        broken = cluster()
        broken.errors = {"persistentvolumes": "403", "pods": "timeout"}
        self.assertEqual(self.poll(broken), ([], []))
        self.assertIn("RULE-K8S-PV-ERROR", [f["rule_id"] for f in state_rules.active_findings()])
        for i in range(3, 17):
            fired, _ = self.poll(bad_pv)
        self.assertIn("RULE-K8S-POD-NOT-HEALTHY", fired)
        _, resolved = self.poll(cluster())
        self.assertEqual(sorted(resolved), ["RULE-K8S-POD-NOT-HEALTHY", "RULE-K8S-PV-ERROR"])


def cpod(restarts, last="", waiting="", name="p1", uid="u1", reason="", phase="Running", created=None):
    p = pod(name=name, phase=phase)
    p.uid, p.reason, p.created_at = uid, reason, created
    p.containers = [ContainerState("app", restart_count=restarts, last_terminated_reason=last, waiting_reason=waiting)]
    return p


class TestRestartCarryOver(_Case):

    def setUp(self):
        super().setUp()
        import tempfile
        self.path = os.path.join(tempfile.mkdtemp(), "state-collector.json")

    def restart(self, gap, max_timer_gap=180.0):
        self.assertTrue(state_rules.persist(self.path, self.t - POLL))
        state_rules.reset()
        self.t += gap - POLL
        return state_rules.restore(self.path, self.t, max_timer_gap)

    def failed_pod(self):
        return cluster(pods=[pod(phase="Failed")])

    def test_active_episode_survives_restart_and_resolves_with_same_episode(self):
        fired_at = self.first_fire_poll(self.failed_pod(), "RULE-K8S-POD-NOT-HEALTHY")
        self.assertEqual(fired_at, 16)
        [before] = state_rules.active_findings()
        episodes = self.restart(gap=3600)
        self.assertEqual(episodes, {before["episode_id"]})
        self.assertEqual([a["episode_id"] for a in state_rules.active_findings()], [before["episode_id"]])
        for _ in range(20):
            fired, resolved = state_rules.evaluate(self.failed_pod(), self.t)
            self.t += POLL
            self.assertEqual((fired, resolved), ([], []))
        _, resolved = state_rules.evaluate(cluster(), self.t)
        self.assertEqual([(f.rule_id, ep) for f, ep in resolved], [("RULE-K8S-POD-NOT-HEALTHY", before["episode_id"])])

    def test_pending_timer_kept_only_for_short_gap(self):
        for _ in range(10):
            self.poll(self.failed_pod())
        self.restart(gap=POLL)
        self.assertEqual(self.first_fire_poll(self.failed_pod(), "RULE-K8S-POD-NOT-HEALTHY"), 6)
        state_rules.reset()
        self.t = T0
        for _ in range(10):
            self.poll(self.failed_pod())
        self.restart(gap=3600)
        self.assertEqual(self.first_fire_poll(self.failed_pod(), "RULE-K8S-POD-NOT-HEALTHY"), 16)

    def test_restart_history_carries_crashloop_sustain(self):
        restarts_at = [10, 30, 70, 150] + list(range(310, 6000, 300))
        def crash(k):
            return cluster(pods=[cpod(sum(r <= 38 + 60 * k for r in restarts_at), "Error", "CrashLoopBackOff", created=T0 - 38)])
        for k in range(15):
            self.poll(crash(k))
        self.assertEqual([a["rule_id"] for a in state_rules.active_findings()], ["RULE-K8S-POD-CRASHLOOP"])
        self.restart(gap=POLL)
        for k in range(16, 26):
            _, resolved = self.poll(crash(k))
            self.assertNotIn("RULE-K8S-POD-CRASHLOOP", resolved)

    def test_missing_or_broken_file_starts_empty(self):
        self.assertEqual(state_rules.restore(self.path, T0, 180), set())
        with open(self.path, "w") as fp:
            fp.write("{broken")
        self.assertEqual(state_rules.restore(self.path, T0, 180), set())
        self.assertEqual(state_rules.active_findings(), [])

    def test_persist_failure_does_not_raise(self):
        self.assertFalse(state_rules.persist("/proc/no-such-dir/state.json", T0))


class TestContainerRules(_Case):

    def run_seq(self, pods_by_poll, rule_id):
        hits = []
        for i, pods in enumerate(pods_by_poll, 1):
            fired, _ = self.poll(cluster(pods=pods))
            if rule_id in fired:
                hits.append(i)
        return hits

    def test_oom_fires_on_restart_with_oomkilled(self):
        seq = [[cpod(0)], [cpod(1, "OOMKilled")]]
        self.assertEqual(self.run_seq(seq, "RULE-K8S-POD-OOM"), [])
        state_rules.reset()
        seq = [[cpod(1, "OOMKilled")], [cpod(2, "OOMKilled")]]
        self.assertEqual(self.run_seq(seq, "RULE-K8S-POD-OOM"), [2])

    def test_oom_needs_restart_increase_and_resolves_after_ten_minutes(self):
        seq = [[cpod(2, "OOMKilled")]] * 3
        self.assertEqual(self.run_seq(seq, "RULE-K8S-POD-OOM"), [])
        state_rules.reset()
        fired_at = resolved_at = None
        counts = [1, 2] + [2] * 12
        for i, n in enumerate(counts, 1):
            fired, resolved = self.poll(cluster(pods=[cpod(n, "OOMKilled")]))
            if "RULE-K8S-POD-OOM" in fired:
                fired_at = i
            if "RULE-K8S-POD-OOM" in resolved:
                resolved_at = i
        self.assertEqual((fired_at, resolved_at), (2, 12))

    def test_oom_all_oomkilled_is_judged_over_ten_minutes_only(self):
        counts = [(1, "Error"), (2, "OOMKilled")] + [(2, "OOMKilled")] * 9 + [(3, "OOMKilled")]
        hits = self.run_seq([[cpod(n, last)] for n, last in counts], "RULE-K8S-POD-OOM")
        self.assertEqual(hits, [12])

    def test_oom_ignores_other_termination(self):
        seq = [[cpod(1, "Error")], [cpod(2, "Error")]]
        self.assertEqual(self.run_seq(seq, "RULE-K8S-POD-OOM"), [])

    def test_crashloop_three_restarts_in_five_minutes_for_two_minutes(self):
        counts = [0, 1, 2, 3, 4, 5, 6]
        hits = self.run_seq([[cpod(n, "Error", "CrashLoopBackOff")] for n in counts], "RULE-K8S-POD-CRASHLOOP")
        self.assertEqual(hits, [6])

    def test_crashloop_counts_restarts_before_first_poll_from_pod_creation(self):
        restarts_at = [10, 30, 70, 150, 310, 610]
        created = T0 - 38

        def seq(created_at):
            return [[cpod(sum(r <= 38 + 60 * k for r in restarts_at), "Error", "CrashLoopBackOff", created=created_at)]
                    for k in range(10)]
        self.assertEqual(self.run_seq(seq(None), "RULE-K8S-POD-CRASHLOOP"), [])
        state_rules.reset()
        self.t = T0
        self.assertEqual(self.run_seq(seq(created), "RULE-K8S-POD-CRASHLOOP")[:1], [4])

    def crash_polls(self, polls, running_every=0):
        restarts_at = [10, 30, 70, 150] + list(range(310, 6000, 300))
        out = []
        for k in range(polls):
            waiting = "" if running_every and k % running_every == 0 else "CrashLoopBackOff"
            n = sum(r <= 38 + 60 * k for r in restarts_at)
            out.append(self.poll(cluster(pods=[cpod(n, "Error", waiting, created=T0 - 38)])))
        return out

    def test_crashloop_stays_active_while_crashing(self):
        polls = self.crash_polls(25, running_every=5)
        fired = [i for i, (f, _) in enumerate(polls, 1) if "RULE-K8S-POD-CRASHLOOP" in f]
        resolved = [i for i, (_, r) in enumerate(polls, 1) if "RULE-K8S-POD-CRASHLOOP" in r]
        self.assertEqual((fired, resolved), ([4], []))

    def test_crashloop_resolves_ten_minutes_after_crash_stops(self):
        self.crash_polls(10)
        hits = [i for i in range(1, 16)
                if "RULE-K8S-POD-CRASHLOOP" in self.poll(cluster(pods=[cpod(6, "Error", "", created=T0 - 38)]))[1]]
        self.assertEqual(hits, [11])

    def test_crashloop_resolves_when_pod_is_replaced(self):
        self.crash_polls(10)
        _, resolved = self.poll(cluster(pods=[cpod(0, name="p2", uid="u2", created=T0)]))
        self.assertIn("RULE-K8S-POD-CRASHLOOP", resolved)

    def test_crashloop_sustain_condition_alone_does_not_fire(self):
        seq = [[cpod(n, "Error", "CrashLoopBackOff")] for n in (0, 1, 1, 2, 2, 2, 2, 2)]
        self.assertEqual(self.run_seq(seq, "RULE-K8S-POD-CRASHLOOP"), [])

    def test_creation_sample_drops_out_of_ten_minute_window(self):
        seq = [[cpod(5, "OOMKilled", created=T0 - 900)], [cpod(5, "OOMKilled", created=T0 - 900)]]
        self.assertEqual(self.run_seq(seq, "RULE-K8S-POD-OOM"), [])

    def test_oom_on_first_sight_of_young_pod(self):
        self.assertEqual(self.run_seq([[cpod(1, "OOMKilled", created=T0 - 30)]], "RULE-K8S-POD-OOM"), [1])

    def test_restart_history_keeps_only_ten_minutes(self):
        for k in range(15):
            self.poll(cluster(pods=[cpod(k // 5, "Error", created=T0 - 30)]))
        history = state_rules._restarts["u1/app"]
        now = T0 + 14 * POLL
        self.assertTrue(all(now - t <= 600 for t, _, _ in history), history)
        self.assertEqual([t for t, _, _ in history], sorted(t for t, _, _ in history))

    def test_two_restarts_in_five_minutes_is_not_crashloop(self):
        counts = [0, 0, 1, 1, 2, 2, 2, 3, 3, 3]
        self.assertEqual(self.run_seq([[cpod(n)] for n in counts], "RULE-K8S-POD-CRASHLOOP"), [])

    def test_recreated_pod_with_same_name_starts_new_history(self):
        seq = [[cpod(1, "OOMKilled", uid="old")], [cpod(2, "OOMKilled", uid="new")]]
        self.assertEqual(self.run_seq(seq, "RULE-K8S-POD-OOM"), [])

    def test_pod_status_parsing(self):
        from src.k8s.state import pod_from_item
        p = pod_from_item({
            "metadata": {"name": "a", "namespace": "ns", "uid": "u-1"}, "spec": {"containers": []},
            "status": {"phase": "Failed", "reason": "Evicted", "containerStatuses": [
                {"name": "app", "restartCount": 4, "lastState": {"terminated": {"reason": "OOMKilled"}},
                 "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]}})
        self.assertEqual((p.uid, p.reason), ("u-1", "Evicted"))
        self.assertEqual(p.containers, [ContainerState("app", 4, "OOMKilled", "CrashLoopBackOff")])

    def test_eviction_new_only_and_window(self):
        old = cpod(0, name="old", uid="o", reason="Evicted", phase="Failed")
        self.assertEqual(self.run_seq([[old], [old]], "RULE-K8S-POD-EVICTED"), [])
        new = cpod(0, name="new", uid="n", reason="Evicted", phase="Failed")
        fired, _ = self.poll(cluster(pods=[old, new]))
        self.assertIn("RULE-K8S-POD-EVICTED", fired)
        [f] = [a for a in state_rules.active_findings() if a["rule_id"] == "RULE-K8S-POD-EVICTED"]
        self.assertEqual((f["entity_name"], f["evidence"]["evicted_pods"], f["severity"]), ("n1", ["aae-test/new"], "info"))
        resolved_at = None
        for i in range(1, 20):
            _, resolved = self.poll(cluster(pods=[old, new]))
            if "RULE-K8S-POD-EVICTED" in resolved:
                resolved_at = i
                break
        self.assertEqual(resolved_at, 16)


class TestCoverage(unittest.TestCase):

    def test_every_rule_is_in_handling_table(self):
        src = open(state_rules.__file__, encoding="utf-8").read()
        rule_ids = set(re.findall(r'"(RULE-K8S-[A-Z0-9-]+)"', src))
        self.assertEqual(len(rule_ids), 32)
        self.assertEqual(sorted(r for r in rule_ids if r not in policy_map.HANDLING_TABLE), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
