import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import tempfile
import unittest

from src import config
from src.dpe import state_baselines, state_rules
from src.k8s.state import ContainerState, JobState, PodState, pod_from_item
from test_state_rules import POLL, T0, _Case, cluster


def started_pod(i, start_s=5.0, restarts=0):
    return PodState(name=f"ok-{i}", namespace="aae-test", node="n1", phase="Running", owner_kind="ReplicaSet", uid=f"u{i}",
                    scheduled_at=T0 - 3600, containers=[ContainerState("app", restart_count=restarts, started_at=T0 - 3600 + start_s)])


def waiting_pod(name="slow", scheduled=T0, reason="PodInitializing", deleting=False):
    return PodState(name=name, namespace="aae-test", node="n1", phase="Pending", owner_kind="ReplicaSet", uid=name,
                    scheduled_at=scheduled, deleting=deleting, containers=[ContainerState("app", waiting_reason=reason)])


def job(name, start, end=None, cron="cj", active=0, succeeded=1):
    return JobState(name=name, namespace="aae-test", start_time=start, completion_time=end, owner_cronjob=cron,
                    active=active, succeeded=succeeded if end else 0)


class TestPodStartSlow(_Case):

    def test_default_upper_until_ten_samples_then_for_15m(self):
        state = cluster(pods=[waiting_pod()])
        polls = self.first_fire_poll(state, "RULE-K8S-POD-START-SLOW", max_polls=40)
        self.assertEqual(polls, 4 + 15)
        [entry] = [f for f in state_rules.active_findings() if f["rule_id"] == "RULE-K8S-POD-START-SLOW"]
        self.assertEqual((entry["manual_items"], entry["evidence"]["upper_s"], entry["evidence"]["samples"]), (["#39"], 120.0, 0))

    def test_baseline_from_samples(self):
        samples = [started_pod(i, 4 + (i % 3)) for i in range(12)]
        state = cluster(pods=samples + [waiting_pod()])
        self.poll(state)
        self.assertEqual(len(state_baselines._pod_starts), 12)
        mean, std, upper = state_baselines.upper(state_baselines._pod_starts)
        self.assertAlmostEqual(mean, 5.0)
        self.assertAlmostEqual(upper, 5.0 + 3 * std)
        found = state_baselines.slow_pod_starts(state, T0 + 60)
        self.assertEqual([(n, e["samples"]) for n, _, _, _, e in found], [("slow", 12)])
        self.assertIn("μ+3σ", found[0][4]["method"])

    def test_samples_counted_once_and_restarted_pods_skipped(self):
        state = cluster(pods=[started_pod(1), started_pod(2, restarts=1)])
        self.poll(state)
        self.poll(state)
        self.assertEqual(list(state_baselines._pod_starts), [5.0])

    def test_not_start_latency_and_started_pods_do_not_fire(self):
        pods = [waiting_pod("img", reason="ImagePullBackOff"), waiting_pod("crash", reason="CrashLoopBackOff"),
                waiting_pod("gone", deleting=True), started_pod(1)]
        self.assertIsNone(self.first_fire_poll(cluster(pods=pods), "RULE-K8S-POD-START-SLOW", max_polls=25))

    def test_resolves_when_pod_starts(self):
        slow = waiting_pod()
        state = cluster(pods=[slow])
        self.assertIsNotNone(self.first_fire_poll(state, "RULE-K8S-POD-START-SLOW", max_polls=40))
        slow.containers = [ContainerState("app", started_at=self.t)]
        _, resolved = self.poll(state)
        self.assertEqual(resolved, ["RULE-K8S-POD-START-SLOW"])


class TestCronJobTooLong(_Case):

    def history(self, n=10, dur=5.0):
        return [job(f"cj-{i}", T0 - 10_000 + i * 60, T0 - 10_000 + i * 60 + dur + (i % 2)) for i in range(n)]

    def test_fires_immediately_over_mean_plus_3_sigma(self):
        running = job("cj-now", T0 - 8, active=1)
        fired, _ = self.poll(cluster(jobs=self.history() + [running]))
        self.assertEqual(fired, ["RULE-K8S-CRONJOB-TOO-LONG"])
        [entry] = state_rules.active_findings()
        self.assertEqual((entry["entity_kind"], entry["entity_name"], entry["manual_items"], entry["evidence"]["job"],
                          entry["evidence"]["samples"], entry["evidence"]["upper_s"]), ("CronJob", "cj", ["#56"], "cj-now", 10, 7.0))

    def test_strictly_greater_and_minimum_samples(self):
        at_limit = job("cj-now", T0 - 7, active=1)
        self.assertEqual(self.poll(cluster(jobs=self.history() + [at_limit]))[0], [])
        state_rules.reset()
        long_run = job("cj-now", T0 - 600, active=1)
        self.assertEqual(self.poll(cluster(jobs=self.history(9) + [long_run]))[0], [])

    def test_resolves_when_job_finishes_and_history_survives_restart(self):
        running = job("cj-now", T0 - 30, active=1)
        state = cluster(jobs=self.history() + [running])
        self.assertEqual(self.poll(state)[0], ["RULE-K8S-CRONJOB-TOO-LONG"])
        path = os.path.join(tempfile.mkdtemp(), "state-collector.json")
        self.assertTrue(state_rules.persist(path, self.t))
        state_rules.reset()
        self.assertEqual(len(state_baselines._cron_runs), 0)
        state_rules.restore(path, self.t, 180)
        self.assertEqual(len(state_baselines._cron_runs["aae-test/cj"]), 10)
        running.active, running.completion_time, running.succeeded = 0, self.t, 1
        _, resolved = self.poll(state)
        self.assertEqual(resolved, ["RULE-K8S-CRONJOB-TOO-LONG"])
        self.assertEqual(len(state_baselines._cron_runs["aae-test/cj"]), 11)


class TestCollectorFields(unittest.TestCase):

    def test_scheduled_and_started_times_from_api(self):
        item = {"metadata": {"name": "p", "namespace": "aae-test", "creationTimestamp": "2026-10-13T01:00:00Z", "uid": "u"},
                "spec": {"nodeName": "gpu-worker-01", "containers": [{"name": "app"}]},
                "status": {"phase": "Running",
                           "conditions": [{"type": "PodScheduled", "status": "True", "lastTransitionTime": "2026-10-13T01:00:01Z"}],
                           "containerStatuses": [{"name": "app", "restartCount": 0,
                                                  "state": {"running": {"startedAt": "2026-10-13T01:00:06Z"}}}]}}
        p = pod_from_item(item)
        self.assertEqual(p.containers[0].started_at - p.scheduled_at, 5.0)
        pending = {**item, "status": {"phase": "Pending", "conditions": [{"type": "PodScheduled", "status": "False"}]}}
        self.assertIsNone(pod_from_item(pending).scheduled_at)

    def test_config_follows_document(self):
        self.assertEqual((config.STATE_BASELINE_SIGMA, config.STATE_POD_START_FOR_SECONDS, config.STATE_CRONJOB_MIN_SAMPLES),
                         (3.0, 900, 10))


if __name__ == "__main__":
    unittest.main()
