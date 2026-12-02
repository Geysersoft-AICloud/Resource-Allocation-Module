#!/usr/bin/env python3
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import io
import time
import unittest
import urllib.error
from contextlib import ExitStack
from unittest.mock import patch

from src import config
from src.k8s import client as k8s, workloads
from src.models import PodInfo
from src.proxy import ec2, node_scale, server as proxy

CB = "http://127.0.0.1:18082/feedback/orchestrator"
DESCRIBE = b"""<?xml version="1.0" encoding="UTF-8"?>
<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><reservationSet><item><instancesSet><item>
<instanceId>i-0abc</instanceId><instanceState><code>80</code><name>stopped</name></instanceState>
<privateIpAddress>172.31.17.9</privateIpAddress></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"""


class TestEc2(unittest.TestCase):

    def test_sigv4_matches_aws_documented_example(self):
        h = {"content-type": "application/x-www-form-urlencoded; charset=utf-8", "host": "iam.amazonaws.com",
             "x-amz-date": "20150830T123600Z"}
        auth = ec2.sign("GET", "iam.amazonaws.com", "/", {"Action": "ListUsers", "Version": "2010-05-08"}, h, b"",
                        "us-east-1", "iam", "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20150830T123600Z")
        self.assertTrue(auth.endswith("Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"), auth)
        self.assertIn("SignedHeaders=content-type;host;x-amz-date", auth)
        mixed = {"Content-Type": h["content-type"], "Host": h["host"], "X-Amz-Date": h["x-amz-date"]}
        self.assertEqual(ec2.sign("GET", "iam.amazonaws.com", "/", {"Action": "ListUsers", "Version": "2010-05-08"}, mixed, b"",
                                  "us-east-1", "iam", "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                                  "20150830T123600Z"), auth)

    def test_find_by_private_ip_and_errors(self):
        sent = []

        def fake(req, timeout):
            sent.append((req.full_url, req.data, dict(req.header_items())))
            return io.BytesIO(DESCRIBE)
        with patch.dict(os.environ, {"AWS_ACCESS_KEY_ID": "AK", "AWS_SECRET_ACCESS_KEY": "SK", "AWS_SESSION_TOKEN": "ST"}), \
             patch.object(ec2, "urlopen", side_effect=fake):
            self.assertEqual(ec2.find_by_private_ip("172.31.17.9"), {"id": "i-0abc", "state": "stopped"})
        url, body, headers = sent[0]
        self.assertEqual(url, config.EC2_ENDPOINT_URL)
        self.assertIn(b"Filter.1.Name=private-ip-address", body)
        self.assertEqual(headers["X-amz-security-token"], "ST")
        self.assertTrue(headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AK/"))

        err = b"<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>no</Message></Error></Errors></Response>"
        with patch.dict(os.environ, {"AWS_ACCESS_KEY_ID": "AK", "AWS_SECRET_ACCESS_KEY": "SK"}), \
             patch.object(ec2, "urlopen", side_effect=urllib.error.HTTPError("u", 403, "x", {}, io.BytesIO(err))), \
             self.assertRaises(ec2.Ec2Error) as ctx:
            ec2.start("i-0abc")
        self.assertEqual(ctx.exception.code, "UnauthorizedOperation")

    def test_no_role_means_no_credentials(self):
        with patch.dict(os.environ, {}, clear=False):
            for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
                os.environ.pop(k, None)
            ec2._creds_cache.clear()
            with self.assertRaises(ec2.Ec2Error) as ctx:
                ec2.credentials()
        self.assertEqual(ctx.exception.code, "NoCredentials")


class Cluster:

    def __init__(self, ec2_state="stopped", label=True, unschedulable=False, pods=None, other_ready=True, linger=0,
                 plugin_ready=True, power=True):
        self.power = power
        self.ec2_state, self.unschedulable, self.pods = ec2_state, unschedulable, list(pods or [])
        self.linger, self.plugin_ready, self.evicted = linger, plugin_ready, {}
        self.labels = {config.NODE_SCALE_POOL_LABEL: config.NODE_SCALE_POOL_VALUE} if label else {}
        self.ready_at = time.time() + 10 if ec2_state == "running" else None
        self.other_ready = other_ready
        self.calls, self.annotations, self.evict_429 = [], [], 0

    def node(self, kind, ns, name):
        ready = self.ready_at is not None and self.ec2_state == "running"
        hb = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.ready_at or 0))
        return {"metadata": {"name": name, "labels": self.labels},
                "spec": {"unschedulable": self.unschedulable},
                "status": {"addresses": [{"type": "InternalIP", "address": "172.31.17.9"}],
                           "conditions": [{"type": "Ready", "status": "True" if ready else "Unknown", "lastHeartbeatTime": hb}]}}

    def start(self, iid):
        self.calls.append("start")
        self.ec2_state = "running"
        self.ready_at = time.time() + 5

    def stop(self, iid):
        self.calls.append("stop")
        self.ec2_state = "stopped"

    def list_pods(self, namespace=None, node_name=None, **kw):
        if namespace == "kube-system":
            return [PodInfo(name="nvidia-device-plugin-x", namespace="kube-system", node_name=node_name, phase="Running",
                            ready=self.ec2_state == "running" and self.plugin_ready, owner_kind="DaemonSet")]
        for name in list(self.evicted):
            self.evicted[name] -= 1
            if self.evicted[name] < 0:
                del self.evicted[name]
                self.pods = [p for p in self.pods if p.name != name]
                self.calls.append(f"gone {name}")
        return [p for p in self.pods if p.name not in self.evicted] if not self.linger else list(self.pods)

    def evict(self, name, ns, uid=None):
        if self.evict_429:
            self.evict_429 -= 1
            raise k8s.K8sApiError("429 PDB", status=429)
        self.calls.append(f"evict {ns}/{name}")
        if self.linger:
            self.evicted[name] = self.linger
        else:
            self.pods = [p for p in self.pods if p.name != name]

    def nodes(self, path, params=None):
        return [{"metadata": {"name": "gpu-worker-01", "labels": {}}, "spec": {},
                 "status": {"allocatable": {"nvidia.com/gpu": "1"},
                            "conditions": [{"type": "Ready", "status": "True" if self.other_ready else "False"}]}}]

    def __enter__(self):
        self.stack = ExitStack()
        for target, attr, fn in (
                (workloads, "get", self.node),
                (workloads, "patch", lambda kind, ns, name, body, **kw: self.annotations.append(
                    body["metadata"]["annotations"][node_scale.STATE_ANNOTATION])),
                (ec2, "find_by_private_ip", lambda ip: {"id": "i-0abc", "state": self.ec2_state}),
                (ec2, "state", lambda iid: self.ec2_state),
                (ec2, "start", self.start), (ec2, "stop", self.stop),
                (k8s, "list_pods", self.list_pods), (k8s, "list_all", self.nodes), (k8s, "evict_pod", self.evict),
                (k8s, "cordon_node", lambda n: (self.calls.append("cordon"), setattr(self, "unschedulable", True))),
                (k8s, "uncordon_node", lambda n: (self.calls.append("uncordon"), setattr(self, "unschedulable", False)))):
            self.stack.enter_context(patch.object(target, attr, side_effect=fn))
        self.stack.enter_context(patch.object(config, "NODE_SCALE_POWER", self.power))
        self.stack.enter_context(patch.object(config, "NODE_SCALE_POLL_SECONDS", 0))
        self.stack.enter_context(patch.object(config, "NODE_SCALE_WAIT_SECONDS", 2))
        return self

    def __exit__(self, *a):
        self.stack.close()


def _pod(name, owner="ReplicaSet", phase="Running"):
    return PodInfo(name=name, namespace="aae-test", node_name="gpu-worker-02", phase=phase, owner_kind=owner, uid=f"u-{name}")


class TestScaleOut(unittest.TestCase):

    def test_starts_waits_for_ready_and_device_plugin_then_uncordons(self):
        with Cluster("stopped", unschedulable=True) as c:
            r = node_scale.run("gpu-worker-02", "out")
        self.assertEqual((r["status"], r["ec2_before"], r["ec2_after"], r["instance_id"]), ("applied", "stopped", "running", "i-0abc"))
        self.assertEqual(c.calls, ["start", "uncordon"])
        self.assertEqual(c.annotations, ["starting", "running"])
        self.assertTrue(any("GPU 장치 플러그인 Ready" in s for s in r["steps"]))

    def test_already_running_is_no_target(self):
        with Cluster("running") as c:
            r = node_scale.run("gpu-worker-02", "out")
        self.assertEqual((r["status"], c.calls), ("no_target", []))

    def test_node_without_label_is_refused(self):
        with Cluster("stopped", label=False) as c:
            r = node_scale.run("gpu-worker-01", "out")
        self.assertEqual((r["status"], c.calls), ("failed", []))
        self.assertIn("확장·축소 대상 노드가 아님", r["error"])

    def test_ready_never_comes_is_failed(self):
        with Cluster("stopped") as c, patch.object(node_scale, "_ready_since", return_value=False):
            r = node_scale.run("gpu-worker-02", "out")
        self.assertEqual(r["status"], "failed")
        self.assertIn("Node Ready", r["error"])


    def test_device_plugin_never_ready_is_failed(self):
        with Cluster("stopped", plugin_ready=False) as c:
            r = node_scale.run("gpu-worker-02", "out")
        self.assertEqual(r["status"], "failed")
        self.assertIn("장치 플러그인", r["error"])
        self.assertNotIn("uncordon", c.calls)


class TestScaleIn(unittest.TestCase):

    def test_cordons_drains_then_stops(self):
        pods = [_pod("app"), _pod("ds", owner="DaemonSet"), _pod("old", phase="Failed")]
        with Cluster("running", pods=pods) as c:
            r = node_scale.run("gpu-worker-02", "in")
        self.assertEqual((r["status"], r["ec2_after"]), ("applied", "stopped"))
        self.assertEqual(c.calls, ["cordon", "evict aae-test/app", "stop"])
        self.assertEqual(c.annotations, ["stopping", "stopped"])

    def test_refuses_when_no_other_gpu_worker_is_ready(self):
        with Cluster("running", other_ready=False) as c:
            r = node_scale.run("gpu-worker-02", "in")
        self.assertEqual((r["status"], c.calls), ("failed", []))
        self.assertIn("다른 GPU 워커", r["error"])

    def test_refuses_when_an_unmanaged_pod_would_be_lost(self):
        with Cluster("running", pods=[_pod("bare", owner="")]) as c:
            r = node_scale.run("gpu-worker-02", "in")
        self.assertEqual((r["status"], c.calls), ("failed", []))
        self.assertIn("컨트롤러 없는 Pod", r["error"])

    def test_pdb_waits_and_restores_cordon_on_timeout(self):
        with Cluster("running", pods=[_pod("app")]) as c:
            c.evict_429 = 10 ** 6
            r = node_scale.run("gpu-worker-02", "in")
        self.assertEqual(r["status"], "failed")
        self.assertEqual(c.calls, ["cordon", "uncordon"])
        self.assertIn("축출 aae-test/app", r["error"])

    def test_pdb_retries_until_eviction_is_allowed(self):
        with Cluster("running", pods=[_pod("app")]) as c:
            c.evict_429 = 2
            r = node_scale.run("gpu-worker-02", "in")
        self.assertEqual((r["status"], c.calls), ("applied", ["cordon", "evict aae-test/app", "stop"]))

    def test_stops_only_after_evicted_pods_are_gone(self):
        with Cluster("running", pods=[_pod("app")], linger=3) as c:
            r = node_scale.run("gpu-worker-02", "in")
        self.assertEqual(r["status"], "applied")
        self.assertEqual(c.calls, ["cordon", "evict aae-test/app", "gone app", "stop"])

    def test_ec2_failure_restores_cordon(self):
        with Cluster("running", pods=[_pod("app")]) as c, \
             patch.object(ec2, "stop", side_effect=ec2.Ec2Error("권한 없음", "UnauthorizedOperation")):
            r = node_scale.run("gpu-worker-02", "in")
        self.assertEqual((r["status"], r["error_code"]), ("failed", "UnauthorizedOperation"))
        self.assertEqual(c.calls[-1], "uncordon")

    def test_already_stopped_is_no_target(self):
        with Cluster("stopped") as c:
            r = node_scale.run("gpu-worker-02", "in")
        self.assertEqual((r["status"], c.calls), ("no_target", []))


class TestLogicalMode(unittest.TestCase):

    def test_scale_out_returns_node_to_service(self):
        with Cluster("running", unschedulable=True, power=False) as c, \
             patch.object(ec2, "find_by_private_ip", side_effect=AssertionError("EC2를 부르면 안 된다")):
            r = node_scale.run("gpu-worker-02", "out")
        self.assertEqual((r["status"], r["mode"], c.calls, c.annotations), ("applied", "logical", ["uncordon"], ["in-service"]))
        self.assertNotIn("instance_id", r)

    def test_scale_out_waits_for_gpu_device_plugin(self):
        with Cluster("running", unschedulable=True, power=False, plugin_ready=False) as c:
            r = node_scale.run("gpu-worker-02", "out")
        self.assertEqual((r["status"], c.calls), ("failed", []))
        self.assertIn("장치 플러그인", r["error"])

    def test_scale_out_already_in_service_is_no_target(self):
        with Cluster("running", power=False) as c:
            r = node_scale.run("gpu-worker-02", "out")
        self.assertEqual((r["status"], c.calls), ("no_target", []))

    def test_scale_in_drains_without_stopping(self):
        with Cluster("running", pods=[_pod("app")], linger=2, power=False) as c, \
             patch.object(ec2, "find_by_private_ip", side_effect=AssertionError("EC2를 부르면 안 된다")):
            r = node_scale.run("gpu-worker-02", "in")
        self.assertEqual((r["status"], r["mode"]), ("applied", "logical"))
        self.assertEqual(c.calls, ["cordon", "evict aae-test/app", "gone app"])
        self.assertEqual(c.annotations, ["draining", "out-of-service"])

    def test_scale_in_already_out_of_service_is_no_target(self):
        with Cluster("running", unschedulable=True, power=False) as c:
            r = node_scale.run("gpu-worker-02", "in")
        self.assertEqual((r["status"], c.calls, c.annotations), ("no_target", [], ["out-of-service"]))

    def test_scale_in_keeps_one_gpu_worker_in_service(self):
        with Cluster("running", power=False, other_ready=False) as c:
            r = node_scale.run("gpu-worker-02", "in")
        self.assertEqual((r["status"], c.calls), ("failed", []))

    def test_power_is_off_by_default(self):
        self.assertFalse(config.NODE_SCALE_POWER)


class TestProxyOp(unittest.TestCase):

    def test_validate_and_execute(self):
        req = {"command": "node_scale_out", "request_id": "EXEC-S", "policy_id": "POL-S", "callback_url": CB,
               "operations": [{"op": "node_scale", "ref": "gpu-worker-02/out", "node": "gpu-worker-02", "direction": "out"}]}
        proxy.validate(req)
        for bad in ({"op": "node_scale", "ref": "x", "node": "gpu-worker-02", "direction": "up"},
                    {"op": "node_scale", "ref": "x", "direction": "in"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                proxy.validate({**req, "operations": [bad]})
        with patch.object(node_scale, "run", return_value={"status": "applied", "ec2_after": "running"}) as run:
            fb = proxy.run(req)
        run.assert_called_once_with("gpu-worker-02", "out")
        self.assertEqual((fb["status"], fb["results"][0]["applied"], fb["results"][0]["ec2_after"]), ("success", True, "running"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
