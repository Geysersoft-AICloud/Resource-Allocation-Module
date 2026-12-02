#!/usr/bin/env python3
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import base64
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from src import config
from src.k8s import client as k8s, workloads
from src.proxy import node_commands as nc, node_exec, server as proxy

CB = "http://127.0.0.1:18082/feedback/orchestrator"
NODE = {"metadata": {"name": "gpu-worker-02", "labels": {}}}
CP_NODE = {"metadata": {"name": "k3s-control", "labels": {"node-role.kubernetes.io/control-plane": ""}}}


def _req(ops):
    return {"command": "doc_steps", "request_id": "EXEC-N", "policy_id": "POL-N", "callback_url": CB, "operations": ops}


class TestAllowlist(unittest.TestCase):

    @unittest.skipUnless(shutil.which("dash"), "dash 없음")
    def test_every_script_is_valid_posix_sh(self):
        for cid, cmd in nc.COMMANDS.items():
            with self.subTest(cid):
                r = subprocess.run(["dash", "-n", "-c", nc.script(cmd)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_params_are_checked_and_passed_as_positional_args(self):
        cmd, args = nc.build("gpu-query", {"gpu": "0", "display": "ECC"})
        self.assertEqual(args, ["0", "ECC"])
        self.assertIn('"$1"', cmd.script)
        self.assertEqual(nc.build("cfs-throttle", {})[1], [""])
        bad = [("rm-rf", {}), ("gpu-query", {"gpu": "0"}), ("gpu-query", {"gpu": "0; reboot", "display": "ECC"}),
               ("gpu-query", {"gpu": "0", "display": "ECC", "extra": "x"}), ("smart", {"device": "../etc/passwd"}),
               ("ionice", {"pid": "$(id)"}), ("probe-check", {"ip": "10.0.0.1", "port": "80", "path": "/x y"}),
               ("net-quality", {"ip": "300.1.1.1"}), ("io-scheduler", {"nvme": "sda"}), ("gpu-smi", "not a dict")]
        for cid, params in bad:
            with self.subTest(cid=cid, params=params), self.assertRaises(ValueError):
                nc.build(cid, params)

    def test_every_catalog_command_exists(self):
        catalog = {"gpu-smi", "gpu-query", "gpu-bug-report", "gpu-proftest", "pci-link", "dmesg-grep", "mem-status",
                   "swap-status", "top-mem", "top-cpu", "ctx-switch", "cfs-throttle", "pod-usage", "io-stat", "io-top",
                   "disk-usage", "disk-growth", "inode-dirs", "open-files", "smart", "emptydir-usage", "volume-df",
                   "bond-status", "net-top", "route-fw", "net-quality", "kubelet-status", "kubelet-cpu", "crictl-health",
                   "kubelet-cert", "probe-check", "dns-check", "py-spy", "journal-vacuum", "image-prune",
                   "orphan-podlogs", "tmp-clean", "drop-caches", "exited-rm", "ionice", "io-scheduler", "kubelet-restart",
                   "containerd-restart", "nic-retry", "nic-ring", "logrotate-daily", "tmp-clean-cron", "max-pods", "inventory"}
        self.assertEqual(set(nc.COMMANDS), catalog)

    def test_orphan_cleanup_refuses_when_live_list_is_empty(self):
        self.assertIn("지우지 않는다", nc.COMMANDS["orphan-podlogs"].script)


@unittest.skipUnless(shutil.which("dash"), "dash 없음")
class TestWrapper(unittest.TestCase):

    def _sh(self, script, *args):
        env = {"PATH": os.environ["PATH"], "AAE_SCRIPT": script, "AAE_NSENTER": "0", "AAE_API": "", "POD_NAME": "p"}
        return subprocess.run(["dash", "-n", "-c", nc.WRAPPER], capture_output=True, text=True), \
            subprocess.run(["dash", "-c", nc.WRAPPER, "aae-exec", *args], capture_output=True, text=True, env=env)

    def test_passes_args_output_and_exit_code_through(self):
        syntax, r = self._sh('echo "인자 $1 $2"; echo err >&2; exit 3', "a b", "$(id)")
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertEqual(r.returncode, 3)
        self.assertEqual(r.stdout, "인자 a b $(id)\nerr\n")

    @unittest.skipUnless(shutil.which("wget"), "wget 없음")
    def test_upload_failure_reason_goes_to_termination_message(self):
        with tempfile.TemporaryDirectory() as d:
            token, term = os.path.join(d, "token"), os.path.join(d, "termination")
            open(token, "w").write("t")
            env = {"PATH": os.environ["PATH"], "AAE_SCRIPT": "echo 진단 출력; exit 0", "AAE_NSENTER": "0", "POD_NAME": "p",
                   "AAE_API": "http://127.0.0.1:9", "AAE_NS": "aae-node-exec", "AAE_TOKEN": token, "AAE_TERMINATION": term}
            r = subprocess.run(["dash", "-c", nc.WRAPPER, "aae-exec"], capture_output=True, text=True, env=env)
            first, *rest = open(term).read().splitlines()
        self.assertEqual(r.returncode, 0)
        self.assertTrue(first.startswith("(출력 업로드 실패:"), first)
        self.assertEqual(rest, ["진단 출력"])
        self.assertIn("(출력 업로드 실패:", r.stdout)

    def test_upload_is_configmap_of_tail_to_api(self):
        self.assertIn('"$AAE_API/api/v1/namespaces/$AAE_NS/configmaps"', nc.WRAPPER)
        self.assertIn("tail -c 65536", nc.WRAPPER)
        self.assertIn("/dev/termination-log", nc.WRAPPER)


class TestManifest(unittest.TestCase):

    def test_pod_is_one_off_privileged_on_that_node(self):
        cmd, args = nc.build("ionice", {"pid": "1234"})
        m = node_exec.manifest("gpu-worker-02", "ionice", cmd, args, "EXEC-1")
        spec, c = m["spec"], m["spec"]["containers"][0]
        env = {e["name"]: e.get("value") for e in c["env"]}
        self.assertEqual((m["metadata"]["namespace"], spec["nodeName"], spec["restartPolicy"]),
                         (config.NODE_EXEC_NAMESPACE, "gpu-worker-02", "Never"))
        self.assertTrue(spec["hostPID"] and spec["hostNetwork"] and c["securityContext"]["privileged"])
        self.assertEqual(spec["serviceAccountName"], config.NODE_EXEC_SERVICE_ACCOUNT)
        self.assertEqual(m["metadata"]["labels"][node_exec.LABEL], "true")
        self.assertEqual(spec["tolerations"], [{"operator": "Exists"}])
        self.assertEqual(spec["activeDeadlineSeconds"], cmd.timeout + 30)
        self.assertEqual(c["command"], ["/bin/sh", "-c", nc.WRAPPER, "aae-exec", "1234"])
        self.assertEqual((env["AAE_SCRIPT"], env["AAE_NSENTER"], env["AAE_NS"]), (nc.script(cmd), "1", config.NODE_EXEC_NAMESPACE))
        self.assertNotIn("1234", env["AAE_SCRIPT"])

    def test_busybox_only_commands_skip_nsenter(self):
        cmd, args = nc.build("dns-check", {"fqdn": "web-0.web.aae-test.svc.cluster.local"})
        m = node_exec.manifest("gpu-worker-02", "dns-check", cmd, args, "EXEC-1")
        env = {e["name"]: e.get("value") for e in m["spec"]["containers"][0]["env"]}
        self.assertEqual(env["AAE_NSENTER"], "0")
        self.assertEqual(m["spec"]["dnsPolicy"], "ClusterFirstWithHostNet")


@patch.object(config, "NODE_EXEC_POLL_SECONDS", 0)
class TestRun(unittest.TestCase):

    def _run(self, pods, log="out", node=NODE, command_id="mem-status", params=None, cm=None):
        seq = iter(pods)
        last = {}

        def get(kind, ns, name):
            nonlocal last
            if kind == "Node":
                return node
            if kind == "ConfigMap":
                return cm
            last = next(seq, last)
            return last
        pod_log = {"side_effect": log} if isinstance(log, Exception) else {"return_value": log}
        with patch.object(workloads, "get", side_effect=get), \
             patch.object(k8s, "create_pod", return_value={"metadata": {"name": "aae-exec-abc"}}) as create, \
             patch.object(k8s, "pod_log", **pod_log), \
             patch.object(workloads, "delete") as delete_cm, \
             patch.object(k8s, "delete_pod") as delete:
            out = node_exec.run("gpu-worker-02", command_id, params, "EXEC-1")
        self.delete_cm = delete_cm
        return out, create, delete

    @staticmethod
    def _done(code, message=None):
        term = {"exitCode": code}
        if message:
            term["message"] = message
        return {"status": {"phase": "Succeeded" if code == 0 else "Failed",
                           "containerStatuses": [{"state": {"terminated": term}}]}}

    def test_exit_codes_map_to_status_and_pod_is_always_deleted(self):
        for code, status in ((0, "applied"), (3, "no_target"), (127, "not_executed"), (1, "failed")):
            with self.subTest(code=code):
                out, create, delete = self._run([{"status": {"phase": "Pending"}}, self._done(code)])
                self.assertEqual((out["status"], out["exit_code"], out["stdout"], out["pod"]),
                                 (status, code, "out", "aae-exec-abc"))
                delete.assert_called_once_with("aae-exec-abc", config.NODE_EXEC_NAMESPACE, grace_period_seconds=0)
                self.delete_cm.assert_called_once_with("ConfigMap", config.NODE_EXEC_NAMESPACE, "aae-exec-abc-out")

    def test_output_comes_from_configmap_then_log_then_termination_message(self):
        cm = {"binaryData": {"out": base64.b64encode("업로드한 출력".encode()).decode()}}
        out, _, _ = self._run([self._done(0, "끝부분")], log=k8s.K8sApiError("10250 막힘"), cm=cm)
        self.assertEqual((out["stdout"], out["output_source"]), ("업로드한 출력", "configmap"))
        out, _, _ = self._run([self._done(0, "끝부분")], log="로그")
        self.assertEqual((out["stdout"], out["output_source"]), ("로그", "log"))
        out, _, _ = self._run([self._done(0, "끝부분")], log=k8s.K8sApiError("10250 막힘"))
        self.assertEqual((out["stdout"], out["output_source"], out["status"]), ("끝부분", "termination_message", "applied"))

    def test_missing_output_fails_a_diagnostic_but_not_a_change(self):
        out, _, _ = self._run([self._done(0)], log=k8s.K8sApiError("10250 막힘"))
        self.assertEqual((out["status"], out["output_source"]), ("failed", "none"))
        self.assertIn("출력을 받지 못함", out["error"])
        out, _, _ = self._run([self._done(0)], log=k8s.K8sApiError("10250 막힘"), command_id="image-prune")
        self.assertEqual((out["status"], out["output_source"]), ("applied", "none"))

    def test_pod_that_never_starts_is_not_executed(self):
        with patch.object(config, "NODE_EXEC_START_TIMEOUT_SECONDS", -1):
            out, _, delete = self._run([{"status": {"phase": "Pending"}}])
        self.assertEqual(out["status"], "not_executed")
        self.assertIn("실행 기관 몫", out["reason"])
        delete.assert_called_once()

    def test_api_errors_while_waiting_are_retried(self):
        calls = iter([k8s.K8sApiError("API 서버 응답 없음"), self._done(0)])

        def get(kind, ns, name):
            if kind == "Node":
                return NODE
            if kind == "ConfigMap":
                return None
            v = next(calls)
            if isinstance(v, Exception):
                raise v
            return v
        with patch.object(workloads, "get", side_effect=get), \
             patch.object(k8s, "create_pod", return_value={"metadata": {"name": "p"}}), \
             patch.object(k8s, "pod_log", return_value="ok"), \
             patch.object(workloads, "delete"), patch.object(k8s, "delete_pod"):
            out = node_exec.run("gpu-worker-02", "kubelet-restart", None, "EXEC-1")
        self.assertEqual((out["status"], out["stdout"]), ("applied", "ok"))

    def test_control_plane_and_unknown_node_are_refused_before_creating_a_pod(self):
        out, create, _ = self._run([], node=CP_NODE, command_id="mem-status")
        self.assertEqual(out["status"], "failed")
        self.assertIn("컨트롤 플레인", out["error"])
        create.assert_not_called()
        out, create, _ = self._run([], node=None)
        self.assertIn("노드 없음", out["error"])
        create.assert_not_called()

    def test_sweep_deletes_only_old_pods_and_configmaps(self):
        items = [{"metadata": {"name": "old", "creationTimestamp": "2000-01-01T00:00:00Z"}},
                 {"metadata": {"name": "new", "creationTimestamp": "2999-01-01T00:00:00Z"}}]
        with patch.object(k8s, "list_all", return_value=items), patch.object(k8s, "delete_pod") as delete, \
             patch.object(workloads, "delete") as delete_cm:
            self.assertEqual(node_exec.sweep(), 2)
        delete.assert_called_once_with("old", config.NODE_EXEC_NAMESPACE, grace_period_seconds=0)
        delete_cm.assert_called_once_with("ConfigMap", config.NODE_EXEC_NAMESPACE, "old")


class TestNewOperations(unittest.TestCase):

    def test_validate_accepts_and_refuses(self):
        ok = [{"op": "node_exec", "ref": "n/c", "node": "gpu-worker-02", "command_id": "gpu-query",
               "params": {"gpu": "0", "display": "POWER"}},
              {"op": "delegate", "ref": "d", "category": "클라우드", "step": "#7-3"},
              {"op": "approve", "ref": "csr", "name": "csr-1", "node": "gpu-worker-02"},
              {"op": "create", "ref": "j", "namespace": "aae-test", "kind": "Job", "body": {"metadata": {"name": "j"}}},
              {"op": "delete", "ref": "s", "namespace": "aae-test", "kind": "StatefulSet", "name": "s", "propagation": "Orphan"},
              {"op": "patch", "ref": "c", "namespace": "aae-test", "kind": "CronJob", "name": "c", "body": {"spec": {}}},
              {"op": "create", "ref": "ds", "namespace": config.IMAGE_PREPULL_NAMESPACE, "kind": "DaemonSet",
               "body": {"metadata": {"name": "prepull"}}}]
        proxy.validate(_req(ok))
        bad = [{"op": "node_exec", "ref": "x", "node": "gpu-worker-02", "command_id": "bash", "params": {}},
               {"op": "node_exec", "ref": "x", "node": "Bad Node", "command_id": "mem-status"},
               {"op": "delete", "ref": "x", "namespace": "aae-test", "kind": "StatefulSet", "name": "s"},
               {"op": "delete", "ref": "x", "namespace": "aae-test", "kind": "Deployment", "name": "d"},
               {"op": "create", "ref": "x", "namespace": "gpu-demo", "kind": "DaemonSet", "body": {"metadata": {}}},
               {"op": "create", "ref": "x", "namespace": config.NODE_EXEC_NAMESPACE, "kind": "DaemonSet",
                "body": {"metadata": {}}},
               {"op": "create", "ref": "x", "namespace": "aae-test", "kind": "Pod", "body": {"metadata": {}}},
               {"op": "patch", "ref": "x", "namespace": "ns", "kind": "Secret", "name": "s", "body": {}},
               {"op": "delegate", "ref": "x", "category": "클라우드"},
               {"op": "approve", "ref": "x", "name": "csr-1"}]
        for op in bad:
            with self.subTest(op=op), self.assertRaises(ValueError):
                proxy.validate(_req([op]))

    def test_delegate_only_request_reports_not_executed(self):
        fb = proxy.run(_req([{"op": "delegate", "ref": "d", "category": "클라우드", "step": "#7-3", "doc_step": "#7-3"}]))
        self.assertEqual(fb["status"], "not_executed")
        r = fb["results"][0]
        self.assertEqual((r["status"], r["applied"], r["reason"], r["doc_step"]), ("not_executed", False, proxy.DELEGATED, "#7-3"))

    def test_mixed_results_and_counts(self):
        ops = [{"op": "node_exec", "ref": "a", "node": "gpu-worker-02", "command_id": "exited-rm"},
               {"op": "node_exec", "ref": "b", "node": "gpu-worker-02", "command_id": "image-prune"}]
        results = [{"status": "no_target", "exit_code": 3, "stdout": "없음"}, {"status": "applied", "exit_code": 0, "stdout": "ok"}]
        with patch.object(node_exec, "run", side_effect=results) as run:
            fb = proxy.run(_req(ops))
        run.assert_any_call("gpu-worker-02", "exited-rm", None, "EXEC-N")
        self.assertEqual((fb["status"], [r["applied"] for r in fb["results"]]), ("success", [True, True]))
        self.assertEqual(fb["detail"], "1/2건 실행, 대상 없음 1건")

    def test_csr_is_approved_only_for_that_node_and_kubelet_signer(self):
        csr = {"metadata": {"name": "csr-1"}, "spec": {"username": "system:node:gpu-worker-02",
                                                       "signerName": "kubernetes.io/kubelet-serving"}, "status": {}}
        calls = []

        def req(method, path, body=None, content_type=None):
            calls.append((method, path))
            return dict(csr, spec=dict(csr["spec"])) if method == "GET" else {}
        with patch.object(k8s, "_request", side_effect=req):
            r = proxy.execute_op({"op": "approve", "ref": "c", "name": "csr-1", "node": "gpu-worker-02"})
            self.assertEqual(r["status"], "applied")
            self.assertEqual(calls[-1], ("PUT", "/apis/certificates.k8s.io/v1/certificatesigningrequests/csr-1/approval"))
            r = proxy.execute_op({"op": "approve", "ref": "c", "name": "csr-1", "node": "gpu-worker-01"})
        self.assertEqual(r["status"], "failed")
        self.assertIn("요청자", r["error"])
        for change, word in (({"spec": dict(csr["spec"], signerName="kubernetes.io/kube-apiserver-client")}, "signer"),
                             ({"status": {"conditions": [{"type": "Denied"}]}}, "이미 결정")):
            with self.subTest(word), patch.object(k8s, "_request", return_value=dict(csr, **change)) as req:
                r = proxy.execute_op({"op": "approve", "ref": "c", "name": "csr-1", "node": "gpu-worker-02"})
                self.assertEqual(r["status"], "failed")
                self.assertIn(word, r["error"])
                self.assertEqual(req.call_count, 1)

    def test_create_and_delete_paths(self):
        with patch.object(k8s, "_request", return_value={"metadata": {"name": "manual-1"}}) as req:
            r = proxy.execute_op({"op": "create", "ref": "j", "namespace": "aae-test", "kind": "Job",
                                  "body": {"metadata": {"name": "manual-1"}}})
            self.assertEqual((r["status"], r["name"]), ("applied", "manual-1"))
            self.assertEqual(req.call_args[0][:2], ("POST", "/apis/batch/v1/namespaces/aae-test/jobs"))
            proxy.execute_op({"op": "delete", "ref": "s", "namespace": "aae-test", "kind": "StatefulSet", "name": "web",
                              "propagation": "Orphan"})
            method, path, body = req.call_args[0][:3]
        self.assertEqual((method, path, body["propagationPolicy"]),
                         ("DELETE", "/apis/apps/v1/namespaces/aae-test/statefulsets/web", "Orphan"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
