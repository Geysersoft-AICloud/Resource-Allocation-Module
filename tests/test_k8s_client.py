from urllib.parse import urlparse
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import io
import json
import unittest
import urllib.error
from unittest.mock import patch

from src import config as _config
from src.k8s import client
from src.k8s.client import K8sApiError


_NODES = {
    "items": [
        {
            "metadata": {"name": "gpu-worker-01"},
            "spec": {},
            "status": {
                "allocatable": {"cpu": "8", "memory": "31Gi", "nvidia.com/gpu": "1"},
                "conditions": [{"type": "Ready", "status": "True"}],
            },
        },
        {
            "metadata": {"name": "gpu-worker-02"},
            "spec": {"unschedulable": True},
            "status": {
                "allocatable": {"cpu": "8", "memory": "31Gi", "nvidia.com/gpu": "bogus"},
                "conditions": [{"type": "Ready", "status": "False"}],
            },
        },
    ]
}

_PODS = {
    "items": [
        {
            "metadata": {"name": "train-abc", "namespace": "ml", "uid": "u1",
                         "ownerReferences": [{"kind": "ReplicaSet", "name": "train-7f", "controller": True}]},
            "spec": {"nodeName": "gpu-worker-01",
                     "containers": [{"resources": {"limits": {"nvidia.com/gpu": "1"}}}, {"resources": {}}]},
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
        },
        {
            "metadata": {"name": "bare", "namespace": "ml", "uid": "u2",
                         "deletionTimestamp": "2026-09-16T00:01:00Z"},
            "spec": {"nodeName": "gpu-worker-01", "containers": [{"resources": {"limits": {"nvidia.com/gpu": "x"}}}]},
            "status": {"phase": "Running"},
        },
    ]
}


class _FakeResponse(io.BytesIO):
    def __init__(self, body: bytes, status: int = 200):
        super().__init__(body)
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class TestParsing(unittest.TestCase):

    @patch("src.k8s.client._request", return_value=_NODES)
    def test_list_nodes(self, mock_req):
        nodes = client.list_nodes()
        mock_req.assert_called_once_with("GET", "/api/v1/nodes?limit=500")
        self.assertEqual([n.name for n in nodes], ["gpu-worker-01", "gpu-worker-02"])
        self.assertEqual((nodes[0].ready, nodes[0].gpu_allocatable, nodes[0].unschedulable), (True, 1, False))
        self.assertEqual((nodes[1].ready, nodes[1].gpu_allocatable, nodes[1].unschedulable), (False, 0, True))

    @patch("src.k8s.client._request", return_value=_PODS)
    def test_list_pods_all_namespaces(self, mock_req):
        pods = client.list_pods(namespace=None, node_name="gpu-worker-01")
        mock_req.assert_called_once_with(
            "GET", "/api/v1/pods?fieldSelector=spec.nodeName%3Dgpu-worker-01&limit=500")
        train, bare = pods
        self.assertEqual((train.namespace, train.gpu_requested, train.uid), ("ml", 1, "u1"))
        self.assertEqual((train.owner_kind, train.owner_name, train.ready, train.deleting),
                         ("ReplicaSet", "train-7f", True, False))
        self.assertEqual((bare.owner_kind, bare.ready, bare.deleting, bare.gpu_requested), ("", False, True, 0))

    @patch("src.k8s.client._request", return_value=_PODS)
    def test_list_pods_namespaced_path(self, mock_req):
        client.list_pods(namespace="ml")
        mock_req.assert_called_once_with("GET", "/api/v1/namespaces/ml/pods?limit=500")

    @patch("src.k8s.client._request", return_value=_PODS)
    def test_list_pods_node_and_label_selector(self, mock_req):
        client.list_pods(namespace="kube-system", node_name="w1", label_selector="k8s-app=cilium")
        mock_req.assert_called_once_with(
            "GET", "/api/v1/namespaces/kube-system/pods?fieldSelector=spec.nodeName%3Dw1"
                   "&labelSelector=k8s-app%3Dcilium&limit=500")

    @patch("src.k8s.client._request")
    def test_list_follows_continue_token(self, mock_req):
        mock_req.side_effect = [
            {"items": [_PODS["items"][0]], "metadata": {"continue": "tok-2"}},
            {"items": [_PODS["items"][1]], "metadata": {}},
        ]
        with patch.object(_config, "K8S_LIST_LIMIT", 1):
            pods = client.list_pods(namespace="ml")
        self.assertEqual([p.name for p in pods], ["train-abc", "bare"])
        self.assertEqual(mock_req.call_args_list[1][0][1], "/api/v1/namespaces/ml/pods?limit=1&continue=tok-2")

    @patch("src.k8s.client._request")
    def test_404_by_status_returns_none(self, mock_req):
        mock_req.side_effect = K8sApiError("K8s API 404 GET /api/v1/nodes/x: not found", status=404)
        self.assertIsNone(client.get_node("x"))
        self.assertIsNone(client.get_pod("x", "ml"))

    @patch("src.k8s.client._request")
    def test_404_text_in_other_error_is_not_not_found(self, mock_req):
        mock_req.side_effect = K8sApiError("K8s API 500: upstream returned 404", status=500)
        with self.assertRaises(K8sApiError):
            client.get_node("x")
        with self.assertRaises(K8sApiError):
            client.get_pod("x", "ml")

    @patch("src.k8s.client._request", return_value=_PODS["items"][0])
    def test_get_pod_parses(self, mock_req):
        pod = client.get_pod("train-abc", "ml")
        mock_req.assert_called_once_with("GET", "/api/v1/namespaces/ml/pods/train-abc")
        self.assertEqual((pod.owner_kind, pod.owner_name, pod.node_name), ("ReplicaSet", "train-7f", "gpu-worker-01"))


class TestRequests(unittest.TestCase):

    @patch("src.k8s.client.urllib.request.urlopen")
    def test_patch_uses_strategic_merge_content_type(self, mock_urlopen):
        mock_urlopen.return_value = _FakeResponse(b"{}")
        client.cordon_node("gpu-worker-01")
        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.get_method(), "PATCH")
        self.assertEqual(req.get_header("Content-type"), "application/strategic-merge-patch+json")
        self.assertEqual(json.loads(req.data.decode()), {"spec": {"unschedulable": True}})

    @patch("src.k8s.client.urllib.request.urlopen")
    def test_json_patch_content_type(self, mock_urlopen):
        mock_urlopen.return_value = _FakeResponse(b"{}")
        client._request("PATCH", "/apis/apps/v1/namespaces/ns/deployments/d", [{"op": "replace"}],
                        content_type="application/json-patch+json")
        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.get_header("Content-type"), "application/json-patch+json")
        self.assertEqual(json.loads(req.data.decode()), [{"op": "replace"}])

    @patch("src.k8s.client.urllib.request.urlopen")
    def test_evict_uses_eviction_subresource(self, mock_urlopen):
        mock_urlopen.return_value = _FakeResponse(b"{}")
        client.evict_pod("p", "ns", uid="u1")
        req = mock_urlopen.call_args[0][0]
        self.assertEqual((req.get_method(), urlparse(req.full_url).path), ("POST", "/api/v1/namespaces/ns/pods/p/eviction"))
        body = json.loads(req.data.decode())
        self.assertEqual((body["kind"], body["metadata"], body["deleteOptions"]),
                         ("Eviction", {"name": "p", "namespace": "ns"}, {"preconditions": {"uid": "u1"}}))

    @patch("src.k8s.client.urllib.request.urlopen")
    def test_delete_with_uid_precondition(self, mock_urlopen):
        mock_urlopen.return_value = _FakeResponse(b"")
        client.delete_pod("p", "ns", uid="u1")
        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.get_method(), "DELETE")
        self.assertEqual(json.loads(req.data.decode())["preconditions"], {"uid": "u1"})

    @patch("src.k8s.client.urllib.request.urlopen")
    def test_delete_with_grace_period_0(self, mock_urlopen):
        mock_urlopen.side_effect = lambda *a, **kw: _FakeResponse(b"")
        client.delete_pod("p", "ns", uid="u1", grace_period_seconds=0)
        body = json.loads(mock_urlopen.call_args[0][0].data.decode())
        self.assertEqual((body["preconditions"], body["gracePeriodSeconds"]), ({"uid": "u1"}, 0))
        client.delete_pod("p", "ns", uid="u1")
        self.assertNotIn("gracePeriodSeconds", json.loads(mock_urlopen.call_args[0][0].data.decode()))

    @patch("src.k8s.client.urllib.request.urlopen")
    def test_http_error_has_status_and_no_token(self, mock_urlopen):
        mock_urlopen.side_effect = urllib.error.HTTPError(
            "https://x", 415, "Unsupported Media Type", {}, io.BytesIO(b"unsupported"))
        with patch.object(_config, "K8S_TOKEN", "tok-secret-value"):
            with self.assertRaises(K8sApiError) as ctx:
                client.uncordon_node("gpu-worker-01")
        self.assertEqual(ctx.exception.status, 415)
        self.assertNotIn("tok-secret-value", str(ctx.exception))

    @patch("src.k8s.client.urllib.request.urlopen", side_effect=TimeoutError("timed out"))
    def test_socket_timeout_becomes_k8s_api_error(self, _urlopen):
        with self.assertRaises(K8sApiError) as ctx:
            client.get_node("x")
        self.assertIsNone(ctx.exception.status)


if __name__ == "__main__":
    unittest.main(verbosity=2)
