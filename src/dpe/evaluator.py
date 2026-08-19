import logging

from src.dpe.rules import evaluate_node
from src.k8s import client as k8s
from src.models import NodeResource, PolicyCandidate

logger = logging.getLogger(__name__)


def evaluate_cluster() -> list[PolicyCandidate]:
    """GPU 노드 전체 평가. 같은 (node, policy_type)은 priority 높은 것 하나만 남긴다."""
    try:
        nodes = k8s.list_nodes()
    except Exception as exc:
        logger.error("dpe_cluster_eval_failed: k8s list_nodes error: %s", exc)
        return []

    gpu_nodes = [n for n in nodes if n.gpu_allocatable > 0]
    logger.info("dpe_evaluate_cluster gpu_nodes=%d", len(gpu_nodes))

    _enrich_gpu_requested(gpu_nodes)

    all_candidates: list[PolicyCandidate] = []
    for node in gpu_nodes:
        gpu_util = k8s.get_latest_gpu_utilization(node.name, minutes=5)
        candidates = evaluate_node(node, gpu_util)
        all_candidates.extend(candidates)

    seen: set[tuple] = set()
    deduped: list[PolicyCandidate] = []
    for c in sorted(all_candidates, key=lambda x: x.priority):
        key = (c.target_node, c.policy_type)
        if key not in seen:
            seen.add(key)
            deduped.append(c)

    logger.info("dpe_candidates_generated total=%d deduplicated=%d", len(all_candidates), len(deduped))
    return deduped


def evaluate_node_by_name(node_name: str) -> list[PolicyCandidate]:
    node = k8s.get_node(node_name)
    if not node:
        logger.warning("dpe_node_not_found node=%s", node_name)
        return []
    _enrich_gpu_requested([node])
    gpu_util = k8s.get_latest_gpu_utilization(node_name, minutes=5)
    return evaluate_node(node, gpu_util)


def _enrich_gpu_requested(nodes: list[NodeResource]):
    # list_nodes()는 allocatable만 준다. Pod limits 합산해서 gpu_requested 채움. 실패해도 평가는 진행
    try:
        node_map = {n.name: n for n in nodes}
        for node in nodes:
            pods = k8s.list_pods(namespace="default", node_name=node.name)
            running_pods = [p for p in pods if p.phase == "Running"]
            node.gpu_requested = sum(p.gpu_requested for p in running_pods)
            node.pod_count = len(running_pods)
    except Exception as exc:
        logger.warning("dpe_enrich_gpu_requested_failed: %s", exc)
