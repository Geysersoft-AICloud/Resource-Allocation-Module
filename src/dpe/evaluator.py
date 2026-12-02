import logging
import threading
import time

from src import config
from src.dpe import active_anomalies, node_scaling, policy_map
from src.dpe.rules import RULE_REGISTRY, evaluate_node
from src.k8s import client as k8s
from src.models import NodeResource, PolicyCandidate, PolicyType

logger = logging.getLogger(__name__)

_ANOMALY_SENSITIVE_TYPES = {PolicyType.SCALE_IN, PolicyType.REBALANCE}

_streaks: dict[tuple[str, str], int] = {}
_streak_lock = threading.Lock()

_last_proposed: dict[tuple, float] = {}


def reset_streaks():
    with _streak_lock:
        _streaks.clear()
        _last_proposed.clear()


def _update_streaks(node_name: str, matched_rule_ids: set[str]) -> set[str]:
    ready: set[str] = set()
    with _streak_lock:
        for rule in RULE_REGISTRY:
            key = (node_name, rule.rule_id)
            if rule.rule_id in matched_rule_ids:
                _streaks[key] = _streaks.get(key, 0) + 1
                if _streaks[key] >= rule.required_samples():
                    ready.add(rule.rule_id)
            else:
                _streaks.pop(key, None)
    return ready


def _node_signature(node: NodeResource, gpu_pods: tuple[str, ...]) -> tuple:
    return (gpu_pods, node.gpu_requested, node.ready, node.unschedulable)


def _in_cooldown(node_name: str, signature: tuple, now: float) -> bool:
    last = _last_proposed.get((node_name, signature))
    return last is not None and (now - last) < config.DPE_POLICY_RECREATE_COOLDOWN_SECONDS


def _healthy_gpu_free(nodes: list[NodeResource]) -> int:
    return sum(n.gpu_free for n in nodes if n.ready and not n.unschedulable)


def evaluate_cluster() -> list[PolicyCandidate]:
    try:
        nodes = k8s.list_nodes()
    except Exception as exc:
        logger.error("dpe_cluster_eval_failed: k8s list_nodes error: %s", exc)
        return []

    gpu_nodes = [n for n in nodes if n.gpu_allocatable > 0]
    gpu_pods_by_node = _enrich_gpu_requested(gpu_nodes)
    now = time.time()
    logger.info(
        "dpe_evaluate_cluster gpu_nodes=%d cordoned=%d healthy_gpu_free=%d",
        len(gpu_nodes),
        sum(1 for n in gpu_nodes if n.unschedulable),
        _healthy_gpu_free(gpu_nodes),
    )

    all_candidates: list[PolicyCandidate] = []
    signatures: dict[str, tuple] = {}
    for node in gpu_nodes:
        gpu_util = k8s.get_latest_gpu_utilization(node.name, minutes=5)
        candidates = evaluate_node(node, gpu_util)
        ready_rules = _update_streaks(node.name, {c.trigger_rule for c in candidates})
        signatures[node.name] = _node_signature(node, gpu_pods_by_node.get(node.name, ()))
        all_candidates.extend(
            _filter_node_candidates(node, candidates, ready_rules, signatures[node.name], now)
        )

    deduped: list[PolicyCandidate] = []
    seen_nodes: set[str | None] = set()
    for c in sorted(all_candidates, key=lambda x: x.priority):
        if c.target_node in seen_nodes:
            continue
        seen_nodes.add(c.target_node)
        _last_proposed[(c.target_node, signatures[c.target_node])] = now
        deduped.append(c if config.DPE_CONTROLLER_MODE == "target" else node_scaling.from_polling(c))

    logger.info("dpe_candidates_generated total=%d deduplicated=%d", len(all_candidates), len(deduped))
    return deduped


def _filter_node_candidates(
    node: NodeResource, candidates: list[PolicyCandidate], ready_rules: set[str],
    signature: tuple, now: float,
) -> list[PolicyCandidate]:
    kept: list[PolicyCandidate] = []
    active = [
        entry for entry in active_anomalies.snapshot(node.name)
        if policy_map.lookup(entry["anomaly_type"], entry["severity"]).holds_polling
    ]
    for candidate in candidates:
        if candidate.trigger_rule not in ready_rules:
            logger.debug(
                "dpe_policy_pending_samples rule=%s node=%s",
                candidate.trigger_rule, node.name,
            )
            continue
        if active and candidate.policy_type in _ANOMALY_SENSITIVE_TYPES:
            logger.info(
                "dpe_policy_skipped_active_anomaly rule=%s node=%s type=%s active=%d",
                candidate.trigger_rule, node.name, candidate.policy_type.value, len(active),
            )
            continue
        if _in_cooldown(node.name, signature, now):
            logger.info(
                "dpe_policy_cooldown_skipped rule=%s node=%s type=%s cooldown=%ds",
                candidate.trigger_rule, node.name, candidate.policy_type.value,
                config.DPE_POLICY_RECREATE_COOLDOWN_SECONDS,
            )
            continue
        kept.append(candidate)
    return kept


def evaluate_node_by_name(node_name: str) -> list[PolicyCandidate]:
    node = k8s.get_node(node_name)
    if not node:
        logger.warning("dpe_node_not_found node=%s", node_name)
        return []
    _enrich_gpu_requested([node])
    gpu_util = k8s.get_latest_gpu_utilization(node_name, minutes=5)
    return evaluate_node(node, gpu_util)


def _enrich_gpu_requested(nodes: list[NodeResource]) -> dict[str, tuple[str, ...]]:
    try:
        running_by_node: dict[str, list] = {}
        for pod in k8s.list_pods(namespace=None):
            if pod.phase == "Running":
                running_by_node.setdefault(pod.node_name, []).append(pod)
        gpu_pods_by_node: dict[str, tuple[str, ...]] = {}
        for node in nodes:
            running = running_by_node.get(node.name, [])
            node.gpu_requested = sum(p.gpu_requested for p in running)
            node.pod_count = len(running)
            gpu_pods_by_node[node.name] = tuple(
                sorted(f"{p.namespace}/{p.name}" for p in running if p.gpu_requested > 0)
            )
        return gpu_pods_by_node
    except Exception as exc:
        logger.warning("dpe_enrich_gpu_requested_failed: %s", exc)
        return {}
