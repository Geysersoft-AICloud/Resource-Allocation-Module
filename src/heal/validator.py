import logging
import time

from src import config
from src.k8s import client as k8s
from src.heal import pod_actions, reasons, workload_actions
from src.models import ExecutionResult, HealStatus, PolicyType, utc_now_str

logger = logging.getLogger(__name__)

_EVICT_TYPES = {PolicyType.NODE_DRAIN, PolicyType.IDLE_POD_EVICT, PolicyType.LOW_PRIORITY_EVICT}
_NODE_SCALE_TYPES = {PolicyType.NODE_SCALE_OUT, PolicyType.NODE_SCALE_IN}


def verify(result: ExecutionResult) -> ExecutionResult:
    result.verified_at = utc_now_str()

    if result.status != HealStatus.SUCCESS:
        logger.info("verify_skipped exec_id=%s status=%s", result.execution_id, result.status.value)
        return result

    policy = result.policy
    node_name = policy.target_node

    if result.result.get("awaiting_feedback"):
        result.result["verify_note"] = "awaiting_orchestrator_feedback"
        return result

    if policy.policy_type in {
        PolicyType.MONITOR_ONLY,
        PolicyType.SCALE_OUT,
        PolicyType.REBALANCE,
        PolicyType.SCALE_IN,
    }:
        result.status = HealStatus.VERIFIED
        result.result["verified"] = True
        result.result["verify_note"] = "no_state_change_expected"
        return result

    if policy.policy_type == PolicyType.POD_RESTART:
        return _verify_pod_restart(result)

    if policy.policy_type == PolicyType.NODE_CORDON:
        return _verify_node_cordon(result, node_name)

    if policy.policy_type == PolicyType.NODE_UNCORDON:
        return _verify_node_uncordon(result, node_name)

    if policy.policy_type in _NODE_SCALE_TYPES:
        return _verify_node_scale(result, node_name)

    if policy.policy_type in pod_actions.TYPES or policy.policy_type in _EVICT_TYPES:
        return _verify_pod_action(result)

    if policy.policy_type == PolicyType.IMAGE_PREPULL:
        return _verify_prepull(result)

    if policy.policy_type in workload_actions.TYPES:
        return _verify_workload_action(result)

    result.status = HealStatus.VERIFIED
    result.result["verified"] = True
    return result


def _verify_pod_restart(result):
    if result.result.get("mode") == "none":
        result.status = HealStatus.VERIFIED
        result.result["verified"] = True
        result.result["verify_note"] = "no_state_change_expected"
        return result
    old_uid = result.result.get("deleted_pod_uid")
    owner_kind = result.result.get("owner_kind")
    owner_name = result.result.get("owner_name")
    namespace = result.result.get("namespace", config.K8S_DEFAULT_NAMESPACE)

    if not old_uid or not owner_name:
        result.result["verified"] = False
        result.result["verify_warning"] = reasons.format_reason(
            reasons.VERIFY_NO_UID, "삭제한 Pod의 UID/owner가 없어 검증할 수 없다")
        logger.warning("verify_pod_restart_no_uid exec_id=%s", result.execution_id)
        return result

    deadline = time.time() + config.HEAL_VERIFY_TIMEOUT_SECONDS
    polled_ok = False

    while True:
        try:
            pods = k8s.list_pods(namespace=namespace)
            polled_ok = True

            if any(p.uid == old_uid for p in pods):
                logger.debug("verify_old_pod_still_present exec_id=%s", result.execution_id)
            else:
                replacements = [
                    p for p in pods
                    if p.uid != old_uid
                    and p.owner_kind == owner_kind
                    and p.owner_name == owner_name
                    and p.ready
                    and not p.deleting
                ]
                if replacements:
                    result.status = HealStatus.VERIFIED
                    result.result["verified"] = True
                    result.result["replacement_pods"] = [p.name for p in replacements]
                    logger.info(
                        "verify_pod_restart_ok owner=%s/%s replacements=%s",
                        owner_kind, owner_name, [p.name for p in replacements],
                    )
                    return result

        except Exception as exc:
            logger.warning("verify_poll_error: %s", exc)

        if time.time() >= deadline:
            break
        logger.debug("verify_poll_waiting exec_id=%s", result.execution_id)
        time.sleep(config.HEAL_VERIFY_POLL_SECONDS)

    if not polled_ok:
        return _inconclusive(result)
    result.result["verified"] = False
    result.result["verify_warning"] = reasons.format_reason(
        reasons.VERIFY_TIMEOUT, "교체 Pod가 제한 시간 안에 Ready가 되지 않았다")
    logger.warning("verify_timeout exec_id=%s", result.execution_id)
    return result


def _verify_node_cordon(result, node_name):
    if result.result.get("mode") == "none":
        result.status = HealStatus.VERIFIED
        result.result["verified"] = True
        result.result["verify_note"] = "no_state_change_expected"
        return result
    deadline = time.time() + config.HEAL_VERIFY_TIMEOUT_SECONDS
    polled_ok = False

    while True:
        try:
            node = k8s.get_node(node_name or "")
            polled_ok = True
            if node is not None and node.unschedulable:
                result.status = HealStatus.VERIFIED
                result.result["verified"] = True
                logger.info("verify_node_cordon_ok node=%s", node_name)
                return result
        except Exception as exc:
            logger.warning("verify_poll_error: %s", exc)

        if time.time() >= deadline:
            break
        logger.debug("verify_poll_waiting exec_id=%s", result.execution_id)
        time.sleep(config.HEAL_VERIFY_POLL_SECONDS)

    if not polled_ok:
        return _inconclusive(result)
    result.result["verified"] = False
    result.result["verify_warning"] = reasons.format_reason(
        reasons.VERIFY_TIMEOUT, "제한 시간 안에 노드 cordon을 확인하지 못했다")
    logger.warning("verify_timeout exec_id=%s node=%s", result.execution_id, node_name)
    return result


def _verify_node_uncordon(result, node_name):
    if result.result.get("mode") != "live":
        result.status = HealStatus.VERIFIED
        result.result["verified"] = True
        result.result["verify_note"] = "no_state_change_expected"
        return result
    deadline = time.time() + config.HEAL_VERIFY_TIMEOUT_SECONDS
    polled_ok = False
    while True:
        try:
            node = k8s.get_node(node_name or "")
            polled_ok = True
            if node is not None and not node.unschedulable:
                result.status = HealStatus.VERIFIED
                result.result["verified"] = True
                return result
        except Exception as exc:
            logger.warning("verify_poll_error: %s", exc)
        if time.time() >= deadline:
            break
        time.sleep(config.HEAL_VERIFY_POLL_SECONDS)
    if not polled_ok:
        return _inconclusive(result)
    result.result["verified"] = False
    result.result["verify_warning"] = reasons.format_reason(
        reasons.VERIFY_TIMEOUT, f"제한 시간 안에 노드 {node_name}의 uncordon을 확인하지 못했다")
    return result


def _verify_node_scale(result, node_name):
    out = result.policy.policy_type == PolicyType.NODE_SCALE_OUT
    deadline = time.time() + config.HEAL_VERIFY_TIMEOUT_SECONDS
    polled_ok = False
    while True:
        try:
            node = k8s.get_node(node_name or "")
            polled_ok = True
            ok = node is not None and ((node.ready and not node.unschedulable) if out else node.unschedulable)
            if ok:
                result.status = HealStatus.VERIFIED
                result.result["verified"] = True
                result.result["verify_note"] = "node_in_service" if out else "node_out_of_service"
                return result
        except Exception as exc:
            logger.warning("verify_poll_error: %s", exc)
        if time.time() >= deadline:
            break
        time.sleep(config.HEAL_VERIFY_POLL_SECONDS)
    if not polled_ok:
        return _inconclusive(result)
    result.result["verified"] = False
    result.result["verify_warning"] = reasons.format_reason(
        reasons.VERIFY_TIMEOUT, f"제한 시간 안에 노드 {node_name}의 " + ("서비스 투입(Ready·배치 가능)" if out else "서비스 회수(cordon)")
        + "을 확인하지 못했다")
    return result


def _verify_pod_action(result):
    live = [t for t in result.result.get("targets", []) if t["mode"] == "live"]
    if not live:
        result.status = HealStatus.VERIFIED
        result.result["verified"] = True
        result.result["verify_note"] = "no_state_change_expected"
        return result

    restart = result.policy.policy_type == PolicyType.DAEMON_POD_RESTART
    namespaces = sorted({t["namespace"] for t in live})
    deadline = time.time() + config.HEAL_VERIFY_TIMEOUT_SECONDS
    polled_ok = False

    while True:
        try:
            pods = [p for ns in namespaces for p in k8s.list_pods(namespace=ns)]
            polled_ok = True
            uids = {p.uid for p in pods}
            replaced = {
                (p.owner_kind, p.owner_name, p.node_name)
                for p in pods if p.ready and not p.deleting
            }
            if all(
                t["uid"] not in uids
                and (not restart or (t["owner_kind"], t["owner_name"], t["node"]) in replaced)
                for t in live
            ):
                result.status = HealStatus.VERIFIED
                result.result["verified"] = True
                logger.info("verify_pod_action_ok exec_id=%s live=%d", result.execution_id, len(live))
                return result
        except Exception as exc:
            logger.warning("verify_poll_error: %s", exc)

        if time.time() >= deadline:
            break
        time.sleep(config.HEAL_VERIFY_POLL_SECONDS)

    if not polled_ok:
        return _inconclusive(result)
    result.result["verified"] = False
    result.result["verify_warning"] = reasons.format_reason(
        reasons.VERIFY_TIMEOUT,
        "지운 Pod가 사라지지 않았거나 교체 Pod가 Ready가 되지 않았다" if restart else "지운 Pod가 제한 시간 안에 사라지지 않았다")
    logger.warning("verify_timeout exec_id=%s", result.execution_id)
    return result


def _verify_workload_action(result):
    live = [t for t in result.result.get("targets", []) if t["mode"] == "live"]
    if not live:
        result.status = HealStatus.VERIFIED
        result.result["verified"] = True
        result.result["verify_note"] = "no_state_change_expected"
        return result

    rollout = any(t.get("kind") == "StatefulSet" and t.get("field") == "spec.template" for t in live)
    deadline = time.time() + (max(config.HEAL_VERIFY_TIMEOUT_SECONDS, config.ACTION_ROLLOUT_VERIFY_SECONDS) if rollout
                              else config.HEAL_VERIFY_TIMEOUT_SECONDS)
    polled_ok = False
    while True:
        try:
            ok = all(_pod_gone(t) if "pod" in t else workload_actions.check(t) for t in live)
            polled_ok = True
            if ok:
                result.status = HealStatus.VERIFIED
                result.result["verified"] = True
                logger.info("verify_workload_action_ok exec_id=%s live=%d", result.execution_id, len(live))
                return result
        except Exception as exc:
            logger.warning("verify_poll_error: %s", exc)

        if time.time() >= deadline:
            break
        time.sleep(config.HEAL_VERIFY_POLL_SECONDS)

    if not polled_ok:
        return _inconclusive(result)
    result.result["verified"] = False
    result.result["verify_warning"] = reasons.format_reason(
        reasons.VERIFY_TIMEOUT, "제한 시간 안에 StatefulSet 롤아웃이 끝나지 않았다(모든 Pod가 목표 리비전·Ready가 아님)" if rollout
        else "바꾼 값이 제한 시간 안에 객체에 보이지 않았다")
    logger.warning("verify_timeout exec_id=%s", result.execution_id)
    return result


def _verify_prepull(result):
    live = [t for t in result.result.get("targets", []) if t["mode"] == "live"]
    if not live:
        result.status = HealStatus.VERIFIED
        result.result["verified"] = True
        result.result["verify_note"] = "no_state_change_expected"
        return result
    deadline = time.time() + config.ACTION_IMAGE_PREPULL_SECONDS
    polled_ok = False
    while True:
        try:
            for t in live:
                t["pulled"] = bool(t.get("pulled")) or workload_actions.check(t)
            polled_ok = True
            if all(t["pulled"] for t in live):
                result.status = HealStatus.VERIFIED
                result.result["verified"] = True
                logger.info("verify_prepull_ok exec_id=%s nodes=%d", result.execution_id, len(live))
                return result
        except Exception as exc:
            logger.warning("verify_poll_error: %s", exc)
        if time.time() >= deadline:
            break
        time.sleep(config.HEAL_VERIFY_POLL_SECONDS)
    if not polled_ok:
        return _inconclusive(result)
    missing = [str((t.get("before") or {}).get("node") or t["name"]) for t in live if not t.get("pulled")]
    result.result["verified"] = False
    result.result["verify_warning"] = reasons.format_reason(
        reasons.VERIFY_TIMEOUT, f"제한 시간 안에 이미지를 다 받지 못한 노드: {', '.join(missing)}(Job은 K8s가 멈추고 지운다)")
    logger.warning("verify_timeout exec_id=%s prepull_missing=%s", result.execution_id, missing)
    return result


def _pod_gone(target: dict) -> bool:
    return target["uid"] not in {p.uid for p in k8s.list_pods(namespace=target["namespace"])}


def _inconclusive(result):
    result.result["verified"] = None
    result.result["verify_warning"] = reasons.format_reason(
        reasons.VERIFY_INCONCLUSIVE, "검증 시간 내내 k8s를 읽지 못했다")
    logger.warning("verify_inconclusive exec_id=%s", result.execution_id)
    return result
