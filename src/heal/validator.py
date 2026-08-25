"""실행 후 k8s 상태를 다시 읽어서 조치가 먹었는지 확인."""
import logging
import time

from src import config
from src.k8s import client as k8s
from src.models import ExecutionResult, HealStatus, PolicyType, utc_now_str

logger = logging.getLogger(__name__)


def verify(result: ExecutionResult) -> ExecutionResult:
    """
    POD_RESTART → Pod Running 복구 폴링, NODE_CORDON → spec.unschedulable 확인.
    알림/기록성 정책(MONITOR_ONLY, SCALE_*, REBALANCE)은 바뀐 상태가 없으니 바로 VERIFIED.
    """
    result.verified_at = utc_now_str()

    if result.status != HealStatus.SUCCESS:
        logger.info("verify_skipped exec_id=%s status=%s", result.execution_id, result.status.value)
        return result

    policy = result.policy
    node_name = policy.target_node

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
        return _verify_pod_restart(result, node_name)

    if policy.policy_type == PolicyType.NODE_CORDON:
        return _verify_node_cordon(result, node_name)

    result.status = HealStatus.VERIFIED
    result.result["verified"] = True
    return result


def _verify_pod_restart(result, node_name):
    restarted_pod = result.result.get("restarted_pod")
    namespace = result.result.get("namespace", config.K8S_DEFAULT_NAMESPACE)
    deadline = time.time() + config.HEAL_VERIFY_TIMEOUT_SECONDS

    while time.time() < deadline:
        try:
            pods = k8s.list_pods(namespace=namespace, node_name=node_name)
            running_names = {p.name for p in pods if p.phase == "Running"}

            if restarted_pod and restarted_pod in running_names:
                result.status = HealStatus.VERIFIED
                result.result["verified"] = True
                logger.info("verify_pod_restart_ok pod=%s", restarted_pod)
                return result

            # Deployment 관리 Pod는 다른 이름으로 다시 뜨니까 Running이 하나라도 있으면 OK로 본다
            if len(running_names) > 0:
                result.status = HealStatus.VERIFIED
                result.result["verified"] = True
                result.result["running_pods"] = list(running_names)
                logger.info("verify_pod_running_ok node=%s pods=%s", node_name, list(running_names))
                return result

        except Exception as exc:
            logger.warning("verify_poll_error: %s", exc)

        logger.debug("verify_poll_waiting exec_id=%s", result.execution_id)
        time.sleep(config.HEAL_VERIFY_POLL_SECONDS)

    result.result["verified"] = False
    result.result["verify_warning"] = "pod not recovered within timeout"
    logger.warning("verify_timeout exec_id=%s", result.execution_id)
    return result


def _verify_node_cordon(result, node_name):
    deadline = time.time() + config.HEAL_VERIFY_TIMEOUT_SECONDS

    while time.time() < deadline:
        try:
            node = k8s.get_node(node_name or "")
            if node is not None and node.unschedulable:
                result.status = HealStatus.VERIFIED
                result.result["verified"] = True
                logger.info("verify_node_cordon_ok node=%s", node_name)
                return result
        except Exception as exc:
            logger.warning("verify_poll_error: %s", exc)

        logger.debug("verify_poll_waiting exec_id=%s", result.execution_id)
        time.sleep(config.HEAL_VERIFY_POLL_SECONDS)

    result.result["verified"] = False
    result.result["verify_warning"] = "node cordon not confirmed within timeout"
    logger.warning("verify_timeout exec_id=%s node=%s", result.execution_id, node_name)
    return result
