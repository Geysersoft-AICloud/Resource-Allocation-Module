"""HEAL 실행기. 승인된 PolicyCandidate를 k8s API로 실행하고 ExecutionResult를 만든다."""
import json
import logging
import uuid
from pathlib import Path

from src import config
from src.gateway import gateway
from src.k8s import client as k8s
from src.models import (
    ExecutionResult, HealStatus, PolicyCandidate, PolicyType, utc_now_str,
)

logger = logging.getLogger(__name__)


def execute(policy: PolicyCandidate) -> ExecutionResult:
    result = ExecutionResult(
        execution_id=f"EXEC-{uuid.uuid4().hex[:8]}",
        policy=policy,
        status=HealStatus.EXECUTING,
    )
    gateway.mark_executing(policy.policy_id)
    logger.info(
        "heal_execute_start exec_id=%s policy_id=%s type=%s node=%s",
        result.execution_id, policy.policy_id, policy.policy_type.value, policy.target_node,
    )

    try:
        if policy.policy_type == PolicyType.MONITOR_ONLY:
            result = _execute_monitor_only(result, policy)

        elif policy.policy_type == PolicyType.POD_RESTART:
            result = _execute_pod_restart(result, policy)

        elif policy.policy_type == PolicyType.NODE_CORDON:
            result = _execute_node_cordon(result, policy)

        elif policy.policy_type == PolicyType.SCALE_IN:
            result = _execute_scale_in(result, policy)

        elif policy.policy_type == PolicyType.SCALE_OUT:
            result = _execute_scale_out_notify(result, policy)

        elif policy.policy_type == PolicyType.REBALANCE:
            result = _execute_rebalance_notify(result, policy)

        else:
            result.status = HealStatus.SUCCESS
            result.result = {"message": f"no executor for {policy.policy_type.value}"}

    except Exception as exc:
        result.status = HealStatus.FAILED
        result.error = str(exc)
        logger.error(
            "heal_execute_error exec_id=%s policy_id=%s err=%s",
            result.execution_id, policy.policy_id, exc,
        )
        _save_failed(result)

    result.completed_at = utc_now_str()
    gateway.mark_done(policy.policy_id, result.status == HealStatus.SUCCESS)

    logger.info(
        "heal_execute_done exec_id=%s status=%s",
        result.execution_id, result.status.value,
    )
    return result


def _execute_monitor_only(result, policy):
    result.status = HealStatus.SUCCESS
    result.result = {
        "action": "monitor_only",
        "message": policy.description,
        "node": policy.target_node,
    }
    logger.warning("heal_monitor_alert node=%s desc=%s", policy.target_node, policy.description)
    return result


def _execute_pod_restart(result, policy):
    """Pod 삭제 → 컨트롤러가 재생성. target_pod 없으면 노드의 Running Pod 첫 번째."""
    pod_name = policy.target_pod
    namespace = policy.target_namespace or config.K8S_DEFAULT_NAMESPACE

    if not pod_name:
        pods = k8s.list_pods(namespace=namespace, node_name=policy.target_node)
        running = [p for p in pods if p.phase == "Running"]
        if not running:
            result.status = HealStatus.FAILED
            result.error = f"no running pod found on node={policy.target_node}"
            return result
        pod_name = running[0].name

    k8s.delete_pod(pod_name, namespace)
    result.status = HealStatus.SUCCESS
    result.result = {"restarted_pod": pod_name, "namespace": namespace}
    return result


def _execute_node_cordon(result, policy):
    # HIGH라서 여기 오면 이미 관리자 승인 통과한 것. rollback은 uncordon
    node_name = policy.target_node
    if not node_name:
        result.status = HealStatus.FAILED
        result.error = "target_node is required for node_cordon"
        return result

    k8s.cordon_node(node_name)
    result.status = HealStatus.SUCCESS
    result.result = {
        "action": "node_cordon",
        "cordoned_node": node_name,
        "rollback_action": "uncordon",
        "message": f"노드 {node_name} 신규 스케줄링이 차단되었습니다 (기존 워크로드 유지).",
    }
    logger.warning("heal_node_cordoned node=%s policy_id=%s", node_name, policy.policy_id)
    return result


def _execute_scale_in(result, policy):
    # 1차년도는 회수 후보만 뽑아서 보고. 실제 삭제는 관리자가 보고 결정
    namespace = policy.target_namespace or config.K8S_DEFAULT_NAMESPACE
    pods = k8s.list_pods(namespace=namespace, node_name=policy.target_node)
    gpu_pods = [p for p in pods if p.phase == "Running" and p.gpu_requested > 0]

    result.status = HealStatus.SUCCESS
    result.result = {
        "action": "scale_in_candidate_report",
        "message": "1차년도: 자원 축소 후보 목록 생성 (실제 실행은 관리자 확인 후)",
        "node": policy.target_node,
        "gpu_pod_candidates": [p.name for p in gpu_pods],
        "candidate_count": len(gpu_pods),
    }
    logger.info(
        "heal_scale_in_candidates node=%s count=%d pods=%s",
        policy.target_node, len(gpu_pods), [p.name for p in gpu_pods],
    )
    return result


def _execute_scale_out_notify(result, policy):
    # TODO: KETI 오케스트레이터 연동 전까지는 요청 기록만
    result.status = HealStatus.SUCCESS
    result.result = {
        "action": "scale_out_request",
        "message": "GPU 자원 확장 요청이 기록되었습니다. KETI 오케스트레이터 연동을 통해 실행됩니다.",
        "node": policy.target_node,
        "evidence": policy.evidence,
        "next_step": "KETI 오케스트레이션 API 연동 필요 (2차년도 완전 자동화 예정)",
    }
    logger.warning("heal_scale_out_request node=%s (KETI 연동 필요)", policy.target_node)
    return result


def _execute_rebalance_notify(result, policy):
    result.status = HealStatus.SUCCESS
    result.result = {
        "action": "rebalance_recommendation",
        "message": policy.description,
        "node": policy.target_node,
        "evidence": policy.evidence,
    }
    logger.info("heal_rebalance_recommendation node=%s", policy.target_node)
    return result


def rollback(result: ExecutionResult) -> ExecutionResult:
    """되돌릴 수 있는 건 현재 NODE_CORDON(uncordon)만. 나머지는 no-op."""
    policy = result.policy

    if not policy.rollback_possible:
        result.result["rollback"] = "not_applicable"
        logger.info(
            "heal_rollback_skipped exec_id=%s type=%s (rollback 불가 정책)",
            result.execution_id, policy.policy_type.value,
        )
        return result

    try:
        if policy.policy_type == PolicyType.NODE_CORDON and result.result.get("cordoned_node"):
            k8s.uncordon_node(result.result["cordoned_node"])
            result.status = HealStatus.ROLLED_BACK
            result.result["rollback"] = "uncordon_done"
            gateway.mark_rolled_back(policy.policy_id)
            logger.warning(
                "heal_rolled_back exec_id=%s node=%s (uncordon)",
                result.execution_id, result.result["cordoned_node"],
            )
        else:
            result.result["rollback"] = "no_state_change"
            logger.info(
                "heal_rollback_noop exec_id=%s type=%s",
                result.execution_id, policy.policy_type.value,
            )
    except Exception as exc:
        result.result["rollback"] = f"failed: {exc}"
        logger.error("heal_rollback_failed exec_id=%s err=%s", result.execution_id, exc)
        _save_failed(result)

    return result


def _save_failed(result: ExecutionResult):
    try:
        path = Path(config.HEAL_FAILED_ACTIONS_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(result.to_dict(), ensure_ascii=False) + "\n")
    except Exception as exc:
        logger.error("heal_save_failed_error: %s", exc)
