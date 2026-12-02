import json
import logging
import uuid
from pathlib import Path

from src import config
from src.dpe import active_anomalies, diagnosis, guidance, node_scaling, policy_map, step_policies
from src.gateway import gateway
from src.heal import orchestrated, pod_actions, reasons, workload_actions
from src.integration import notifier, orchestrator, response_store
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
    if gateway.claim_for_execution(policy.policy_id) is None:
        current = gateway.get(policy.policy_id)
        result.status = HealStatus.SKIPPED
        result.result = {"skipped": "not_executable", "status": current.status.value if current else "unknown"}
        result.completed_at = utc_now_str()
        logger.info(
            "heal_execute_skipped exec_id=%s policy_id=%s status=%s",
            result.execution_id, policy.policy_id, result.result["status"],
        )
        return result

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

        elif policy.policy_type == PolicyType.NODE_UNCORDON:
            result = _execute_node_uncordon(result, policy)

        elif policy.policy_type == PolicyType.SCALE_IN:
            result = _execute_scale_in(result, policy)

        elif policy.policy_type == PolicyType.SCALE_OUT:
            result = _execute_scale_out_notify(result, policy)

        elif policy.policy_type == PolicyType.REBALANCE:
            result = _execute_rebalance_notify(result, policy)

        elif policy.policy_type == PolicyType.DIAGNOSE:
            result = diagnosis.execute(result, policy)

        elif policy.policy_type == PolicyType.GUIDE_NOTICE:
            result = guidance.execute(result, policy)

        elif policy.policy_type in orchestrated.TYPES:
            result = orchestrated.request(result, policy)

        elif policy.policy_type in pod_actions.TYPES:
            result = pod_actions.execute(result, policy)

        elif policy.policy_type in workload_actions.DIRECT:
            result = workload_actions.execute(result, policy)

        else:
            result.status = HealStatus.SUCCESS
            result.result = {"message": f"no executor for {policy.policy_type.value}"}

    except Exception as exc:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(reasons.K8S_ERROR, str(exc))
        logger.error(
            "heal_execute_error exec_id=%s policy_id=%s err=%s",
            result.execution_id, policy.policy_id, exc,
        )

    result.completed_at = utc_now_str()
    if result.status == HealStatus.FAILED:
        _save_failed(result)
        notifier.notify_async(
            f"정책 실행 실패 {policy.policy_id}",
            f"{policy.policy_type.value} on {policy.target_node}: {result.error}",
            level="critical",
            fields={"exec_id": result.execution_id, "rule": policy.trigger_rule},
        )
    gateway.mark_done(
        policy.policy_id, result.status == HealStatus.SUCCESS, reason=result.error or "",
        execution=result.result,
    )

    logger.info(
        "heal_execute_done exec_id=%s status=%s reason=%s",
        result.execution_id, result.status.value, result.error or "-",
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
    pod_name = policy.target_pod
    namespace = policy.target_namespace or config.K8S_DEFAULT_NAMESPACE

    if not pod_name:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(
            reasons.TARGET_MISSING, "pod_restart에는 target_pod가 필요하다 (임의 Pod 선택은 제거됨)")
        logger.warning("heal_pod_restart_no_target policy_id=%s", policy.policy_id)
        return result

    if policy.action_params.get("recheck"):
        why = step_policies.recheck(policy)
        if why:
            result.status = HealStatus.SUCCESS
            result.result = {"action": "pod_restart", "pod": f"{namespace}/{pod_name}", "mode": "none",
                             "reason": reasons.format_reason(reasons.NO_CANDIDATES, why)}
            return result

    pod = k8s.get_pod(pod_name, namespace)
    if pod is None:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(reasons.POD_NOT_FOUND, f"{namespace}/{pod_name}")
        return result

    if not pod.owner_kind:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(
            reasons.POD_NO_OWNER, f"{namespace}/{pod_name} (컨트롤러가 없어 지우면 다시 뜨지 않는다)")
        logger.warning("heal_pod_restart_no_owner pod=%s namespace=%s", pod_name, namespace)
        return result

    k8s.delete_pod(pod_name, namespace, uid=pod.uid)
    result.status = HealStatus.SUCCESS
    result.result = {
        "restarted_pod": pod_name,
        "namespace": namespace,
        "deleted_pod_uid": pod.uid,
        "owner_kind": pod.owner_kind,
        "owner_name": pod.owner_name,
    }
    return result


def _execute_node_cordon(result, policy):
    node_name = policy.target_node
    if not node_name:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(reasons.TARGET_MISSING, "node_cordon에는 target_node가 필요하다")
        return result

    if policy.action_params.get("require_no_gpu_pods"):
        busy = node_scaling.running_gpu_pods(node_name)
        if busy:
            result.status = HealStatus.SUCCESS
            result.result = {"action": "node_cordon", "node": node_name, "mode": "none", "reason": reasons.format_reason(
                reasons.NO_CANDIDATES, f"노드 {node_name}에 실행 중인 GPU 작업이 생겼다: {', '.join(busy[:5])}")}
            return result
    if policy.action_params.get("recheck"):
        why = step_policies.recheck(policy)
        if why:
            result.status = HealStatus.SUCCESS
            result.result = {"action": "node_cordon", "node": node_name, "mode": "none",
                             "reason": reasons.format_reason(reasons.NO_CANDIDATES, why)}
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


_SCALED_STATES = {"draining", "out-of-service", "stopping", "stopped"}


def _execute_node_uncordon(result, policy):
    node_name = policy.target_node or ""
    node = k8s.get_node(node_name)
    if node is None:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(reasons.TARGET_MISSING, f"노드 {node_name} 없음")
        return result
    isolating = [e["anomaly_type"] for e in active_anomalies.snapshot(node_name)
                 if policy_map.lookup(e["anomaly_type"], e["severity"]).action in (policy_map.CORDON, policy_map.CORDON_AND_DRAIN)]
    why = (f"노드 스케일링으로 서비스에서 빠진 노드(scale-state {node.scale_state}) — 다시 넣는 것은 노드 확장 몫"
           if node.scale_state in _SCALED_STATES else
           f"격리가 필요한 이상이 이 노드에서 다시 활성: {', '.join(isolating)}" if isolating else
           "이미 배치 가능(먼저 풀렸다)" if not node.unschedulable else "")
    result.status = HealStatus.SUCCESS
    if why:
        result.result = {"action": "node_uncordon", "node": node_name, "mode": "none",
                         "reason": reasons.format_reason(reasons.NO_CANDIDATES, why)}
        return result
    k8s.uncordon_node(node_name)
    result.result = {"action": "node_uncordon", "node": node_name, "mode": "live", "uncordoned_node": node_name,
                     "message": f"노드 {node_name}에 다시 새 Pod가 배치될 수 있습니다(정의문서 #2 3b)."}
    logger.warning("heal_node_uncordoned node=%s policy_id=%s", node_name, policy.policy_id)
    return result


def _execute_scale_in(result, policy):
    pods = k8s.list_pods(namespace=None, node_name=policy.target_node)
    gpu_pods = [p for p in pods if p.phase == "Running" and p.gpu_requested > 0 and not p.deleting]

    if gpu_pods:
        reason = reasons.format_reason(
            reasons.REPORT_ONLY, f"회수 후보 {len(gpu_pods)}건 보고 (실제 회수 없음)")
    else:
        reason = reasons.format_reason(
            reasons.NO_CANDIDATES, f"회수 후보 0건 ({policy.target_node}, 전체 네임스페이스 조회)")

    result.status = HealStatus.SUCCESS
    result.result = {
        "action": "scale_in_candidate_report",
        "message": "1차년도: 자원 축소 후보 목록 생성 (실제 실행은 관리자 확인 후)",
        "node": policy.target_node,
        "gpu_pod_candidates": [f"{p.namespace}/{p.name}" for p in gpu_pods],
        "candidate_count": len(gpu_pods),
        "reason": reason,
    }
    logger.info(
        "heal_scale_in_candidates node=%s count=%d pods=%s",
        policy.target_node, len(gpu_pods), [p.name for p in gpu_pods],
    )
    return result


def _dispatch_to_orchestrator(command: str, result, policy):
    try:
        response = orchestrator.dispatch({
            "command": command,
            "request_id": result.execution_id,
            "policy_id": policy.policy_id,
            "target_node": policy.target_node,
            "gpu_count": 1,
            "reason": policy.description,
            "evidence": policy.evidence,
            "requested_at": utc_now_str(),
        })
    except RuntimeError as exc:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(reasons.ORCHESTRATOR_FAILED, str(exc))
        return result
    result.status = HealStatus.SUCCESS
    result.result = {
        "action": f"{command}_dispatched",
        "message": policy.description,
        "node": policy.target_node,
        "request_id": result.execution_id,
        "response": response,
        "awaiting_feedback": True,
    }
    logger.warning("heal_%s_dispatched node=%s request_id=%s", command, policy.target_node, result.execution_id)
    return result


def _execute_scale_out_notify(result, policy):
    if orchestrator.is_configured():
        return _dispatch_to_orchestrator("scale_out", result, policy)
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
    if orchestrator.is_configured():
        return _dispatch_to_orchestrator("rebalance", result, policy)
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
            notifier.notify_async(
                f"정책 자동 원복 {policy.policy_id}",
                f"노드 {result.result['cordoned_node']} cordon 검증 실패로 uncordon 했습니다.",
                level="warning",
                fields={"exec_id": result.execution_id, "verify_warning": result.result.get("verify_warning", "")},
            )
        else:
            result.result["rollback"] = "no_state_change"
            logger.info(
                "heal_rollback_noop exec_id=%s type=%s",
                result.execution_id, policy.policy_type.value,
            )
    except Exception as exc:
        result.result["rollback"] = reasons.format_reason(reasons.ROLLBACK_FAILED, str(exc))
        logger.error("heal_rollback_failed exec_id=%s err=%s", result.execution_id, exc)
        _save_failed(result)

    return result


def rollback_policy(policy: PolicyCandidate, requested_by: str, previous_status) -> ExecutionResult:
    result = ExecutionResult(
        execution_id=f"RB-{uuid.uuid4().hex[:8]}",
        policy=policy,
        status=HealStatus.EXECUTING,
        result={"action": "manual_rollback", "requested_by": requested_by},
    )
    try:
        if policy.policy_type != PolicyType.NODE_CORDON or not policy.target_node:
            raise RuntimeError(f"rollback not supported for {policy.policy_type.value}")
        if (policy.execution or {}).get("mode") == "none":
            raise RuntimeError(f"이 정책은 노드 {policy.target_node}를 cordon하지 않았다 — 되돌릴 것 없음")
        k8s.uncordon_node(policy.target_node)
        result.status = HealStatus.ROLLED_BACK
        result.result["rollback"] = "uncordon_done"
        result.result["node"] = policy.target_node
        gateway.mark_rolled_back(
            policy.policy_id, reason=reasons.format_reason(reasons.MANUAL_ROLLBACK, f"{requested_by}가 uncordon"))
        logger.warning(
            "heal_manual_rollback policy_id=%s node=%s by=%s",
            policy.policy_id, policy.target_node, requested_by,
        )
    except Exception as exc:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(reasons.ROLLBACK_FAILED, str(exc))
        result.result["rollback"] = result.error
        logger.error("heal_manual_rollback_failed policy_id=%s err=%s", policy.policy_id, exc)
        gateway.restore_status(policy.policy_id, previous_status)
        _save_failed(result)
    result.completed_at = utc_now_str()
    current = gateway.get(policy.policy_id)
    response_store.record(result, current.status.value if current else "")
    return result


def _save_failed(result: ExecutionResult):
    try:
        path = Path(config.HEAL_FAILED_ACTIONS_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(result.to_dict(), ensure_ascii=False) + "\n")
    except Exception as exc:
        logger.error("heal_save_failed_error: %s", exc)
