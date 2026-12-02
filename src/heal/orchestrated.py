import logging

from src import config
from src.gateway import gateway
from src.heal import pod_actions, reasons, workload_actions
from src.heal.validator import verify
from src.integration import orchestrator
from src.models import ExecutionResult, HealStatus, PolicyCandidate, PolicyType, utc_now_str

logger = logging.getLogger(__name__)

WORKLOAD_TYPES = {PolicyType.MEMORY_LIMIT_RAISE, PolicyType.REPLICA_SCALE_OUT, PolicyType.HPA_MAX_RAISE,
                  PolicyType.QUOTA_RAISE, PolicyType.PVC_EXPAND, PolicyType.WORKLOAD_ROLLBACK,
                  PolicyType.CPU_LIMIT_RAISE, PolicyType.CRONJOB_FORBID, PolicyType.CRONJOB_RUN_ONCE, PolicyType.JOB_RERUN}
EVICT_TYPES = {PolicyType.NODE_DRAIN, PolicyType.IDLE_POD_EVICT, PolicyType.LOW_PRIORITY_EVICT}
NODE_SCALE_TYPES = {PolicyType.NODE_SCALE_OUT, PolicyType.NODE_SCALE_IN}
DELETE_TYPES = {PolicyType.JOB_CLEANUP}
PATCH_MANY_TYPES = {PolicyType.QUOTA_RECLAIM: workload_actions.plan_quota_reclaim, PolicyType.REQUESTS_ADJUST: workload_actions.plan_requests_adjust}
DELEGATE_TYPES = {PolicyType.DELEGATE_NOTICE}
STAGED_TYPES = {PolicyType.STATEFULSET_RECREATE}
TYPES = (WORKLOAD_TYPES | EVICT_TYPES | NODE_SCALE_TYPES | DELETE_TYPES | set(PATCH_MANY_TYPES) | DELEGATE_TYPES | STAGED_TYPES
         | {PolicyType.IMAGE_PREPULL})


def _workload(policy) -> tuple[list[dict], list[dict], dict]:
    change = workload_actions.plan(policy)
    body, json_patch = change.pop("body"), change.pop("json_patch", False)
    kind, stuck = change.pop("op", "patch"), change.pop("evict", [])
    target = dict(change, ref=f"{change['namespace']}/{change['kind']}/{change['name']}", applied=False)
    op = {"op": kind, "ref": target["ref"], "kind": change["kind"], "namespace": change["namespace"],
          "name": change["name"], "field": change["field"], "before": change["before"], "after": change["after"],
          "body": body}
    if kind == "patch":
        op["json_patch"] = json_patch
    ops, targets, extra = [op], [target], {}
    if stuck:
        e_ops, e_targets, extra = _evict(stuck, {"stuck_pods": [f"{p.namespace}/{p.name}" for p in stuck]})
        ops, targets = ops + e_ops, targets + e_targets
    return ops, targets, extra


def _deletes(changes: list[dict]) -> tuple[list[dict], list[dict], dict]:
    ops, targets = [], []
    for c in changes:
        ref = f"{c['namespace']}/{c['kind']}/{c['name']}"
        targets.append({**{k: c[k] for k in ("kind", "namespace", "name", "uid", "field", "before", "after")}, "ref": ref, "applied": False})
        ops.append({"op": "delete", "ref": ref, "kind": c["kind"], "namespace": c["namespace"], "name": c["name"],
                    "propagation": c.get("propagation", "Background"), "field": c["field"], "before": c["before"], "after": c["after"]})
    return ops, targets, {}


def _creates(changes: list[dict]) -> tuple[list[dict], list[dict], dict]:
    ops, targets = [], []
    for c in changes:
        body = c.pop("body")
        target = dict(c, ref=c.get("ref") or f"{c['namespace']}/{c['kind']}/{c['name']}", applied=False)
        targets.append(target)
        ops.append({"op": "create", "ref": target["ref"], "kind": c["kind"], "namespace": c["namespace"], "name": c["name"],
                    "field": c["field"], "before": c["before"], "after": c["after"], "body": body})
    return ops, targets, {}


def _delegate(policy) -> tuple[list[dict], list[dict], dict]:
    p = policy.action_params
    entries = p.get("delegated") or [{"item": p["item"], "step": p["step"], "title": p["what"], "category": p["category"],
                                      "before": [c["name"] for c in p.get("csrs") or []], "detail": {k: p[k] for k in ("signer", "csrs") if k in p}}]
    ops, targets = [], []
    for e in entries:
        ref = f"{policy.target_node}/{e['item']}-{e['step']}"
        ops.append({"op": "delegate", "ref": ref, "category": e["category"], "step": f"정의문서 {e['item']} {e['step']} {e['title']}",
                    "node": policy.target_node or "", "detail": e.get("detail") or {"할 일": e.get("how", ""), "비고": e.get("note", "")}})
        targets.append({"ref": ref, "kind": "Delegate", "namespace": "", "name": e["title"], "field": "delegated",
                        "before": e.get("before", e.get("how", "")), "after": f"미실행 — {e['category']}", "delegate": True, "applied": False})
    return ops, targets, {}


def _patches(changes: list[dict]) -> tuple[list[dict], list[dict], dict]:
    ops, targets = [], []
    for c in changes:
        body = c.pop("body")
        target = dict(c, ref=f"{c['namespace']}/{c['kind']}/{c['name']}", applied=False)
        targets.append(target)
        ops.append({"op": "patch", "ref": target["ref"], "kind": c["kind"], "namespace": c["namespace"], "name": c["name"],
                    "field": c["field"], "before": c["before"], "after": c["after"], "body": body, "json_patch": False})
    return ops, targets, {}


def _evict(pods, extra: dict) -> tuple[list[dict], list[dict], dict]:
    ops, targets = [], []
    for p in pods:
        target = pod_actions.pod_target(p, "requested", "evicted")
        target["ref"] = f"{p.namespace}/{p.name}"
        targets.append(target)
        ops.append({"op": "evict", "ref": target["ref"], "namespace": p.namespace, "pod": p.name, "uid": p.uid,
                    "node": p.node_name})
    return ops, targets, extra


def _plan(policy) -> tuple[list[dict], list[dict], dict]:
    if policy.policy_type in DELEGATE_TYPES:
        return _delegate(policy)
    if policy.policy_type == PolicyType.IMAGE_PREPULL:
        return _creates(workload_actions.plan_image_prepull(policy))
    if policy.policy_type in STAGED_TYPES:
        plan = workload_actions.plan_statefulset_recreate(policy)
        ops, targets, _ = _deletes([plan["delete"]])
        c_ops, c_targets, _ = _creates([plan["create"]])
        return ops, targets, {"backup": plan["backup"],
                              "next_stage": {"wait_gone": plan["wait_gone"], "operations": c_ops, "targets": c_targets}}
    if policy.policy_type in DELETE_TYPES:
        return _deletes(workload_actions.plan_job_cleanup(policy))
    if policy.policy_type in PATCH_MANY_TYPES:
        return _patches(PATCH_MANY_TYPES[policy.policy_type](policy))
    if policy.policy_type == PolicyType.LOW_PRIORITY_EVICT:
        pods, destinations = pod_actions.low_priority_plan(policy)
        return _evict(pods, {"destinations": destinations})
    if policy.policy_type in WORKLOAD_TYPES:
        return _workload(policy)
    if policy.policy_type in NODE_SCALE_TYPES:
        node = policy.target_node or ""
        direction = "out" if policy.policy_type == PolicyType.NODE_SCALE_OUT else "in"
        ref = f"{node}/{direction}"
        return ([{"op": "node_scale", "ref": ref, "node": node, "direction": direction}],
                [{"ref": ref, "kind": "Node", "name": node, "namespace": "", "direction": direction, "applied": False}], {})
    if policy.policy_type == PolicyType.NODE_DRAIN:
        pods, unmanaged = pod_actions.drain_plan(policy)
        return _evict(pods, {"skipped_unmanaged": unmanaged})
    pod, waiting = pod_actions.idle_plan(policy)
    return _evict([pod], {"waiting_high_priority": waiting})


def build_request(result: ExecutionResult, policy: PolicyCandidate, ops: list[dict]) -> dict:
    return {
        "command": policy.policy_type.value,
        "request_id": result.execution_id,
        "policy_id": policy.policy_id,
        "episode_id": policy.episode_id or "",
        "anomaly": {"rule": policy.trigger_rule, "items": policy.evidence.get("manual_items", ""),
                    "anomaly_id": policy.evidence.get("source_anomaly_id", "")},
        "risk_level": policy.risk_level.value,
        "approved_by": policy.approved_by or "",
        "target_node": policy.target_node or "",
        "target_namespace": policy.target_namespace or "",
        "reason": policy.description,
        "operations": ops,
        "callback_url": config.ORCHESTRATOR_CALLBACK_URL,
        "requested_at": utc_now_str(),
    }


def request(result: ExecutionResult, policy: PolicyCandidate) -> ExecutionResult:
    action = policy.policy_type.value
    try:
        ops, targets, extra = _plan(policy)
    except (workload_actions.Skip, pod_actions.NoTarget) as exc:
        return pod_actions.finish(result, action, [], reasons.format_reason(reasons.NO_CANDIDATES, str(exc)))
    except pod_actions.PodMissing as exc:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(reasons.POD_NOT_FOUND, str(exc))
        return result

    live_ops = []
    for op, target in zip(ops, targets):
        if target.get("kind") == "Node" or target.get("delegate") or pod_actions.is_live(target["namespace"]):
            target["mode"] = "requested"
            live_ops.append(op)
        else:
            target["mode"] = "dry_run"
            if "pod" in target:
                target["after"] = "not_evicted"
    if not live_ops:
        extra.pop("next_stage", None)
        pod_actions.finish(result, action, targets)
        result.result.update(extra)
        return result

    name, url = orchestrator.endpoint()
    body = build_request(result, policy, live_ops)
    gateway.note_request(policy.policy_id, result.execution_id)
    try:
        response = orchestrator.dispatch(body, url)
    except RuntimeError as exc:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(reasons.ORCHESTRATOR_FAILED, f"{name} 요청 실패: {exc}")
        result.result = {"action": action, "mode": "requested", "orchestrator": name, "targets": targets, **extra}
        return result

    result.status = HealStatus.SUCCESS
    result.result = {
        "action": action, "mode": "requested", "orchestrator": name, "request_id": result.execution_id,
        "requested_at": body["requested_at"], "targets": targets, "awaiting_feedback": True,
        "reason": f"오케스트레이터({name})에 {len(live_ops)}건 요청 — 완료 통지 대기", "response": response, **extra,
    }
    logger.warning("heal_orchestrator_requested action=%s via=%s request_id=%s ops=%d",
                   action, name, result.execution_id, len(live_ops))
    return result


def complete(policy: PolicyCandidate, feedback: dict) -> ExecutionResult:
    execution = dict(policy.execution or {})
    result = ExecutionResult(execution_id=str(feedback.get("request_id") or ""), policy=policy,
                             status=HealStatus.SUCCESS, result=execution, started_at=execution.get("requested_at"))
    by_ref = {str(r.get("ref")): r for r in feedback.get("results") or [] if isinstance(r, dict)}
    errors, delegated = [], []
    for target in execution.get("targets", []):
        if target.get("mode") != "requested":
            continue
        r = by_ref.get(target["ref"], {})
        if target.get("delegate") and r.get("status") == "not_executed":
            target.update(mode="not_executed", reason=str(r.get("reason") or ""))
            delegated.append(target["name"])
            continue
        target["applied"] = bool(r.get("applied"))
        if target.get("kind") == "Node":
            target.update({f"scale_{k}": r[k] for k in ("mode", "status", "reason", "steps") if k in r})
            target.update({k: r[k] for k in ("instance_id", "ec2_before", "ec2_after") if k in r})
        target["mode"] = "live" if target["applied"] else "requested"
        if r.get("error") or not target["applied"]:
            target["error"] = str(r.get("error") or "오케스트레이터 결과에 이 대상이 없거나 실행되지 않음")
            errors.append(f"{target['ref']}: {target['error']}")
    execution["orchestrator_feedback"] = {k: feedback.get(k) for k in ("status", "completed_at", "detail")}
    execution["awaiting_feedback"] = False
    execution["mode"] = "live" if not errors else "requested"
    if delegated and all(t.get("mode") == "not_executed" for t in execution.get("targets", [])):
        execution["mode"] = "none"
        execution["reason"] = reasons.format_reason(reasons.REPORT_ONLY, f"미실행 통지 {len(delegated)}단계 — " + ", ".join(delegated[:4])
                                                    + (f" 외 {len(delegated) - 4}" if len(delegated) > 4 else ""))
    result.completed_at = utc_now_str()
    if str(feedback.get("status")).lower() not in ("success", "not_executed") or errors:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(
            reasons.ORCHESTRATOR_FAILED, "; ".join(errors) or str(feedback.get("detail") or "오케스트레이터가 실패를 통지"))
        return result
    if execution.get("next_stage"):
        return result
    return verify(result)


def advance(policy: PolicyCandidate, result: ExecutionResult) -> ExecutionResult:
    execution = result.result
    stage = execution.pop("next_stage")
    backup = execution.get("backup", "")
    why = workload_actions.wait_gone(stage["wait_gone"])
    if why:
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(reasons.ORCHESTRATOR_FAILED, f"{why} — 다시 만들기를 요청하지 않았다. 지우기 전 spec: {backup}")
        return result
    targets = [dict(t, mode="requested") for t in stage["targets"]]
    execution["targets"] = execution.get("targets", []) + targets
    result.execution_id = f"{result.execution_id}-2"
    name, url = orchestrator.endpoint()
    body = build_request(result, policy, stage["operations"])
    gateway.note_request(policy.policy_id, result.execution_id)
    try:
        response = orchestrator.dispatch(body, url)
    except RuntimeError as exc:
        for t in targets:
            t["error"] = f"요청 실패: {exc}"
        result.status = HealStatus.FAILED
        result.error = reasons.format_reason(reasons.ORCHESTRATOR_FAILED, f"{name} 다음 단계 요청 실패: {exc} — 지우기 전 spec: {backup}")
        return result
    execution.update(request_id=result.execution_id, requested_at=body["requested_at"], awaiting_feedback=True, mode="requested",
                     response=response, reason=f"오케스트레이터({name})에 다음 단계 {len(stage['operations'])}건 요청 — 완료 통지 대기")
    result.status = HealStatus.SUCCESS
    logger.warning("heal_orchestrator_next_stage policy_id=%s request_id=%s ops=%d", policy.policy_id, result.execution_id,
                   len(stage["operations"]))
    return result
