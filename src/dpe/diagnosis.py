import logging
import uuid
from collections import Counter
from functools import partial

from src import config
from src.dpe import diag_readers as r, node_scaling, step_policies
from src.heal import reasons
from src.k8s import client as k8s
from src.models import ExecutionResult, HealStatus, PolicyCandidate, PolicyType, RiskLevel

logger = logging.getLogger(__name__)

DIAG_STEPS: dict[str, tuple[tuple[str, str, object], ...]] = {
    "#29": (("1", "kubelet 10250 포트 차단 확인", r.kubelet_reach),),
    "#31": (("1", "신규 파드 배치 차단 확인", r.node_taints),),
    "#34": (("3a", "CNI IP 대역 여유 확인", r.cilium_ipam),),
    "#35": (("1", "Pending CSR 확인", partial(r.csr, signer=step_policies.CSR_SIGNERS["#35"])),),
    "#36": (("1", "서버 CSR·자동 승인 점검", partial(r.csr, signer=step_policies.CSR_SIGNERS["#36"])),),
    "#37": (("1", "Evicted 이벤트·원인 확인", r.node_evictions),),
    "#39": (("1", "지연 구간 확인", r.pod_describe), ("3", "CNI 잔여 IP 확인", r.cilium_ipam)),
    "#40": (("1", "실패 원인 확인", r.pod_describe),),
    "#41": (("1", "파드 상태·Multi-Attach 락", partial(r.workload_pods, attach=True)), ("2", "PV/PVC 바인딩·마운트", r.pvcs)),
    "#42": (("1", "Exit Code 137 확인", r.pod_status),),
    "#43": (("2", "ConfigMap·Secret·마운트·포트 충돌", r.pod_events_spec),),
    "#44": (("1", "Quota·권한 오류 이벤트", r.workload_events), ("2", "미준비 파드 개별 오류", r.unready_pods)),
    "#45": (("1a", "ReadinessProbe 설정 확인", r.probe_spec), ("2", "rollout status", r.deploy_status)),
    "#46": (("1", "미준비 서수 확인", r.workload_pods), ("2a", "PVC·Headless Service 상태", r.pvc_endpoints)),
    "#47": (("1", "controller-manager 동작·과부하", r.controller_manager), ("2", "Webhook 구성 점검", r.webhooks)),
    "#48": (("1", "불변 필드 변경 시도 확인", r.sts_spec), ("2", "Sync 오류 로그", partial(r.controller_manager, grep=True))),
    "#49": (("1", "nodeSelector·affinity vs 노드 라벨", r.ds_vs_nodes),),
    "#50": (("1", "실패한 업데이트 서수 찾기", r.workload_pods),),
    "#51": (("1", "파드가 뜨지 못하는 노드", r.ds_describe), ("2", "노드 자원 부족·호스트 포트 충돌", r.node_alloc_hostport)),
    "#52": (("1", "실패한 하위 Job 목록", r.cron_jobs),),
    "#53": (("1", "BackoffLimit·Deadline 확인", r.job_describe),),
    "#54": (("1", "FailedScheduling 원인", r.unready_pods), ("2", "쿼터 하드 제한 도달", r.quotas)),
    "#57": (("1", "PV 이벤트 확인", r.pv_describe),),
    "#58": (("1", "PVC 이벤트 확인", r.pvcs), ("2", "StorageClass·프로비저너 상태", r.storageclasses)),
    "#61": (("1", "초과 항목 확인", r.quotas),),
    "#62": (("3", "노드 풀 용량 확인", r.capacity),),
    "#63": (("1", "HPA 이벤트", r.hpa_describe),),
    "#64": (("1", "CPU 쿼터가 큰 네임스페이스", r.quotas_cluster),),
    "#66": (("1", "노드별 CPU Request 점유", partial(r.capacity, cpu_only=True)),),
    "#67": (("2a", "PriorityClass·축출 정책 점검", r.priority),),
    "#68": (("1", "exceeded quota 이벤트", r.ns_quota_events),),
    "#71": (("3", "API 서버 파드 구동 상태", r.apiserver_pod),),
    "#72": (("2", "apiserver 로그 etcd·포트·OOM", r.apiserver_logs),),
    "#73": (("1", "5xx 원인 로그", partial(r.apiserver_logs, errors_only=True)), ("2", "무응답 Webhook 파드", partial(r.webhooks, endpoints=True)),
            ("3a", "etcd 상태 확인", r.readyz)),
    "#74": (("3a", "폐기 API 호출 클라이언트 확인", partial(r.metrics, prefix="apiserver_requested_deprecated_apis")),),
    "#75": (("1", "flowcontrol 거부 요청 확인", partial(r.metrics, prefix="apiserver_flowcontrol_rejected_requests_total")),),
}
_LABEL_KINDS = (("pod", "Pod"), ("statefulset", "StatefulSet"), ("deployment", "Deployment"), ("daemonset", "DaemonSet"),
                ("replicaset", "ReplicaSet"), ("job_name", "Job"), ("cronjob", "CronJob"), ("horizontalpodautoscaler", "HorizontalPodAutoscaler"),
                ("persistentvolumeclaim", "PersistentVolumeClaim"), ("persistentvolume", "PersistentVolume"))


def _num(item: str) -> int:
    return int(item.lstrip("#")) if item.lstrip("#").isdigit() else 999


def steps_of(items) -> list[tuple[str, str, str, object]]:
    return [(item, step, title, fn) for item in sorted(set(items), key=_num) for step, title, fn in DIAG_STEPS.get(item, ())]


def context(evidence: dict) -> r.Ctx:
    labels = evidence.get("labels") or {}
    kind, name = str(evidence.get("entity_kind") or ""), str(evidence.get("entity_name") or "")
    if not name:
        kind, name = next(((k, str(labels[label])) for label, k in _LABEL_KINDS if labels.get(label)), (kind, ""))
    node = str(evidence.get("node") or labels.get("node") or (name if kind == "Node" else ""))
    return r.Ctx(kind=kind, name=name, namespace=str(evidence.get("namespace") or labels.get("namespace") or ""), node=node, evidence=evidence)


def for_event(node_id: str, description: str, evidence: dict, common: dict) -> list[PolicyCandidate]:
    steps = steps_of(node_scaling.items_of(evidence))
    if not steps:
        return []
    items = sorted({s[0] for s in steps}, key=_num)
    listed = ", ".join(f"{i} {st} {t}" for i, st, t, _ in steps)
    return [PolicyCandidate(
        policy_id=f"POL-DIAG-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.DIAGNOSE,
        risk_level=RiskLevel.LOW,
        description=(f"[이상 탐지 연계·정의문서 진단] {description[:80]} - 정의문서 {'·'.join(items)}의 확인 단계 {len(steps)}개({listed})를 "
                     "자동으로 읽습니다(K8s 조회만 — 클러스터를 바꾸지 않는다). 결과는 사건 화면의 '진단'에 남습니다."),
        target_node=node_id,
        target_namespace=str(evidence.get("namespace") or ""),
        estimated_impact="진단: K8s를 읽기만 한다(서비스 영향 없음)",
        rollback_possible=False,
        action_params={"items": items, "steps": [f"{i}-{st}" for i, st, _, _ in steps]},
        **common,
    )]


def _lines(lines: list) -> list[str]:
    lines = [r.cut(line, config.DIAG_LINE_CHARS) for line in lines] or ["결과 없음"]
    more = len(lines) - config.DIAG_MAX_LINES
    return lines[:config.DIAG_MAX_LINES] + ([f"… {more}줄 더"] if more > 0 else [])


def execute(result: ExecutionResult, policy: PolicyCandidate) -> ExecutionResult:
    ctx = context(policy.evidence or {})
    targets, counts = [], Counter()
    for item, step, title, fn in steps_of(policy.action_params.get("items") or []):
        try:
            lines, mode = fn(ctx), "read"
        except r.NoTarget as exc:
            lines, mode = [f"대상 없음 — {exc}"], "no_target"
        except k8s.K8sApiError as exc:
            lines, mode = [f"읽지 못함 — {r.cut(exc, 160)}"], "failed"
        except Exception as exc:
            logger.error("diagnosis_step_error step=%s-%s err=%s", item, step, exc)
            lines, mode = [f"읽지 못함 — {type(exc).__name__}"], "failed"
        lines = _lines(lines)
        targets.append({"ref": f"{item}-{step}", "kind": "Diagnosis", "namespace": "", "name": title, "field": "진단",
                        "before": "", "after": lines[0], "lines": lines[1:], "mode": mode})
        counts[mode] += 1
    result.status = HealStatus.SUCCESS
    result.result = {
        "action": "diagnose", "mode": "none", "targets": targets,
        "reason": reasons.format_reason(reasons.REPORT_ONLY, f"진단 {len(targets)}단계 — 읽음 {counts['read']} · 대상 없음 {counts['no_target']} · "
                                                             f"읽지 못함 {counts['failed']}"),
    }
    logger.info("diagnosis_done policy_id=%s steps=%d read=%d no_target=%d failed=%d", policy.policy_id, len(targets),
                counts["read"], counts["no_target"], counts["failed"])
    return result
