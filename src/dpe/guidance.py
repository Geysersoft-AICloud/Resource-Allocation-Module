import logging
import threading
import uuid

from src import config
from src.dpe import active_anomalies, node_scaling, state_rules
from src.heal import reasons
from src.integration import notifier
from src.k8s import client as k8s, workloads
from src.k8s.state import parse_bytes, parse_cpu_millicores
from src.models import ExecutionResult, HealStatus, PolicyCandidate, PolicyType, RiskLevel

logger = logging.getLogger(__name__)

GUIDE_STEPS: dict[str, tuple[tuple[str, str], ...]] = {
    "#8": (("1", "파드 소유자에게 미사용 알림"),),
    "#9": (("1", "DataLoader num_workers·pin_memory 안내"),),
    "#69": (("1", "테넌트에 쿼터 소진 임박 공지"), ("2", "Request 조정 권고")),
}
TEXTS = {
    "#8-1": "노드 {node}의 GPU가 쓰이지 않고 있습니다(GPU 저사용·유휴 — {what}). 쓰지 않는 GPU 작업이면 종료하거나 replica를 줄여 GPU를 반납해 주세요.",
    "#9-1": "노드 {node}의 GPU에서 메모리 대역폭 병목이 감지됐습니다({what}). PyTorch DataLoader의 num_workers를 늘리고 pin_memory=True로 설정해 "
            "데이터 파이프라인 병렬화를 점검해 주세요.",
    "#69-1": "네임스페이스 {ns}의 ResourceQuota {quota} 사용률이 {ratio:.0%}를 넘었습니다 — {usage}. 곧 새 Pod 배포가 막힐 수 있습니다.",
    "#69-2": "네임스페이스 {ns}의 쿼터가 소진 임박입니다. 컨테이너 Request가 실제 사용량보다 크면 사용량에 맞춰 줄여 주세요. "
             "Request 상위 컨테이너를 붙입니다(실제 사용량은 metrics-server가 없어 싣지 못한다 — 사용량과 비교는 소유자 몫).",
}
TOP_CONTAINERS = 5
_sent: dict[tuple[str, str, str, str], str] = {}
_sent_lock = threading.Lock()
_QUOTA_FIELDS = {"cpu": ("requests", "cpu"), "requests.cpu": ("requests", "cpu"), "memory": ("requests", "memory"),
                 "requests.memory": ("requests", "memory"), "limits.cpu": ("limits", "cpu"), "limits.memory": ("limits", "memory")}


def _num(item: str) -> int:
    return int(item.lstrip("#")) if item.lstrip("#").isdigit() else 999


def owner_of(namespace: str, kind: str, name: str, pod: str) -> str:
    if kind in ("ReplicaSet", "Job"):
        parent = workloads._controller(workloads.get(kind, namespace, name) or {})
        if parent.get("kind"):
            kind, name = parent["kind"], parent["name"]
    return f"{namespace} · {kind}/{name}" if kind else f"{namespace} · Pod/{pod}"


def _gpu_owners(node: str, evidence: dict) -> dict[str, list[str]]:
    pod, ns = str(evidence.get("pod") or ""), str(evidence.get("namespace") or "")
    owners: dict[str, list[str]] = {}
    for p in node_scaling.gpu_pods(node):
        if pod and (p.name != pod or (ns and p.namespace != ns)):
            continue
        owners.setdefault(owner_of(p.namespace, p.owner_kind, p.owner_name, p.name), []).append(f"{p.namespace}/{p.name}")
    return owners


def _unsent(node: str, item: str, step: str, owners: dict[str, list[str]], episode: str) -> dict[str, list[str]]:
    active = {e["episode_id"] for e in active_anomalies.snapshot(node)}
    with _sent_lock:
        prior = {o: _sent.get((node, item, step, o), "") for o in owners}
    return {o: pods for o, pods in owners.items() if not prior[o] or prior[o] == episode or prior[o] not in active}


def _remember(node: str, guides: list[dict], episode: str):
    active = {e["episode_id"] for e in active_anomalies.snapshot(node)}
    with _sent_lock:
        for key in [k for k, ep in _sent.items() if k[0] == node and ep not in active]:
            del _sent[key]
        if episode:
            for g in guides:
                if g["item"] in ("#8", "#9"):
                    for o in g["to"]:
                        _sent[(node, g["item"], g["step"], o)] = episode


def _quantity(resource: str, value) -> float:
    return parse_cpu_millicores(value) if resource == "cpu" else parse_bytes(value)


def _top_containers(namespace: str, resources: list[str]) -> list[str]:
    pods = [p for p in k8s.list_all(f"/api/v1/namespaces/{namespace}/pods")
            if (p.get("status") or {}).get("phase") not in ("Succeeded", "Failed")]
    lines = []
    for quota_key in resources:
        if quota_key not in _QUOTA_FIELDS:
            continue
        kind, resource = _QUOTA_FIELDS[quota_key]
        rows = [(_quantity(resource, v), f"{p['metadata']['name']}/{c['name']} {v}")
                for p in pods for c in (p.get("spec") or {}).get("containers") or []
                if (v := ((c.get("resources") or {}).get(kind) or {}).get(resource))]
        top = [label for _, label in sorted(rows, key=lambda r: -r[0])[:TOP_CONTAINERS]]
        lines.append(f"{quota_key}: {', '.join(top) if top else '값을 적은 컨테이너 없음'}")
    return lines or ["쿼터 항목에 컨테이너 Request로 정해지는 값이 없다(pods·개수 등)"]


def _usage(evidence: dict) -> str:
    hard, used = evidence.get("hard") or {}, evidence.get("used") or {}
    parts = []
    for r in evidence.get("resources") or []:
        ratio = state_rules._quota_ratio(hard.get(r), used.get(r), r) if r in hard and r in used else None
        parts.append(f"{r} {used.get(r)}/{hard.get(r)}" + (f"({ratio[1]:.0%})" if ratio else ""))
    return ", ".join(parts) or "사용률 정보 없음"


def _guide(item: str, step: str, title: str, node_id: str, description: str, evidence: dict, episode: str) -> dict | None:
    ns = str(evidence.get("namespace") or "")
    what = description[:80] or str(evidence.get("source_anomaly_type") or "")
    if item in ("#8", "#9"):
        owners = _unsent(node_id, item, step, _gpu_owners(node_id, evidence), episode)
        if not owners:
            return None
        return {"item": item, "step": step, "title": title, "to": sorted(owners), "text": TEXTS[f"{item}-{step}"].format(node=node_id, what=what),
                "lines": [f"{o}: {', '.join(pods)}" for o, pods in sorted(owners.items())]}
    if not ns:
        return None
    to = [f"{ns} 네임스페이스(테넌트)"]
    if step == "1":
        return {"item": item, "step": step, "title": title, "to": to, "lines": [],
                "text": TEXTS["#69-1"].format(ns=ns, quota=evidence.get("entity_name") or "-", ratio=config.STATE_QUOTA_ALMOST_FULL_RATIO,
                                              usage=_usage(evidence))}
    try:
        lines = _top_containers(ns, list(evidence.get("resources") or []))
    except k8s.K8sApiError as exc:
        lines = [f"컨테이너 목록을 읽지 못함 — {str(exc)[:160]}"]
    return {"item": item, "step": step, "title": title, "to": to, "text": TEXTS["#69-2"].format(ns=ns), "lines": lines}


def for_event(node_id: str, description: str, evidence: dict, common: dict) -> list[PolicyCandidate]:
    guides = []
    for item in sorted(node_scaling.items_of(evidence) & set(GUIDE_STEPS), key=_num):
        for step, title in GUIDE_STEPS[item]:
            try:
                g = _guide(item, step, title, node_id, description, evidence, str(common.get("episode_id") or ""))
            except k8s.K8sApiError as exc:
                logger.warning("guidance_step_skipped step=%s-%s node=%s err=%s", item, step, node_id, exc)
                continue
            if g:
                guides.append(g)
    if not guides:
        return []
    _remember(node_id, guides, str(common.get("episode_id") or ""))
    items = sorted({g["item"] for g in guides}, key=_num)
    listed = ", ".join(f"{g['item']} {g['step']} {g['title']}" for g in guides)
    to = sorted({t for g in guides for t in g["to"]})
    return [PolicyCandidate(
        policy_id=f"POL-GUIDE-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.GUIDE_NOTICE,
        risk_level=RiskLevel.LOW,
        description=(f"[이상 탐지 연계·정의문서 안내 알림] {description[:80]} - 정의문서 {'·'.join(items)}의 안내 단계 {len(guides)}개({listed})를 "
                     f"알림 기록에 남깁니다(받는 쪽: {', '.join(to[:3])}{' 외' if len(to) > 3 else ''} · 외부 발송은 꺼 둔 설정을 따른다)."),
        target_node=node_id,
        target_namespace=str(evidence.get("namespace") or ""),
        estimated_impact="안내 알림: 알림 기록만 남긴다(클러스터를 바꾸지 않는다)",
        rollback_possible=False,
        action_params={"items": items, "guides": guides},
        **common,
    )]


def execute(result: ExecutionResult, policy: PolicyCandidate) -> ExecutionResult:
    targets = []
    for g in policy.action_params.get("guides") or []:
        notifier.notify(f"안내 알림 {g['item']} {g['step']} {g['title']} {policy.policy_id}", "\n".join([g["text"], *g["lines"]]), level="info",
                        fields={"to": ", ".join(g["to"]), "items": g["item"], "step": g["step"], "episode": policy.episode_id or "",
                                "rule": policy.trigger_rule})
        targets.append({"ref": f"{g['item']}-{g['step']}", "kind": "Guide", "namespace": policy.target_namespace, "name": g["title"],
                        "field": "안내", "before": g["to"], "after": g["text"], "lines": g["lines"][:config.DIAG_MAX_LINES], "mode": "recorded"})
    result.status = HealStatus.SUCCESS
    result.result = {
        "action": "guide_notice", "mode": "none", "targets": targets,
        "reason": reasons.format_reason(reasons.REPORT_ONLY, f"안내 알림 {len(targets)}건 — 알림 기록에 남김"
                                                             f"({'외부 발송 켜짐 — 관리자 채널' if config.NOTIFY_SEND_ENABLED else '외부 발송 꺼짐'})"),
    }
    logger.info("guidance_done policy_id=%s steps=%d", policy.policy_id, len(targets))
    return result
