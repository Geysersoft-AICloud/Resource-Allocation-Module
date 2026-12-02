import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from src import config
from src.dpe import step_policies
from src.k8s import client as k8s, daemon_fit, workloads
from src.k8s.state import parse_bytes, parse_cpu_millicores

KST = timezone(timedelta(hours=9))
_MI = 2 ** 20


class NoTarget(Exception):
    pass


@dataclass
class Ctx:
    kind: str = ""
    name: str = ""
    namespace: str = ""
    node: str = ""
    evidence: dict = field(default_factory=dict)


def _kst(ts) -> str:
    if not ts:
        return "-"
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).astimezone(KST).strftime("%m-%d %H:%M:%S")
    except ValueError:
        return str(ts)


def cut(text, n: int = 160) -> str:
    text = " ".join(str(text if text is not None else "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


def _get(path: str, what: str) -> dict:
    try:
        return k8s._request("GET", path)
    except k8s.K8sApiError as exc:
        if exc.status == 404:
            raise NoTarget(f"{what}가 지금 없다") from exc
        raise


def _obj(kind: str, ns: str, name: str) -> dict:
    obj = workloads.get(kind, ns, name)
    if obj is None:
        raise NoTarget(f"{kind} {ns + '/' if ns else ''}{name}가 지금 없다")
    return obj


def _of(ctx: Ctx, *kinds) -> dict:
    if ctx.kind not in kinds or not ctx.name:
        raise NoTarget(f"이벤트에 {'·'.join(kinds)} 이름이 없다(대상 {ctx.kind or '-'})")
    return _obj(ctx.kind, ctx.namespace if ctx.kind != "Node" else "", ctx.name)


def _node(ctx: Ctx) -> str:
    if ctx.node:
        return ctx.node
    if ctx.kind == "Pod" and ctx.name:
        node = (_obj("Pod", ctx.namespace, ctx.name).get("spec") or {}).get("nodeName")
        if node:
            return node
    raise NoTarget("이벤트에 노드가 없다")


def _ev_time(e: dict) -> str:
    return e.get("lastTimestamp") or e.get("eventTime") or (e.get("metadata") or {}).get("creationTimestamp") or ""


def _ev_line(e: dict, with_obj: bool) -> str:
    count = e.get("count") or (e.get("series") or {}).get("count") or 1
    obj = e.get("involvedObject") or {}
    who = f" {obj.get('kind', '')}/{obj.get('name', '')}" if with_obj else ""
    return f"{_kst(_ev_time(e))} {'⚠ ' if e.get('type') == 'Warning' else ''}{e.get('reason', '')} ×{count}{who}: {cut(e.get('message'))}"


def events(ns: str = "", selector: str = "", keep=None, limit: int = 6, with_obj: bool = False) -> list[str]:
    evs = k8s.list_all(f"/api/v1/namespaces/{ns}/events" if ns else "/api/v1/events", {"fieldSelector": selector} if selector else None)
    evs = sorted((e for e in evs if keep is None or keep(e)), key=_ev_time, reverse=True)
    return [_ev_line(e, with_obj) for e in evs[:limit]]


def object_events(kind: str, name: str, ns: str = "", limit: int = 6) -> list[str]:
    return events(ns, f"involvedObject.kind={kind},involvedObject.name={name}", limit=limit)


def _ready(pod: dict) -> bool:
    return any(c.get("type") == "Ready" and c.get("status") == "True" for c in (pod.get("status") or {}).get("conditions") or [])


def _statuses(pod: dict) -> list[tuple[str, dict]]:
    st = pod.get("status") or {}
    return [("init ", s) for s in st.get("initContainerStatuses") or []] + [("", s) for s in st.get("containerStatuses") or []]


def pod_lines(pod: dict, n_events: int = 5) -> list[str]:
    meta, spec, st = pod.get("metadata") or {}, pod.get("spec") or {}, pod.get("status") or {}
    statuses = _statuses(pod)
    out = [f"Pod {meta.get('namespace')}/{meta.get('name')}: {st.get('phase', '?')} · 노드 {spec.get('nodeName') or '배정 전'} · "
           f"재시작 {sum(int(s.get('restartCount') or 0) for _, s in statuses)}"]
    for c in st.get("conditions") or []:
        if c.get("status") != "True":
            out.append(f"조건 {c.get('type')}=False {c.get('reason') or ''} {cut(c.get('message'), 140)}".rstrip())
    for prefix, s in statuses:
        state, last = s.get("state") or {}, s.get("lastState") or {}
        if "waiting" in state:
            w = state["waiting"]
            out.append(f"{prefix}컨테이너 {s.get('name')}: 대기 {w.get('reason')} {cut(w.get('message'), 120)}".rstrip())
        elif "terminated" in state:
            t = state["terminated"]
            out.append(f"{prefix}컨테이너 {s.get('name')}: 종료 {t.get('reason')} 코드 {t.get('exitCode')}")
        if "terminated" in last:
            t = last["terminated"]
            out.append(f"{prefix}컨테이너 {s.get('name')}: 마지막 종료 {t.get('reason')} 코드 {t.get('exitCode')} · {_kst(t.get('finishedAt'))}")
    return out + object_events("Pod", meta.get("name", ""), meta.get("namespace", ""), n_events)


def owned_pods(obj: dict) -> list[dict]:
    labels = ((obj.get("spec") or {}).get("selector") or {}).get("matchLabels") or {}
    if not labels:
        return []
    ns = (obj.get("metadata") or {}).get("namespace", "")
    sel = ",".join(f"{k}={v}" for k, v in sorted(labels.items()))
    return sorted(k8s.list_all(f"/api/v1/namespaces/{ns}/pods", {"labelSelector": sel}), key=lambda p: p["metadata"]["name"])


def _pod_brief(p: dict, revision: str = "") -> str:
    meta, st = p.get("metadata") or {}, p.get("status") or {}
    rev = (meta.get("labels") or {}).get("controller-revision-hash", "")
    old = f" · 이전 리비전 {rev}" if revision and rev and rev != revision else ""
    return (f"{meta.get('name')}: {st.get('phase', '?')} · {'준비' if _ready(p) else '준비 안 됨'} · 노드 {(p.get('spec') or {}).get('nodeName') or '배정 전'}"
            f" · 재시작 {sum(int(s.get('restartCount') or 0) for _, s in _statuses(p))}{old}")


def _cp_pod(prefix: str) -> dict:
    for p in k8s.list_all("/api/v1/namespaces/kube-system/pods"):
        meta = p.get("metadata") or {}
        if meta.get("name", "").startswith(prefix) and any(o.get("kind") == "Node" for o in meta.get("ownerReferences") or []):
            return p
    raise NoTarget(f"{prefix} Pod가 보이지 않는다(정적 Pod 미러 없음)")


def _log_tail(pod: dict) -> list[str]:
    meta = pod["metadata"]
    return k8s.get_text(f"/api/v1/namespaces/{meta['namespace']}/pods/{meta['name']}/log"
                        f"?tailLines={config.DIAG_LOG_TAIL_LINES}&limitBytes=400000").splitlines()


def _cp_status(pod: dict) -> str:
    st = pod.get("status") or {}
    return (f"{pod['metadata']['name']}: {st.get('phase', '?')} · {'준비' if _ready(pod) else '준비 안 됨'} · "
            f"재시작 {sum(int(s.get('restartCount') or 0) for _, s in _statuses(pod))} · 시작 {_kst(st.get('startTime'))}")


def _qty(resource: str, value) -> float:
    if resource.endswith("cpu"):
        return parse_cpu_millicores(value)
    if resource.endswith("memory") or "storage" in resource:
        return parse_bytes(value)
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _requests_by_node() -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for p in k8s.list_all("/api/v1/pods"):
        spec, st = p.get("spec") or {}, p.get("status") or {}
        if not spec.get("nodeName") or st.get("phase") in ("Succeeded", "Failed"):
            continue
        acc = out.setdefault(spec["nodeName"], {"cpu": 0.0, "memory": 0.0})
        for c in spec.get("containers") or []:
            req = (c.get("resources") or {}).get("requests") or {}
            acc["cpu"] += parse_cpu_millicores(req.get("cpu"))
            acc["memory"] += parse_bytes(req.get("memory"))
    return out


def kubelet_reach(ctx: Ctx) -> list[str]:
    nodes = [ctx.node] if ctx.kind == "Node" and ctx.node else [n["metadata"]["name"] for n in k8s.list_all("/api/v1/nodes")][:5]
    out, ok = [], 0
    for node in nodes:
        pods = k8s.list_all("/api/v1/pods", {"fieldSelector": f"spec.nodeName={node},status.phase=Running"})
        if not pods:
            out.append(f"{node}: 확인할 Running Pod 없음")
            continue
        m = pods[0]["metadata"]
        try:
            k8s.get_text(f"/api/v1/namespaces/{m['namespace']}/pods/{m['name']}/log?tailLines=1&limitBytes=100")
            ok += 1
            out.append(f"{node}: 응답함")
        except k8s.K8sApiError as exc:
            out.append(f"{node}: 응답 없음 — {cut(str(exc).split(': ', 1)[-1], 110)}")
    return [f"kubelet 응답 {ok}/{len(nodes)} 노드(API 서버 → kubelet:10250 로그 중계로 확인)"] + out


def node_taints(ctx: Ctx) -> list[str]:
    n = _obj("Node", "", _node(ctx))
    spec, st = n.get("spec") or {}, n.get("status") or {}
    taints = [f"{t.get('key')}{'=' + t['value'] if t.get('value') else ''}:{t.get('effect')}" for t in spec.get("taints") or []]
    cond = {c.get("type"): c for c in st.get("conditions") or []}
    blocked = any("memory-pressure" in t for t in taints)
    return ([f"노드 {n['metadata']['name']}: {'cordon됨' if spec.get('unschedulable') else 'cordon 아님'} · taint {len(taints)}개"
             + (" · memory-pressure taint — 새 Pod 배치 차단" if blocked else "")]
            + [f"taint {t}" for t in taints]
            + [f"조건 {k}={cond[k].get('status')} {cond[k].get('reason') or ''}".rstrip()
               for k in ("Ready", "MemoryPressure", "DiskPressure", "PIDPressure") if k in cond])


def cilium_ipam(ctx: Ctx) -> list[str]:
    node = _node(ctx)
    cn = _get(f"/apis/cilium.io/v2/ciliumnodes/{node}", f"CiliumNode {node}")
    ipam = (cn.get("spec") or {}).get("ipam") or {}
    cidrs = ipam.get("podCIDRs") or []
    size = sum(max(0, ipaddress.ip_network(c, strict=False).num_addresses - 2) for c in cidrs)
    pods = [p for p in k8s.list_all("/api/v1/pods", {"fieldSelector": f"spec.nodeName={node}"})
            if not (p.get("spec") or {}).get("hostNetwork") and (p.get("status") or {}).get("phase") not in ("Succeeded", "Failed")]
    if not cidrs:
        return [f"노드 {node}: podCIDRs 없음 — IP 풀 {cut(ipam.get('pools'), 100)}", f"hostNetwork 아닌 Pod {len(pods)}개"]
    left = size - len(pods)
    return [f"노드 {node}: Pod CIDR {', '.join(cidrs)} — 쓸 수 있는 IP {size}개 중 약 {len(pods)}개 사용, 약 {left}개 남음",
            "사용량은 CiliumNode에 없어 그 노드의 hostNetwork 아닌 Pod 수로 어림했다"]


def csr(ctx: Ctx, signer: str) -> list[str]:
    mine = [c for c in k8s.list_all("/apis/certificates.k8s.io/v1/certificatesigningrequests") if (c.get("spec") or {}).get("signerName") == signer]
    pending = step_policies.pending_csrs(signer, ctx.node)
    head = f"signer {signer}: CSR {len(mine)}개 · 대기 {len(pending)}개" + (f"(노드 {ctx.node} 요청)" if ctx.node else "")
    rows = sorted(mine, key=lambda c: (c.get("metadata") or {}).get("creationTimestamp", ""), reverse=True)[:8]
    return [head] + [f"{c['metadata']['name']} 요청자 {(c.get('spec') or {}).get('username')} · "
                     f"{'·'.join(x.get('type', '') for x in (c.get('status') or {}).get('conditions') or []) or '대기'} · "
                     f"{_kst(c['metadata'].get('creationTimestamp'))}" for c in rows]


def node_evictions(ctx: Ctx) -> list[str]:
    node = _node(ctx)
    evicted = [str(x) for x in ctx.evidence.get("evicted_pods") or []]

    def here(e):
        obj = e.get("involvedObject") or {}
        return (e.get("source") or {}).get("host") == node or e.get("reportingInstance") == node \
            or f"{obj.get('namespace')}/{obj.get('name')}" in evicted
    return ([f"노드 {node}: 퇴거된 Pod {len(evicted)}개" + (f" — {', '.join(evicted[:4])}" if evicted else "")]
            + events("", "reason=Evicted", keep=here, limit=5, with_obj=True)
            + object_events("Node", node, "", 4))


def pod_describe(ctx: Ctx) -> list[str]:
    return pod_lines(_of(ctx, "Pod"))


def pod_status(ctx: Ctx) -> list[str]:
    pod = _of(ctx, "Pod")
    limits = {c.get("name"): ((c.get("resources") or {}).get("limits") or {}).get("memory", "없음") for c in (pod.get("spec") or {}).get("containers") or []}
    rows, kills = [], 0
    for prefix, s in _statuses(pod):
        for when, state in (("지금", s.get("state") or {}), ("마지막", s.get("lastState") or {})):
            t = state.get("terminated")
            if t:
                kills += t.get("exitCode") == 137
                rows.append(f"{prefix}{s.get('name')} {when} 종료 {t.get('reason')} 코드 {t.get('exitCode')} · {_kst(t.get('finishedAt'))} · "
                            f"memory limit {limits.get(s.get('name'), '-')} · 재시작 {s.get('restartCount', 0)}")
    meta = pod["metadata"]
    return [f"Pod {meta['namespace']}/{meta['name']}: 종료 기록 {len(rows)}개 · 코드 137 {kills}개"] + rows


def pod_events_spec(ctx: Ctx) -> list[str]:
    pod = _of(ctx, "Pod")
    spec = pod.get("spec") or {}
    ports = [f"{c.get('name')}:{p['hostPort']}/{p.get('protocol', 'TCP')}" for c in spec.get("containers") or []
             for p in c.get("ports") or [] if p.get("hostPort")]
    vols = spec.get("volumes") or []
    names = {k: [v[k].get(f) for v in vols if v.get(k)] for k, f in (("configMap", "name"), ("secret", "secretName"), ("persistentVolumeClaim", "claimName"))}
    meta = pod["metadata"]
    return ([f"Pod {meta['namespace']}/{meta['name']}: hostPort {', '.join(ports) or '없음'} · ConfigMap {', '.join(names['configMap']) or '-'} · "
             f"Secret {', '.join(names['secret']) or '-'}(이름만) · PVC {', '.join(names['persistentVolumeClaim']) or '-'}"]
            + object_events("Pod", meta["name"], meta["namespace"], 8))


def workload_events(ctx: Ctx) -> list[str]:
    _of(ctx, "ReplicaSet", "Deployment", "StatefulSet", "DaemonSet")
    evs = object_events(ctx.kind, ctx.name, ctx.namespace, 8)
    return [f"{ctx.kind} {ctx.namespace}/{ctx.name} 이벤트 {len(evs)}개(최근 순)" + ("" if evs else " — 없음(이벤트는 1시간 보관)")] + evs


def unready_pods(ctx: Ctx) -> list[str]:
    obj = _of(ctx, "ReplicaSet", "Deployment", "StatefulSet", "Job")
    pods = owned_pods(obj)
    bad = [p for p in pods if not _ready(p) and (p.get("status") or {}).get("phase") != "Succeeded"]
    out = [f"{ctx.kind} {ctx.namespace}/{ctx.name}: Pod {len(pods)}개 중 준비 안 됨 {len(bad)}개"]
    for p in bad[:2]:
        out += pod_lines(p, n_events=3)
    return out


def workload_pods(ctx: Ctx, attach: bool = False) -> list[str]:
    obj = _of(ctx, "StatefulSet", "Deployment", "ReplicaSet", "DaemonSet")
    st = obj.get("status") or {}
    revision = st.get("updateRevision", "") if ctx.kind == "StatefulSet" else ""
    pods = owned_pods(obj)
    out = [f"{ctx.kind} {ctx.namespace}/{ctx.name}: Pod {len(pods)}개 · 준비 {sum(_ready(p) for p in pods)} · 목표 {(obj.get('spec') or {}).get('replicas', '-')}"
           + (f" · 목표 리비전 {revision} · 현재 리비전 {st.get('currentRevision', '-')}" if revision else "")]
    out += [_pod_brief(p, revision) for p in pods[:8]]
    if attach:
        out += events(ctx.namespace, "reason=FailedAttachVolume", keep=lambda e: "Multi-Attach" in str(e.get("message")), limit=3, with_obj=True)
    return out


def _sts_pvcs(obj: dict) -> list[dict]:
    meta = obj["metadata"]
    tmpl = [((t.get("metadata") or {}).get("name", "")) for t in (obj.get("spec") or {}).get("volumeClaimTemplates") or []]
    prefixes = tuple(f"{t}-{meta['name']}-" for t in tmpl if t)
    if not prefixes:
        return []
    return [c for c in k8s.list_all(f"/api/v1/namespaces/{meta['namespace']}/persistentvolumeclaims") if c["metadata"]["name"].startswith(prefixes)]


def _pvc_lines(pvcs: list[dict]) -> list[str]:
    out = []
    for c in sorted(pvcs, key=lambda c: c["metadata"]["name"])[:6]:
        spec, st = c.get("spec") or {}, c.get("status") or {}
        out.append(f"PVC {c['metadata']['name']}: {st.get('phase', '?')} · 볼륨 {spec.get('volumeName') or '-'} · StorageClass "
                   f"{spec.get('storageClassName') or '-'} · 요청 {((spec.get('resources') or {}).get('requests') or {}).get('storage', '-')}")
        if st.get("phase") != "Bound":
            out += object_events("PersistentVolumeClaim", c["metadata"]["name"], c["metadata"]["namespace"], 2)
    return out


def pvcs(ctx: Ctx) -> list[str]:
    if ctx.kind == "StatefulSet":
        found = _sts_pvcs(_of(ctx, "StatefulSet"))
        head = f"StatefulSet {ctx.namespace}/{ctx.name}: PVC {len(found)}개"
    elif ctx.kind == "PersistentVolumeClaim" and ctx.name:
        found = [_get(f"/api/v1/namespaces/{ctx.namespace}/persistentvolumeclaims/{ctx.name}", f"PVC {ctx.namespace}/{ctx.name}")]
        head = f"PVC {ctx.namespace}/{ctx.name}"
    elif ctx.namespace:
        found = [c for c in k8s.list_all(f"/api/v1/namespaces/{ctx.namespace}/persistentvolumeclaims")
                 if (c.get("status") or {}).get("phase") == "Pending"]
        head = f"네임스페이스 {ctx.namespace}: Pending PVC {len(found)}개"
    else:
        raise NoTarget("이벤트에 StatefulSet·PVC·네임스페이스가 없다")
    return [head] + _pvc_lines(found)


def _endpoint_lines(ns: str, svc: str) -> str:
    slices = k8s.list_all(f"/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices", {"labelSelector": f"kubernetes.io/service-name={svc}"})
    eps = [e for s in slices for e in s.get("endpoints") or []]
    ready = sum(1 for e in eps if (e.get("conditions") or {}).get("ready"))
    return f"Service {ns}/{svc}: 엔드포인트 {len(eps)}개 · 준비 {ready}개" + ("" if slices else "(EndpointSlice 없음)")


def pvc_endpoints(ctx: Ctx) -> list[str]:
    obj = _of(ctx, "StatefulSet")
    svc = (obj.get("spec") or {}).get("serviceName") or ""
    found = _sts_pvcs(obj)
    return ([f"StatefulSet {ctx.namespace}/{ctx.name}: PVC {len(found)}개 · Service {svc or '없음'}"]
            + ([_endpoint_lines(ctx.namespace, svc)] if svc else []) + _pvc_lines(found))


def _probe(p: dict | None) -> str:
    if not p:
        return "없음"
    how = ("httpGet " + f"{p['httpGet'].get('path', '/')}:{p['httpGet'].get('port')}" if p.get("httpGet") else
           f"tcpSocket :{p['tcpSocket'].get('port')}" if p.get("tcpSocket") else
           f"grpc :{p['grpc'].get('port')}" if p.get("grpc") else "exec(명령은 적지 않는다)" if p.get("exec") else "?")
    return (f"{how} · 시작 대기 {p.get('initialDelaySeconds', 0)}s · 주기 {p.get('periodSeconds', 10)}s · 제한 {p.get('timeoutSeconds', 1)}s · "
            f"실패 {p.get('failureThreshold', 3)}회")


def probe_spec(ctx: Ctx) -> list[str]:
    obj = _of(ctx, "Deployment", "StatefulSet", "ReplicaSet")
    containers = (((obj.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
    out = [f"{ctx.kind} {ctx.namespace}/{ctx.name}: readinessProbe가 있는 컨테이너 {sum(1 for c in containers if c.get('readinessProbe'))}/{len(containers)}"]
    out += [f"{c.get('name')}: readinessProbe {_probe(c.get('readinessProbe'))}" for c in containers]
    return out + events(ctx.namespace, "reason=Unhealthy", keep=lambda e: str((e.get("involvedObject") or {}).get("name", "")).startswith(ctx.name + "-"),
                        limit=4, with_obj=True)


def deploy_status(ctx: Ctx) -> list[str]:
    obj = _of(ctx, "Deployment")
    st = obj.get("status") or {}
    return ([f"Deployment {ctx.namespace}/{ctx.name}: 목표 {(obj.get('spec') or {}).get('replicas', '-')} · 업데이트 {st.get('updatedReplicas', 0)} · "
             f"준비 {st.get('readyReplicas', 0)} · 가용 {st.get('availableReplicas', 0)} · 불가 {st.get('unavailableReplicas', 0)} · "
             f"세대 {(obj.get('metadata') or {}).get('generation')}/{st.get('observedGeneration')}"]
            + [f"조건 {c.get('type')}={c.get('status')} {c.get('reason') or ''} {cut(c.get('message'), 120)}".rstrip() for c in st.get("conditions") or []])


def controller_manager(ctx: Ctx, grep: bool = False) -> list[str]:
    pod = _cp_pod("kube-controller-manager")
    key = f"{ctx.namespace}/{ctx.name}" if grep else ""
    if grep and not ctx.name:
        raise NoTarget("이벤트에 객체 이름이 없다")
    logs = _log_tail(pod)
    picked = [line for line in logs if (key in line if key else line[:1] in ("E", "W"))][-8:]
    return [f"kube-controller-manager {_cp_status(pod)}"] + (picked or [f"최근 로그 {len(logs)}줄에 {'이 객체(' + key + ')' if key else '오류·경고'} 줄 없음"])


def sts_spec(ctx: Ctx) -> list[str]:
    obj = _of(ctx, "StatefulSet")
    spec, st = obj.get("spec") or {}, obj.get("status") or {}
    vct = [(t.get("metadata") or {}).get("name") for t in spec.get("volumeClaimTemplates") or []]
    head = (f"StatefulSet {ctx.namespace}/{ctx.name}: 세대 {(obj.get('metadata') or {}).get('generation')} · 관측 {st.get('observedGeneration')} · "
            f"updateStrategy {(spec.get('updateStrategy') or {}).get('type', '-')} · 불변 필드 serviceName {spec.get('serviceName') or '-'} · "
            f"volumeClaimTemplates {', '.join(vct) or '-'} · selector {cut((spec.get('selector') or {}).get('matchLabels'), 60)} · "
            f"podManagementPolicy {spec.get('podManagementPolicy', 'OrderedReady')}")
    try:
        logs = controller_manager(ctx, grep=True)
    except NoTarget as exc:
        logs = [f"컨트롤러 로그 없음 — {exc}"]
    return [head] + logs


def webhooks(ctx: Ctx, endpoints: bool = False) -> list[str]:
    out = []
    for kind, path in (("검증", "validatingwebhookconfigurations"), ("변경", "mutatingwebhookconfigurations")):
        for cfg in k8s.list_all(f"/apis/admissionregistration.k8s.io/v1/{path}"):
            for wh in cfg.get("webhooks") or []:
                svc = (wh.get("clientConfig") or {}).get("service") or {}
                where = f"Service {svc.get('namespace')}/{svc.get('name')}" if svc else "URL"
                line = f"{kind} {cfg['metadata']['name']}/{wh.get('name')}: failurePolicy {wh.get('failurePolicy', 'Fail')} · timeout {wh.get('timeoutSeconds', 10)}s · {where}"
                if endpoints and svc:
                    line += " · " + _endpoint_lines(svc.get("namespace", ""), svc.get("name", "")).split(": ", 1)[1]
                out.append(line)
    return [f"webhook {len(out)}개" + ("" if out else " — API 서버 요청을 가로채는 webhook이 없다")] + out


def ds_vs_nodes(ctx: Ctx) -> list[str]:
    obj = _of(ctx, "DaemonSet")
    tspec = (((obj.get("spec") or {}).get("template") or {}).get("spec") or {})
    on = {(p.get("spec") or {}).get("nodeName") for p in owned_pods(obj)}
    rows, wrong = [], 0
    for n in k8s.list_all("/api/v1/nodes"):
        name, should = n["metadata"]["name"], daemon_fit.should_run(obj, n)
        bad = name in on and daemon_fit.should_run(obj, n, keep_running=True) is False
        wrong += bad
        rows.append(f"{name}: 돌아야 함 {'예' if should else '아니오' if should is False else '모름'} · Pod {'있음' if name in on else '없음'}"
                    + (" ← 잘못 배치" if bad else " (NoSchedule taint — 새 배치만 막고 떠 있는 Pod는 그대로)" if should is False and name in on else ""))
    return ([f"DaemonSet {ctx.namespace}/{ctx.name}: nodeSelector {cut(tspec.get('nodeSelector') or '-', 80)} · affinity {'있음' if tspec.get('affinity') else '없음'} · "
             f"toleration {len(tspec.get('tolerations') or [])}개 · 잘못 배치 {wrong}곳"] + rows)


def ds_describe(ctx: Ctx) -> list[str]:
    obj = _of(ctx, "DaemonSet")
    st = obj.get("status") or {}
    rows, total = step_policies.daemonset_nodes(ctx.namespace, ctx.name)
    return ([f"DaemonSet {ctx.namespace}/{ctx.name}: 돌아야 할 노드 {total} · 준비 안 된 노드 {len(rows)} · 예정 {st.get('desiredNumberScheduled', 0)} · "
             f"배치 {st.get('currentNumberScheduled', 0)} · 준비 {st.get('numberReady', 0)} · 업데이트 {st.get('updatedNumberScheduled', 0)}"]
            + [f"{r['node']}: Pod {r['pod'] or '없음'} — {r['reason']}{' (자원 부족)' if r['shortage'] else ''}" for r in rows[:6]]
            + object_events("DaemonSet", ctx.name, ctx.namespace, 4))


def node_alloc_hostport(ctx: Ctx) -> list[str]:
    obj = _of(ctx, "DaemonSet")
    rows, _ = step_policies.daemonset_nodes(ctx.namespace, ctx.name)
    if not rows:
        return [f"DaemonSet {ctx.namespace}/{ctx.name}: 돌아야 하는 모든 노드에서 준비됨"]
    want = {p["hostPort"] for c in (((obj.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
            for p in c.get("ports") or [] if p.get("hostPort")}
    used = _requests_by_node()
    out = [f"DaemonSet {ctx.namespace}/{ctx.name}: 준비 안 된 노드 {len(rows)}곳 · DaemonSet hostPort {', '.join(map(str, sorted(want))) or '없음'}"]
    for r in rows[:5]:
        node = workloads.get("Node", "", r["node"]) or {}
        alloc = (node.get("status") or {}).get("allocatable") or {}
        clash = sorted({p["hostPort"] for pod in k8s.list_all("/api/v1/pods", {"fieldSelector": f"spec.nodeName={r['node']}"})
                        if (pod.get("metadata") or {}).get("name") != r["pod"]
                        for c in (pod.get("spec") or {}).get("containers") or [] for p in c.get("ports") or [] if p.get("hostPort") in want})
        u = used.get(r["node"], {"cpu": 0.0, "memory": 0.0})
        out.append(f"{r['node']}: cpu 요청 {u['cpu']:.0f}/{parse_cpu_millicores(alloc.get('cpu')):.0f}m · memory {u['memory'] / _MI:.0f}/"
                   f"{parse_bytes(alloc.get('memory')) / _MI:.0f}Mi · hostPort 충돌 {', '.join(map(str, clash)) or '없음'}")
    return out


def cron_jobs(ctx: Ctx) -> list[str]:
    cron = _of(ctx, "CronJob")
    st = cron.get("status") or {}
    jobs = [j for j in k8s.list_all(f"/apis/batch/v1/namespaces/{ctx.namespace}/jobs")
            if any(o.get("kind") == "CronJob" and o.get("name") == ctx.name for o in (j.get("metadata") or {}).get("ownerReferences") or [])]
    jobs.sort(key=lambda j: (j.get("status") or {}).get("startTime") or j["metadata"].get("creationTimestamp", ""), reverse=True)
    failed = sum(1 for j in jobs if workloads.job_finished(j) == "Failed")
    return ([f"CronJob {ctx.namespace}/{ctx.name}: 하위 Job {len(jobs)}개 · 실패 {failed} · 마지막 스케줄 {_kst(st.get('lastScheduleTime'))} · "
             f"마지막 성공 {_kst(st.get('lastSuccessfulTime'))}"]
            + [f"{j['metadata']['name']}: {workloads.job_finished(j) or '실행 중'} · 시작 {_kst((j.get('status') or {}).get('startTime'))} · "
               f"실패 Pod {(j.get('status') or {}).get('failed', 0)}" for j in jobs[:8]])


def job_describe(ctx: Ctx) -> list[str]:
    job = _of(ctx, "Job")
    spec, st = job.get("spec") or {}, job.get("status") or {}
    return ([f"Job {ctx.namespace}/{ctx.name}: backoffLimit {spec.get('backoffLimit', 6)} · activeDeadlineSeconds {spec.get('activeDeadlineSeconds', '없음')} · "
             f"completions {spec.get('completions', 1)} · 실행 {st.get('active', 0)} · 성공 {st.get('succeeded', 0)} · 실패 {st.get('failed', 0)}"]
            + [f"조건 {c.get('type')}={c.get('status')} {c.get('reason') or ''} {cut(c.get('message'), 120)}".rstrip() for c in st.get("conditions") or []]
            + object_events("Job", ctx.name, ctx.namespace, 4))


def quotas(ctx: Ctx) -> list[str]:
    ns = ctx.namespace or (ctx.evidence.get("labels") or {}).get("namespace", "")
    if not ns:
        raise NoTarget("이벤트에 네임스페이스가 없다")
    out, hit = [], 0
    for q in k8s.list_all(f"/api/v1/namespaces/{ns}/resourcequotas"):
        hard, used = (q.get("spec") or {}).get("hard") or {}, (q.get("status") or {}).get("used") or {}
        for r in sorted(hard):
            full = r in used and _qty(r, used[r]) >= _qty(r, hard[r]) > 0
            hit += full
            out.append(f"{q['metadata']['name']} {r}: {used.get(r, '?')}/{hard[r]}" + (" ← 한도" if full else ""))
    return [f"네임스페이스 {ns}: 쿼터 항목 {len(out)}개 · 한도에 닿은 항목 {hit}개"] + out


def quotas_cluster(ctx: Ctx) -> list[str]:
    rows = []
    for q in k8s.list_all("/api/v1/resourcequotas"):
        hard, used = (q.get("spec") or {}).get("hard") or {}, (q.get("status") or {}).get("used") or {}
        key = next((k for k in ("requests.cpu", "cpu", "limits.cpu") if k in hard), "")
        if key:
            rows.append((_qty(key, hard[key]), f"{q['metadata']['namespace']}/{q['metadata']['name']} {key}: hard {hard[key]} · used {used.get(key, '?')}"))
    alloc = sum(parse_cpu_millicores(((n.get("status") or {}).get("allocatable") or {}).get("cpu")) for n in k8s.list_all("/api/v1/nodes"))
    rows.sort(key=lambda r: -r[0])
    return [f"CPU 쿼터 {len(rows)}개 · hard 합 {sum(r[0] for r in rows) / 1000:g}코어 · 클러스터 allocatable {alloc / 1000:g}코어"] + [r[1] for r in rows[:8]]


def capacity(ctx: Ctx, cpu_only: bool = False) -> list[str]:
    used = _requests_by_node()
    rows, tc, ta, tm, tma, biggest = [], 0.0, 0.0, 0.0, 0.0, 0.0
    for n in k8s.list_all("/api/v1/nodes"):
        name, alloc = n["metadata"]["name"], (n.get("status") or {}).get("allocatable") or {}
        a, am = parse_cpu_millicores(alloc.get("cpu")), parse_bytes(alloc.get("memory"))
        u = used.get(name, {"cpu": 0.0, "memory": 0.0})
        tc, ta, tm, tma, biggest = tc + u["cpu"], ta + a, tm + u["memory"], tma + am, max(biggest, a)
        line = f"{name}: cpu 요청 {u['cpu']:.0f}/{a:.0f}m({u['cpu'] / a * 100 if a else 0:.0f}%)"
        rows.append(line if cpu_only else line + f" · memory {u['memory'] / _MI:.0f}/{am / _MI:.0f}Mi({u['memory'] / am * 100 if am else 0:.0f}%)")
    head = f"노드 {len(rows)}대 — cpu 요청 합 {tc:.0f}/{ta:.0f}m · 가장 큰 노드가 빠지면 allocatable {ta - biggest:.0f}m"
    return [head if cpu_only else head + f" · memory 요청 합 {tm / _MI:.0f}/{tma / _MI:.0f}Mi"] + rows


def priority(ctx: Ctx) -> list[str]:
    pcs = sorted(k8s.list_all("/apis/scheduling.k8s.io/v1/priorityclasses"), key=lambda p: -(p.get("value") or 0))
    count, best = {}, 0
    for p in k8s.list_all("/api/v1/pods"):
        if (p.get("status") or {}).get("phase") in ("Succeeded", "Failed"):
            continue
        name = (p.get("spec") or {}).get("priorityClassName") or "(없음 — 0)"
        count[name] = count.get(name, 0) + 1
        best += (p.get("status") or {}).get("qosClass") == "BestEffort"
    return ([f"PriorityClass {len(pcs)}개 · 실행 중 Pod의 BestEffort {best}개"]
            + [f"{p['metadata']['name']}: 값 {p.get('value')} · 선점 {p.get('preemptionPolicy', 'PreemptLowerPriority')} · 기본 {'예' if p.get('globalDefault') else '아니오'} · "
               f"Pod {count.get(p['metadata']['name'], 0)}개" for p in pcs]
            + [f"PriorityClass 없음: Pod {count.get('(없음 — 0)', 0)}개"])


def ns_quota_events(ctx: Ctx) -> list[str]:
    ns = ctx.namespace or (ctx.evidence.get("labels") or {}).get("namespace", "")
    if not ns:
        raise NoTarget("이벤트에 네임스페이스가 없다")
    evs = events(ns, keep=lambda e: "exceeded quota" in str(e.get("message")) or e.get("reason") == "FailedCreate", limit=6, with_obj=True)
    return [f"네임스페이스 {ns}: 쿼터 초과·생성 실패 이벤트 {len(evs)}개" + ("" if evs else " — 없음(이벤트는 1시간 보관)")] + evs


def pv_describe(ctx: Ctx) -> list[str]:
    if ctx.kind != "PersistentVolume" or not ctx.name:
        raise NoTarget("이벤트에 PV 이름이 없다")
    pv = _get(f"/api/v1/persistentvolumes/{ctx.name}", f"PV {ctx.name}")
    spec, st = pv.get("spec") or {}, pv.get("status") or {}
    claim = spec.get("claimRef") or {}
    return ([f"PV {ctx.name}: {st.get('phase', '?')} {st.get('reason') or ''} {cut(st.get('message'), 100)} · 바인딩 "
             f"{claim.get('namespace', '-')}/{claim.get('name', '-')} · StorageClass {spec.get('storageClassName') or '-'} · "
             f"reclaim {spec.get('persistentVolumeReclaimPolicy', '-')}".replace("  ", " ")]
            + object_events("PersistentVolume", ctx.name, "", 5))


def storageclasses(ctx: Ctx) -> list[str]:
    scs = k8s.list_all("/apis/storage.k8s.io/v1/storageclasses")
    prov = [p for p in k8s.list_all("/api/v1/pods") if any(k in p["metadata"]["name"] for k in ("provisioner", "csi"))]
    out = [f"StorageClass {len(scs)}개 · 프로비저너·CSI Pod {len(prov)}개" + (" — 동적 프로비저닝 수단이 없다" if not scs else "")]
    out += [f"{s['metadata']['name']}: provisioner {s.get('provisioner')} · 기본 "
            f"{'예' if (s['metadata'].get('annotations') or {}).get('storageclass.kubernetes.io/is-default-class') == 'true' else '아니오'} · "
            f"확장 {'허용' if s.get('allowVolumeExpansion') else '안 됨'} · {s.get('volumeBindingMode', 'Immediate')}" for s in scs]
    return out + [_pod_brief(p) for p in prov[:4]]


def hpa_describe(ctx: Ctx) -> list[str]:
    hpa = _of(ctx, "HorizontalPodAutoscaler")
    spec, st = hpa.get("spec") or {}, hpa.get("status") or {}
    target = spec.get("scaleTargetRef") or {}
    return ([f"HPA {ctx.namespace}/{ctx.name}: 대상 {target.get('kind')}/{target.get('name')} · {spec.get('minReplicas', 1)}~{spec.get('maxReplicas')} · "
             f"현재 {st.get('currentReplicas', '-')} · 목표 {st.get('desiredReplicas', '-')} · 메트릭 {len(spec.get('metrics') or [])}개"]
            + [f"조건 {c.get('type')}={c.get('status')} {c.get('reason') or ''} {cut(c.get('message'), 120)}".rstrip() for c in st.get("conditions") or []]
            + object_events("HorizontalPodAutoscaler", ctx.name, ctx.namespace, 4))


def apiserver_pod(ctx: Ctx) -> list[str]:
    pod = _cp_pod("kube-apiserver")
    return [f"kube-apiserver {_cp_status(pod)}"] + pod_lines(pod, n_events=3)[1:]


_ETCD_PORT_OOM = ("etcd", "bind", "address already in use", "OOM", "out of memory", "connection refused", "panic")


def apiserver_logs(ctx: Ctx, errors_only: bool = False) -> list[str]:
    pod = _cp_pod("kube-apiserver")
    logs = _log_tail(pod)
    if errors_only:
        picked, what = [line for line in logs if line[:1] == "E"][-8:], "오류(E) 줄"
    else:
        picked, what = [line for line in logs if any(k.lower() in line.lower() for k in _ETCD_PORT_OOM)][-8:], "etcd·포트·OOM 관련 줄"
    return [f"kube-apiserver 로그 최근 {len(logs)}줄 중 {what} {len(picked)}개"] + picked


def readyz(ctx: Ctx) -> list[str]:
    lines = k8s.get_text("/readyz?verbose").splitlines()
    etcd = [line for line in lines if "etcd" in line]
    failed = [line for line in lines if line.startswith("[-]")]
    return [f"readyz {'통과' if not failed else f'실패 {len(failed)}개'} · etcd 검사 {len(etcd)}개"] + etcd + failed[:5]


def metrics(ctx: Ctx, prefix: str) -> list[str]:
    rows = [line for line in k8s.get_text("/metrics").splitlines() if line.startswith(prefix)]

    def val(line):
        try:
            return float(line.rsplit(" ", 1)[1])
        except (IndexError, ValueError):
            return 0.0
    rows.sort(key=val, reverse=True)
    return [f"{prefix} 시계열 {len(rows)}개" + ("" if rows else " — 기록 없음(0)")] + rows[:8]
