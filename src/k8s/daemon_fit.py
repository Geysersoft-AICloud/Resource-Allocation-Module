
DAEMON_TOLERATIONS = [
    {"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute"},
    {"key": "node.kubernetes.io/unreachable", "operator": "Exists", "effect": "NoExecute"},
    {"key": "node.kubernetes.io/disk-pressure", "operator": "Exists", "effect": "NoSchedule"},
    {"key": "node.kubernetes.io/memory-pressure", "operator": "Exists", "effect": "NoSchedule"},
    {"key": "node.kubernetes.io/pid-pressure", "operator": "Exists", "effect": "NoSchedule"},
    {"key": "node.kubernetes.io/unschedulable", "operator": "Exists", "effect": "NoSchedule"},
]
HOST_NETWORK_TOLERATION = {"key": "node.kubernetes.io/network-unavailable", "operator": "Exists", "effect": "NoSchedule"}


def should_run(daemonset: dict, node: dict | None, keep_running: bool = False) -> bool | None:
    if node is None:
        return None
    spec = ((daemonset.get("spec") or {}).get("template") or {}).get("spec") or {}
    meta = node.get("metadata") or {}
    labels, name = meta.get("labels") or {}, meta.get("name", "")
    if spec.get("nodeName") and spec["nodeName"] != name:
        return False
    if any(labels.get(k) != v for k, v in (spec.get("nodeSelector") or {}).items()):
        return False
    terms = (((spec.get("affinity") or {}).get("nodeAffinity") or {})
             .get("requiredDuringSchedulingIgnoredDuringExecution") or {}).get("nodeSelectorTerms")
    if terms is not None:
        fits = _any_term(terms, labels, name)
        if fits is not True:
            return fits
    tolerations = list(spec.get("tolerations") or []) + DAEMON_TOLERATIONS
    if spec.get("hostNetwork"):
        tolerations.append(HOST_NETWORK_TOLERATION)
    effects = ("NoExecute",) if keep_running else ("NoSchedule", "NoExecute")
    for taint in (node.get("spec") or {}).get("taints") or []:
        if taint.get("effect") in effects and not any(_tolerates(t, taint) for t in tolerations):
            return False
    return True


def _any_term(terms: list, labels: dict, name: str) -> bool | None:
    unknown = False
    for term in terms:
        exprs = [(e, labels) for e in term.get("matchExpressions") or []]
        exprs += [(e, {"metadata.name": name}) for e in term.get("matchFields") or []]
        if not exprs:
            continue
        results = [_match(e, values) for e, values in exprs]
        if all(r is True for r in results):
            return True
        unknown = unknown or (None in results and False not in results)
    return None if unknown else False


def _match(expr: dict, labels: dict) -> bool | None:
    key, op, values = expr.get("key"), expr.get("operator"), expr.get("values") or []
    if op == "In":
        return key in labels and labels[key] in values
    if op == "NotIn":
        return key not in labels or labels[key] not in values
    if op == "Exists":
        return key in labels
    if op == "DoesNotExist":
        return key not in labels
    if op in ("Gt", "Lt") and len(values) == 1:
        try:
            have, want = int(labels[key]), int(values[0])
        except (KeyError, ValueError):
            return False
        return have > want if op == "Gt" else have < want
    return None


def _tolerates(toleration: dict, taint: dict) -> bool:
    if toleration.get("effect") and toleration["effect"] != taint.get("effect"):
        return False
    if (toleration.get("operator") or "Equal") == "Exists":
        return not toleration.get("key") or toleration["key"] == taint.get("key")
    return toleration.get("key") == taint.get("key") and (toleration.get("value") or "") == (taint.get("value") or "")
