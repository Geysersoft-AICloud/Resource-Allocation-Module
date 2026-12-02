import json
import logging
import math
import os
import time
import urllib.request
from urllib.parse import urlencode

from src import config
from src.dpe import node_scaling
from src.gateway import gateway
from src.gateway.store import _store, _store_lock
from src.k8s import client as k8s
from src.models import PolicyCandidate, PolicyStatus, PolicyType, utc_now_str

logger = logging.getLogger(__name__)

TRIGGER_RULE = "RGS-TARGET-CONTROLLER"
_R = (0.4, 0.8, 1.2, 1.6, 2.0, 2.4, 2.8, 3.2, 3.6, 4.0, 4.5, 5.0, 5.5)
_U = (24.55, 45.01, 56.61, 67.95, 70.16, 78.71, 81.69, 84.02, 85.33, 85.97, 86.15, 87.24, 89.64)
_ACTIVE = {PolicyStatus.PENDING, PolicyStatus.AUTO_APPROVED, PolicyStatus.AWAITING_APPROVAL,
           PolicyStatus.APPROVED, PolicyStatus.EXECUTING, PolicyStatus.EXECUTED}
_NODE_SCALE = {PolicyType.NODE_SCALE_OUT, PolicyType.NODE_SCALE_IN}

_state = {"last_action": -math.inf, "streak": None}


def reset():
    _state["last_action"] = -math.inf
    _state["streak"] = None


def uhat1(x: float) -> float:
    if x <= _R[0]:
        return _U[0] * max(x, 0.0) / _R[0]
    if x >= _R[-1]:
        return _U[-1]
    for i in range(len(_R) - 1):
        if _R[i] <= x <= _R[i + 1]:
            t = (x - _R[i]) / (_R[i + 1] - _R[i])
            return _U[i] + t * (_U[i + 1] - _U[i])
    return _U[-1]


def target_n(lam: float, nmax: int) -> int:
    ok = [n for n in range(1, nmax + 1) if lam / n <= config.RGS_TARGET_GUARD_RPS] or [nmax]
    return min(ok, key=lambda n: abs(uhat1(lam / n) - config.RGS_TARGET_TG))


def decide(lam: float, n: int, nmax: int) -> int:
    ideal = target_n(lam, nmax)
    if lam / n > config.RGS_TARGET_GUARD_RPS:
        _state["streak"] = None
        return ideal
    if ideal == n:
        _state["streak"] = None
        return n
    s = _state["streak"]
    cnt = s[1] + 1 if s and s[0] == ideal else 1
    if cnt >= config.RGS_TARGET_HYST_K:
        _state["streak"] = None
        return ideal
    _state["streak"] = (ideal, cnt)
    return n


def query_lambda() -> float | None:
    url = f"{config.RGS_PROMETHEUS_URL}/api/v1/query?" + urlencode({"query": config.RGS_LAMBDA_QUERY})
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            body = json.loads(resp.read())
        result = body.get("data", {}).get("result", [])
        if body.get("status") != "success" or not result:
            return None
        v = float(result[0]["value"][1])
        return v if math.isfinite(v) else None
    except Exception as exc:
        logger.warning("target_controller_lambda_query_failed err=%s", exc)
        return None


def _scale_policy_active() -> bool:
    with _store_lock:
        return any(p.policy_type in _NODE_SCALE and p.status in _ACTIVE and p.trigger_rule == TRIGGER_RULE
                   for p in _store.values())


def _log(rec: dict):
    rec = {"ts": utc_now_str(), "mode": "dry_run" if config.DPE_TARGET_DRY_RUN else "live", **rec}
    try:
        os.makedirs(os.path.dirname(config.RGS_TARGET_LOG_PATH), exist_ok=True)
        with open(config.RGS_TARGET_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError as exc:
        logger.warning("target_controller_log_failed err=%s", exc)


def evaluate(now: float | None = None) -> list[PolicyCandidate]:
    now = time.time() if now is None else now
    try:
        pool = node_scaling._pool()
    except k8s.K8sApiError as exc:
        _log({"skip": "k8s_error", "err": str(exc)})
        return []
    scalable = [x for x in pool if x["scalable"] and x["gpu"] > 0]
    serving = sorted(x["name"] for x in scalable if node_scaling._in_service(x))
    n = len(serving)
    nmax = min(config.RGS_TARGET_NMAX, len(scalable))
    rec = {"n": n, "nmax": nmax, "serving": serving}
    if n == 0 or nmax == 0:
        _log({**rec, "skip": "no_serving_node"})
        return []
    if _scale_policy_active():
        _log({**rec, "skip": "scale_policy_active", "streak": _state["streak"]})
        return []
    lam = query_lambda()
    if lam is None:
        _log({**rec, "skip": "no_lambda", "streak": _state["streak"]})
        return []
    ideal = target_n(lam, nmax)
    t = decide(lam, n, nmax)
    cooldown_left = max(0.0, config.RGS_TARGET_COOLDOWN_SECONDS - (now - _state["last_action"]))
    rec.update(lam=round(lam, 4), lam_per_gpu=round(lam / n, 4), uhat=round(uhat1(lam / n), 2), ideal=ideal,
               target=t, streak=_state["streak"], cooldown_left=round(cooldown_left, 1))
    if t == n:
        _log({**rec, "decision": "hold"})
        return []
    if cooldown_left > 0:
        _log({**rec, "decision": "hold", "skip": "cooldown"})
        return []
    direction = "out" if t > n else "in"
    if direction == "out":
        targets = node_scaling._scaled_in(pool)[: t - n]
    else:
        targets = sorted(serving, reverse=True)[: n - t]
    if not targets:
        _log({**rec, "decision": "hold", "skip": "no_target_node"})
        return []
    if config.DPE_TARGET_DRY_RUN:
        _state["last_action"] = now
        _log({**rec, "decision": f"scale_{direction}", "targets": targets, "dry_run": True})
        return []
    out = []
    evidence = {"lambda": rec["lam"], "n": n, "target_n": t, "ideal_n": ideal, "uhat": rec["uhat"],
                "tg": config.RGS_TARGET_TG}
    for node in targets:
        p = node_scaling._policy(
            direction, node,
            f"[RGS 목표 기반 제어] λ={lam:.2f} req/s, 서비스 GPU {n}→{t}: 워커 {node}를 "
            f"{'확장(투입)' if direction == 'out' else '축소(회수)'}한다.",
            node_scaling._OUT_IMPACT if direction == "out" else node_scaling._IN_IMPACT,
            {"trigger_rule": TRIGGER_RULE, "priority": 2, "evidence": evidence},
            {"reason": "rgs_target", "from_n": n, "to_n": t},
        )
        if p:
            out.append(p)
    if out:
        _state["last_action"] = now
    _log({**rec, "decision": f"scale_{direction}", "targets": targets, "policies": [p.policy_id for p in out]})
    return out
