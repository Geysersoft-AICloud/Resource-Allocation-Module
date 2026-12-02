import statistics
import threading
from collections import deque

from src import config
from src.k8s.state import ClusterState

_lock = threading.Lock()
_pod_starts: deque = deque(maxlen=config.STATE_POD_START_SAMPLES)
_pod_seen: deque = deque(maxlen=5000)
_cron_runs: dict[str, deque] = {}
_cron_seen: dict[str, deque] = {}
_NOT_START_LATENCY = {"ImagePullBackOff", "ErrImagePull", "InvalidImageName", "CrashLoopBackOff",
                      "CreateContainerConfigError", "CreateContainerError", "RunContainerError"}


def reset():
    with _lock:
        _pod_starts.clear()
        _pod_seen.clear()
        _cron_runs.clear()
        _cron_seen.clear()


def export() -> dict:
    with _lock:
        return {"pod_starts": list(_pod_starts), "pod_seen": list(_pod_seen),
                "cron_runs": {k: list(v) for k, v in _cron_runs.items()},
                "cron_seen": {k: list(v) for k, v in _cron_seen.items()}}


def load(data: dict) -> None:
    with _lock:
        _pod_starts.extend(data.get("pod_starts", []))
        _pod_seen.extend(data.get("pod_seen", []))
        for k, v in data.get("cron_runs", {}).items():
            _cron_runs[k] = deque(v, maxlen=config.STATE_CRONJOB_SAMPLES)
        for k, v in data.get("cron_seen", {}).items():
            _cron_seen[k] = deque(v, maxlen=config.STATE_CRONJOB_SAMPLES * 2)


def upper(samples) -> tuple[float, float, float]:
    values = list(samples)
    mean = statistics.fmean(values)
    std = statistics.pstdev(values) if len(values) > 1 else 0.0
    return mean, std, mean + config.STATE_BASELINE_SIGMA * std


def _start_duration(pod) -> float | None:
    if pod.scheduled_at is None or not pod.containers:
        return None
    if any(c.started_at is None or c.restart_count > 0 for c in pod.containers):
        return None
    return max(c.started_at for c in pod.containers) - pod.scheduled_at


def observe(state: ClusterState) -> None:
    with _lock:
        for p in state.pods:
            if p.uid and p.uid not in _pod_seen:
                duration = _start_duration(p)
                if duration is not None and duration >= 0:
                    _pod_starts.append(round(duration, 3))
                    _pod_seen.append(p.uid)
        for j in state.jobs:
            if not j.owner_cronjob or j.succeeded <= 0 or j.start_time is None or j.completion_time is None:
                continue
            key = f"{j.namespace}/{j.owner_cronjob}"
            seen = _cron_seen.setdefault(key, deque(maxlen=config.STATE_CRONJOB_SAMPLES * 2))
            if j.name not in seen:
                _cron_runs.setdefault(key, deque(maxlen=config.STATE_CRONJOB_SAMPLES)).append(
                    round(j.completion_time - j.start_time, 3))
                seen.append(j.name)


def slow_pod_starts(state: ClusterState, now: float) -> list[tuple[str, str, str, str, dict]]:
    with _lock:
        samples = list(_pod_starts)
    if len(samples) >= config.STATE_POD_START_MIN_SAMPLES:
        mean, std, limit = upper(samples)
        method = f"클러스터 Pod 시작 시간 μ+{config.STATE_BASELINE_SIGMA:g}σ(표본 {len(samples)})"
    else:
        mean, std, limit = 0.0, 0.0, config.STATE_POD_START_DEFAULT_UPPER_SECONDS
        method = f"표본 {len(samples)}개라 기본 상단 {limit:g}초"
    out = []
    for p in state.pods:
        if p.deleting or p.scheduled_at is None or p.phase not in ("Pending", "Running"):
            continue
        if p.containers and all(c.started_at is not None for c in p.containers):
            continue
        if any(c.waiting_reason in _NOT_START_LATENCY for c in p.containers):
            continue
        elapsed = now - p.scheduled_at
        if elapsed > limit:
            waiting = sorted({c.waiting_reason for c in p.containers if c.waiting_reason})
            out.append((p.name, p.namespace, p.node,
                        f"Pod {p.namespace}/{p.name}가 스케줄된 뒤 {round(elapsed)}초 동안 시작하지 못했습니다(기준 상단 {round(limit)}초).",
                        {"elapsed_s": round(elapsed), "upper_s": round(limit, 1), "mean_s": round(mean, 1), "std_s": round(std, 1),
                         "samples": len(samples), "method": method, "waiting": waiting}))
    return out


def long_cron_runs(state: ClusterState, now: float) -> list[tuple[str, str, str, dict]]:
    with _lock:
        runs = {k: list(v) for k, v in _cron_runs.items()}
    longest: dict[str, tuple[float, str]] = {}
    for j in state.jobs:
        if j.owner_cronjob and j.active > 0 and j.completion_time is None and j.start_time is not None:
            key = f"{j.namespace}/{j.owner_cronjob}"
            elapsed = now - j.start_time
            if elapsed > longest.get(key, (-1.0, ""))[0]:
                longest[key] = (elapsed, j.name)
    out = []
    for key, (elapsed, job) in longest.items():
        samples = runs.get(key, [])
        if len(samples) < config.STATE_CRONJOB_MIN_SAMPLES:
            continue
        mean, std, limit = upper(samples)
        if elapsed > limit:
            ns, name = key.split("/", 1)
            out.append((name, ns,
                        f"CronJob {key}의 Job {job}가 {round(elapsed)}초째 실행 중입니다(과거 {len(samples)}회 μ+3σ {round(limit, 1)}초 초과).",
                        {"job": job, "elapsed_s": round(elapsed), "upper_s": round(limit, 1), "mean_s": round(mean, 1),
                         "std_s": round(std, 1), "samples": len(samples)}))
    return out
