from dataclasses import dataclass

CORDON = "cordon"
POD_RESTART = "pod_restart"
MONITOR = "monitor"
FORCE_DELETE_POD = "force_delete_pod"
CLEANUP_SUCCEEDED = "cleanup_succeeded"
RESTART_DCGM_EXPORTER = "restart_dcgm_exporter"
RESTART_CNI_AGENT = "restart_cni_agent"
RAISE_MEMORY_LIMIT = "raise_memory_limit"
SCALE_OUT_REPLICAS = "scale_out_replicas"
ROLLBACK_WORKLOAD = "rollback_workload"
RESTART_OR_ROLLBACK = "restart_or_rollback"
RAISE_HPA_MAX = "raise_hpa_max"
RAISE_QUOTA = "raise_quota"
EXPAND_PVC = "expand_pvc"
CORDON_AND_DRAIN = "cordon_and_drain"
EVICT_IDLE_POD = "evict_idle_pod"
DELETE_MISSCHEDULED = "delete_misscheduled"
KILL_DEADLOCK_JOB = "kill_deadlock_job"
CRONJOB_RUN_ONCE = "cronjob_run_once"
RERUN_JOB = "rerun_job"
FORBID_CRONJOB_OVERLAP = "forbid_cronjob_overlap"
RAISE_CPU_LIMIT = "raise_cpu_limit"
CLEANUP_FINISHED_PODS = "cleanup_finished_pods"
CLEANUP_FINISHED_JOBS = "cleanup_finished_jobs"
MAINTENANCE_CORDON = "maintenance_cordon"
RECLAIM_QUOTA = "reclaim_quota"
EVICT_LOW_PRIORITY = "evict_low_priority"
CORDON_FAULTY_NODE = "cordon_faulty_node"
RECREATE_STUCK_POD = "recreate_stuck_pod"
CORDON_DAEMONSET_NODE = "cordon_daemonset_node"
SET_REQUESTS_TO_LIMITS = "set_requests_to_limits"
LOWER_POD_REQUESTS = "lower_pod_requests"
LOWER_DAEMONSET_REQUESTS = "lower_daemonset_requests"
NOTIFY_PENDING_CSR = "notify_pending_csr"
RECREATE_STATEFULSET = "recreate_statefulset"
PREPULL_IMAGES = "prepull_images"


@dataclass(frozen=True)
class Handling:
    grade: str
    scope: str
    action: str
    priority: int
    required_severity: str | None = None
    holds_polling: bool = True
    uncordon_on_resolve: bool = False


DEFAULT = Handling(grade="미분류", scope="-", action=MONITOR, priority=5)

HANDLING_TABLE: dict[str, Handling] = {
    "RULE-GPU-TEMP-HIGH": Handling("P1~P2", "노드", MONITOR, 5),
    "RULE-GPU-MEM-LEAK": Handling("P1", "Pod", MONITOR, 5),
    "RULE-GPU-STALL": Handling("P2", "Pod", MONITOR, 5),
    "RULE-POD-OOM": Handling("P1", "워크로드", MONITOR, 5),

    "ALERT-GPU-XID-CRITICAL": Handling("P0", "노드", MONITOR, 5),
    "ALERT-GPU-XID-WARNING": Handling("P1~P2", "Pod", MONITOR, 5),
    "ALERT-GPU-PCIE-REPLAY": Handling("P2", "노드", MONITOR, 5),
    "ALERT-GPU-POWER-SENSOR": Handling("관측 신뢰도", "노드", MONITOR, 5),
    "ALERT-GPU-LOW-UTIL": Handling("P4", "워크로드", EVICT_IDLE_POD, 5, holds_polling=False),
    "ALERT-GPU-VRAM-OOM-RISK": Handling("P1", "Pod", MONITOR, 5),
    "ALERT-GPU-MEMCOPY-HIGH": Handling("P3", "워크로드", MONITOR, 5),

    "RULE-GPU-METRIC-BLACKOUT": Handling("관측 신뢰도", "노드", MONITOR, 5),
    "RULE-PIPE-INTEGRITY": Handling("관측 신뢰도", "파이프라인", MONITOR, 5, holds_polling=False),

    "RULE-GPU-VRAM-OOM-RISK": Handling("P1", "Pod", SCALE_OUT_REPLICAS, 5),
    "RULE-GPU-THROTTLE": Handling("P2", "노드", MONITOR, 5),
    "RULE-GPU-PCIE-REPLAY": Handling("P2", "노드", MONITOR, 5),
    "RULE-GPU-POWER-SENSOR": Handling("관측 신뢰도", "노드", RESTART_DCGM_EXPORTER, 5),
    "RULE-GPU-XID-FATAL": Handling("P0", "노드", CORDON_AND_DRAIN, 1),
    "RULE-GPU-XID-WARNING": Handling("P1~P2", "Pod", MONITOR, 5),
    "RULE-GPU-DRIVER-RECOVERY": Handling("P0", "노드", CORDON, 1, uncordon_on_resolve=True),
    "RULE-GPU-ROW-REMAP": Handling("P0", "노드", MONITOR, 5),

    "ALERT-SYNTHETIC-GPU-VRAM-OOM-RISK": Handling("합성", "-", MONITOR, 5, holds_polling=False),
    "ALERT-SYNTHETIC-GPU-MEMCOPY-HIGH": Handling("합성", "-", MONITOR, 5, holds_polling=False),

    "RULE-NODE-NOT-READY": Handling("P0", "노드", CORDON, 1),
    "RULE-NODE-PRESSURE": Handling("미정", "-", MONITOR, 5),
    "RULE-KUBELET-DOWN": Handling("미정", "-", MONITOR, 5),
    "RULE-POD-CRASHLOOP": Handling("미정", "-", MONITOR, 5),
    "RULE-POD-NOT-HEALTHY": Handling("미정", "-", MONITOR, 5),
    "RULE-POD-EVICTED": Handling("미정", "-", MONITOR, 5),
    "RULE-JOB-FAILED": Handling("미정", "-", MONITOR, 5),
    "RULE-JOB-NOT-STARTING": Handling("미정", "-", MONITOR, 5),
    "RULE-JOB-SLOW-COMPLETION": Handling("미정", "-", KILL_DEADLOCK_JOB, 5),
    "RULE-ROLLOUT-STUCK": Handling("미정", "-", MONITOR, 5),
    "RULE-REPLICAS-MISMATCH": Handling("미정", "-", MONITOR, 5),
    "RULE-GENERATION-MISMATCH": Handling("미정", "-", MONITOR, 5),
    "RULE-DAEMONSET-MISSCHEDULED": Handling("미정", "-", DELETE_MISSCHEDULED, 5),
    "RULE-PV-ERROR": Handling("미정", "-", MONITOR, 5),
    "RULE-PVC-PENDING": Handling("미정", "-", MONITOR, 5),
    "RULE-VOLUME-FULL": Handling("미정", "-", EXPAND_PVC, 5),
    "RULE-QUOTA-EXCEEDED": Handling("미정", "-", RAISE_QUOTA, 5),
    "RULE-QUOTA-FULL": Handling("미정", "-", MONITOR, 5),
    "RULE-HPA-SCALE-INABILITY": Handling("미정", "-", RAISE_HPA_MAX, 5),
    "RULE-K8S-API-ABSENT": Handling("미정", "-", MONITOR, 5),
    "RULE-K8S-API-ERRORS": Handling("미정", "-", MONITOR, 5),
    "RULE-K8S-API-LATENCY": Handling("미정", "-", MONITOR, 5),
    "RULE-HOST-CPU-HIGH": Handling("미정", "-", MONITOR, 5),
    "RULE-HOST-UNDERUTILIZED": Handling("미정", "-", MONITOR, 5),
    "RULE-HOST-DISK-IO": Handling("미정", "-", MONITOR, 5),
    "RULE-KUBELET-CERT-RENEWAL": Handling("미정", "-", MONITOR, 5),
    "RULE-KUBELET-PLEG-SLOW": Handling("미정", "-", MONITOR, 5),
    "RULE-CPU-THROTTLING": Handling("미정", "-", RAISE_CPU_LIMIT, 5),
    "RULE-HOST-OOM": Handling("미정", "-", MONITOR, 5),
    "RULE-HOST-DISK-FULL": Handling("미정", "-", MONITOR, 5),
    "RULE-NET-ERRORS": Handling("미정", "-", MONITOR, 5),
    "RULE-NET-BOND-DEGRADED": Handling("미정", "-", MONITOR, 5),
    "RULE-HW-EVENT": Handling("미정", "-", MONITOR, 5),
    "RULE-COLLECTOR-DOWN": Handling("미정", "-", MONITOR, 5),
    "RULE-K8S-NODE-NOTREADY": Handling("P0", "노드", CORDON, 1, holds_polling=False),
    "RULE-K8S-NODE-READY-FLAPPING": Handling("P1", "노드", CORDON, 1, holds_polling=False),
    "RULE-K8S-KUBELET-DOWN": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-NODE-NETWORK-UNAVAILABLE": Handling("미정", "-", RESTART_CNI_AGENT, 5, holds_polling=False),
    "RULE-K8S-NODE-MEMORY-PRESSURE": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-NODE-DISK-PRESSURE": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-NODE-POD-CAPACITY": Handling("미정", "-", CLEANUP_SUCCEEDED, 5, holds_polling=False),
    "RULE-K8S-POD-OOM": Handling("미정", "-", RAISE_MEMORY_LIMIT, 5, holds_polling=False),
    "RULE-K8S-POD-CRASHLOOP": Handling("미정", "-", ROLLBACK_WORKLOAD, 5, holds_polling=False),
    "RULE-K8S-POD-EVICTED": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-POD-NOT-HEALTHY": Handling("미정", "-", FORCE_DELETE_POD, 5, holds_polling=False),
    "RULE-K8S-STATEFULSET-DOWN": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-REPLICAS-MISMATCH": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-GENERATION-MISMATCH": Handling("미정", "-", RESTART_OR_ROLLBACK, 5, holds_polling=False),
    "RULE-K8S-DAEMONSET-MISSCHEDULED": Handling("미정", "-", DELETE_MISSCHEDULED, 5, holds_polling=False),
    "RULE-K8S-ROLLOUT-STUCK": Handling("미정", "-", ROLLBACK_WORKLOAD, 5, holds_polling=False),
    "RULE-K8S-CRONJOB-FAILING": Handling("미정", "-", CRONJOB_RUN_ONCE, 5, holds_polling=False),
    "RULE-K8S-CRONJOB-TOO-LONG": Handling("미정", "-", FORBID_CRONJOB_OVERLAP, 5, holds_polling=False),
    "RULE-K8S-POD-START-SLOW": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-JOB-FAILED": Handling("미정", "-", RERUN_JOB, 5, holds_polling=False),
    "RULE-K8S-JOB-NOT-STARTING": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-PV-ERROR": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-PVC-PENDING": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-QUOTA-EXCEEDED": Handling("미정", "-", RAISE_QUOTA, 5, holds_polling=False),
    "RULE-K8S-QUOTA-FULL": Handling("미정", "-", RAISE_QUOTA, 5, holds_polling=False),
    "RULE-K8S-QUOTA-ALMOST-FULL": Handling("미정", "-", RAISE_QUOTA, 5, holds_polling=False),
    "RULE-K8S-QUOTA-OVERCOMMIT": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-OVERCOMMIT": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-HPA-SCALE-INABILITY": Handling("미정", "-", RAISE_HPA_MAX, 5, holds_polling=False),
    "RULE-K8S-HPA-METRICS-UNAVAILABLE": Handling("미정", "-", MONITOR, 5, holds_polling=False),
    "RULE-K8S-API-CLIENT-ERRORS": Handling("미정", "-", MONITOR, 5, holds_polling=False),
}

ITEM_ACTIONS: dict[tuple[str, str], str] = {
    ("RULE-HOST-CPU-HIGH", "#12"): CORDON,
}

ITEM_STEPS: dict[str, tuple[tuple[str, str], ...]] = {
    "#4": (("3a", MAINTENANCE_CORDON),),
    "#61": (("2", CLEANUP_FINISHED_PODS),),
    "#68": (("2a", CLEANUP_FINISHED_PODS), ("2b", CLEANUP_FINISHED_JOBS)),
    "#31": (("2", EVICT_LOW_PRIORITY),),
    "#64": (("2", RECLAIM_QUOTA),),
    "#65": (("2", RECLAIM_QUOTA),),
    "#46": (("3a", CORDON_FAULTY_NODE), ("3b", RECREATE_STUCK_POD)),
    "#51": (("3a", LOWER_DAEMONSET_REQUESTS), ("3b", CORDON_DAEMONSET_NODE)),
    "#37": (("2", SET_REQUESTS_TO_LIMITS),),
    "#40": (("3a", LOWER_POD_REQUESTS),),
    "#35": (("2", NOTIFY_PENDING_CSR),),
    "#36": (("3a", NOTIFY_PENDING_CSR),),
    "#48": (("3b", RECREATE_STATEFULSET),),
    "#39": (("2", PREPULL_IMAGES),),
}


def steps_for(items) -> tuple[str, tuple[tuple[str, str], ...]]:
    items = set(items)
    if len(items) != 1:
        return "", ()
    item = next(iter(items))
    return item, ITEM_STEPS.get(item, ())


def lookup(anomaly_type: str, severity: str, items=()) -> Handling:
    handling = HANDLING_TABLE.get(anomaly_type)
    if handling is None:
        return DEFAULT
    if handling.required_severity and severity.lower() != handling.required_severity:
        return DEFAULT
    items = set(items)
    if len(items) == 1:
        action = ITEM_ACTIONS.get((anomaly_type, next(iter(items))))
        if action:
            return Handling(handling.grade, handling.scope, action, handling.priority,
                            holds_polling=handling.holds_polling)
    return handling
