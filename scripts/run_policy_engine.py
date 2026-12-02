#!/usr/bin/env python3
import logging
import os
import signal
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src import config
from src.dpe.evaluator import evaluate_cluster
from src.dpe import active_anomalies, state_rules, target_controller
from src.dpe.state_evaluator import run_state_cycle
from src.gateway import gateway
from src.gateway import api as gateway_api
from src.heal.flow import run_policy_flow

logging.basicConfig(level=getattr(logging, config.LOG_LEVEL), format=config.LOG_FORMAT)
logger = logging.getLogger("policy-engine")

POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL_SECONDS", "60"))

_stop = threading.Event()


def run_cycle():
    logger.info("policy_engine_cycle_start")

    candidates = evaluate_cluster()
    if config.DPE_CONTROLLER_MODE == "target":
        try:
            candidates += target_controller.evaluate()
        except Exception as exc:
            logger.error("target_controller_unhandled err=%s", exc)
    logger.info("policy_candidates=%d", len(candidates))

    for policy in candidates:
        if gateway.has_active_policy(policy.target_node, policy.policy_type):
            logger.debug(
                "policy_skipped_duplicate node=%s type=%s",
                policy.target_node, policy.policy_type.value,
            )
            continue
        gateway.submit(policy)

    try:
        run_state_cycle()
    except Exception as exc:
        logger.error("k8s_state_cycle_unhandled err=%s", exc)

    ready = gateway.get_approved_ready()
    logger.info("policies_ready_to_execute=%d", len(ready))
    for policy in ready:
        if _stop.is_set():
            break
        result = run_policy_flow(policy)
        logger.info(
            "policy_flow_done policy_id=%s exec_id=%s status=%s",
            policy.policy_id, result.execution_id, result.status.value,
        )

    logger.info("policy_engine_cycle_done")


def _shutdown_handler(signum, frame):
    logger.info("signal=%d received, stopping policy engine", signum)
    _stop.set()


def main():
    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    episodes = state_rules.restore(config.STATE_COLLECTOR_STATE_PATH, time.time(), max_timer_gap=3 * POLL_INTERVAL)
    restored = gateway.load_state(keep_escalated_episodes=episodes)
    active_anomalies.restore_created(gateway.loaded_episodes())
    logger.info("policy_engine_state_restored policies=%d k8s_active=%d", restored, len(episodes))

    gateway.start_background_checker()
    api_server = gateway_api.start_in_thread()

    logger.info(
        "policy_engine_started poll_interval=%ds api_port=%d",
        POLL_INTERVAL, config.GATEWAY_API_PORT,
    )
    while not _stop.is_set():
        try:
            run_cycle()
        except Exception as exc:
            logger.error("policy_engine_cycle_error: %s", exc)
        _stop.wait(POLL_INTERVAL)

    threading.Thread(target=api_server.shutdown, daemon=True).start()
    remaining = gateway_api.wait_for_executors(config.HEAL_SHUTDOWN_GRACE_SECONDS)
    if remaining:
        logger.warning("policy_engine_stopped_with_running_executors count=%d", remaining)
    logger.info("policy_engine_stopped")


if __name__ == "__main__":
    main()
