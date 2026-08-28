#!/usr/bin/env python3
"""
할당 모듈 통합 데몬: 상태 복구 + 타임아웃 체커 + Gateway API(:18082) + 폴링(DPE → Gateway → HEAL).
POLL_INTERVAL_SECONDS=60 python3 scripts/run_policy_engine.py
"""
import logging
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src import config
from src.dpe.evaluator import evaluate_cluster
from src.gateway import gateway
from src.gateway.api import start_in_thread
from src.heal.flow import run_policy_flow

logging.basicConfig(level=getattr(logging, config.LOG_LEVEL), format=config.LOG_FORMAT)
logger = logging.getLogger("policy-engine")

POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL_SECONDS", "60"))


def run_cycle():
    logger.info("policy_engine_cycle_start")

    candidates = evaluate_cluster()
    logger.info("policy_candidates=%d", len(candidates))

    for policy in candidates:
        if gateway.has_active_policy(policy.target_node, policy.policy_type):
            logger.debug(
                "policy_skipped_duplicate node=%s type=%s",
                policy.target_node, policy.policy_type.value,
            )
            continue
        gateway.submit(policy)

    # 자동승인분 + API로 승인됐지만 GATEWAY_EXECUTE_ON_APPROVE=false라 남아 있는 분
    ready = gateway.get_approved_ready()
    logger.info("policies_ready_to_execute=%d", len(ready))
    for policy in ready:
        result = run_policy_flow(policy)
        logger.info(
            "policy_flow_done policy_id=%s exec_id=%s status=%s",
            policy.policy_id, result.execution_id, result.status.value,
        )

    logger.info("policy_engine_cycle_done")


def main():
    restored = gateway.load_state()
    logger.info("policy_engine_state_restored policies=%d", restored)

    gateway.start_background_checker()
    start_in_thread()

    logger.info(
        "policy_engine_started poll_interval=%ds api_port=%d",
        POLL_INTERVAL, config.GATEWAY_API_PORT,
    )
    while True:
        try:
            run_cycle()
        except Exception as exc:
            logger.error("policy_engine_cycle_error: %s", exc)
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
