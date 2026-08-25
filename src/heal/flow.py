import logging

from src import config
from src.heal.executor import execute, rollback
from src.heal.validator import verify
from src.models import ExecutionResult, PolicyCandidate

logger = logging.getLogger(__name__)


def run_policy_flow(policy: PolicyCandidate) -> ExecutionResult:
    """execute → verify → (검증 실패 + rollback_possible) rollback. 폴링 데몬과 API가 같이 쓴다."""
    result = execute(policy)
    result = verify(result)

    if (
        config.HEAL_ROLLBACK_ON_VERIFY_FAILURE
        and result.result.get("verified") is False
        and policy.rollback_possible
    ):
        logger.warning(
            "policy_verify_failed_rollback policy_id=%s exec_id=%s",
            policy.policy_id, result.execution_id,
        )
        result = rollback(result)

    return result
