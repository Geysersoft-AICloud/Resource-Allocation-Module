import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import _isolate

import json
import time
import unittest

from src import config
from src.dpe import active_anomalies as aa
from src.dpe.event_handler import handle_event
from src.gateway import gateway
from src.models import PolicyCandidate, PolicyStatus, PolicyType, RiskLevel

NODE = "gpu-worker-01"


def _event(status, episode="ep-1", node=NODE):
    return {"anomaly_id": f"RULE-GPU-DRIVER-RECOVERY-{episode}", "anomaly_type": "RULE-GPU-DRIVER-RECOVERY", "severity": "critical",
            "node_id": node, "rule_id": "RULE-GPU-DRIVER-RECOVERY", "description": "Xid 154", "evidence": {},
            "status": status, "episode_id": episode}


def _p(pid, ptype, status, episode="ep-1", node=NODE, evidence=None):
    p = PolicyCandidate(policy_id=pid, policy_type=ptype, risk_level=RiskLevel.HIGH, trigger_rule="RULE-GPU-DRIVER-RECOVERY",
                        description="t", target_node=node, episode_id=episode, evidence=evidence or {})
    p.status = status
    return p


class TestRecoveryAcrossRestart(unittest.TestCase):

    def setUp(self):
        self.path = os.path.join(_isolate.TMPDIR, f"rc3-{time.time_ns()}.jsonl")
        self._orig = config.GATEWAY_STATE_PATH
        config.GATEWAY_STATE_PATH = self.path
        gateway.clear_store()
        aa.clear()

    def tearDown(self):
        config.GATEWAY_STATE_PATH = self._orig
        gateway.clear_store()
        aa.clear()

    def _write(self, *policies):
        with open(self.path, "w", encoding="utf-8") as fp:
            for p in policies:
                fp.write(json.dumps(p.to_dict(), ensure_ascii=False) + "\n")

    def _restart(self):
        gateway.clear_store()
        aa.clear()
        gateway.load_state()
        aa.restore_created(gateway.loaded_episodes())

    def _uncordons(self, policies):
        return [p for p in policies if p.policy_type == PolicyType.NODE_UNCORDON]

    def test_cordon_executed_before_restart_is_recovered(self):
        self._write(_p("POL-CORDON-1", PolicyType.NODE_CORDON, PolicyStatus.EXECUTING),
                    _p("POL-CORDON-1", PolicyType.NODE_CORDON, PolicyStatus.VERIFIED))
        self._restart()
        self.assertNotIn("POL-CORDON-1", {p.policy_id for p in gateway.list_all()})
        [u] = self._uncordons(handle_event(_event("resolved")))
        self.assertEqual((u.target_node, u.risk_level, u.episode_id), (NODE, RiskLevel.MEDIUM, None))
        self.assertEqual((u.evidence["recovered_episode_id"], u.evidence["cordon_policy_id"]), ("ep-1", "POL-CORDON-1"))

    def test_nothing_to_recover(self):
        cases = {
            "실행 안 됨": [_p("C", PolicyType.NODE_CORDON, PolicyStatus.REJECTED)],
            "원복됨": [_p("C", PolicyType.NODE_CORDON, PolicyStatus.VERIFIED), _p("C", PolicyType.NODE_CORDON, PolicyStatus.ROLLED_BACK)],
            "다른 노드": [_p("C", PolicyType.NODE_CORDON, PolicyStatus.VERIFIED, node="gpu-worker-02")],
            "다른 사건": [_p("C", PolicyType.NODE_CORDON, PolicyStatus.VERIFIED, episode="ep-2")],
            "이미 복구 요청함(거절)": [_p("C", PolicyType.NODE_CORDON, PolicyStatus.VERIFIED),
                                _p("U", PolicyType.NODE_UNCORDON, PolicyStatus.REJECTED, episode=None,
                                   evidence={"recovered_episode_id": "ep-1", "cordon_policy_id": "C"})],
        }
        for name, policies in cases.items():
            with self.subTest(name):
                self._write(*policies)
                self._restart()
                self.assertEqual(self._uncordons(handle_event(_event("resolved"))), [])

    def test_resolved_again_makes_no_second_uncordon(self):
        self._write(_p("POL-CORDON-1", PolicyType.NODE_CORDON, PolicyStatus.VERIFIED))
        self._restart()
        [u] = self._uncordons(handle_event(_event("resolved")))
        with gateway._store_lock:
            gateway._store[u.policy_id].status = PolicyStatus.VERIFIED
        self.assertEqual(self._uncordons(handle_event(_event("resolved"))), [])
        self._restart()
        self.assertEqual(gateway.loaded_cordons("ep-1"), [])
        self.assertEqual(self._uncordons(handle_event(_event("resolved"))), [])

    def test_loaded_cordons_are_per_load(self):
        self._write(_p("POL-CORDON-1", PolicyType.NODE_CORDON, PolicyStatus.VERIFIED))
        self._restart()
        self.assertEqual(gateway.loaded_cordons("ep-1"), [(NODE, "POL-CORDON-1")])
        self._write()
        gateway.load_state()
        self.assertEqual(gateway.loaded_cordons("ep-1"), [])
        self._write(_p("POL-CORDON-1", PolicyType.NODE_CORDON, PolicyStatus.VERIFIED))
        gateway.load_state()
        gateway.clear_store()
        self.assertEqual(gateway.loaded_cordons("ep-1"), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
