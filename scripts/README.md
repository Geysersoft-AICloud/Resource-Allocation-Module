# RM/module/scripts — 실행 진입점

| 파일 | 설명 |
|---|---|
| `run_policy_engine.py` | 정책 엔진 실행 — 상태 복구, 기한 확인, Gateway API(:18082), 60초 폴링(판정 → 게이트웨이 → 실행)을 한 프로세스에서 띄운다 |
| `run_orchestrator_proxy.py` | 오케스트레이터 대행 실행(127.0.0.1:18086) |
| `run_gateway_api.py` | Gateway API만 따로 띄운다 — 보통은 정책 엔진이 같이 띄우므로 디버깅용 |
