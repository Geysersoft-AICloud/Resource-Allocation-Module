# RM/module/src/heal — 실행·검증

| 파일 | 설명 |
|---|---|
| `__init__.py` | 패키지 — 실행·원복·정책 흐름·검증 함수를 내보낸다 |
| `flow.py` | 정책 한 건의 흐름 — 해제된 이상이면 취소, 실행, 검증, 결과 기록. 오케스트레이터 완료 통지도 여기서 마무리한다 |
| `executor.py` | 실행기 — 승인된 정책을 종류에 따라 직접 실행하거나 오케스트레이터에 요청한다 |
| `pod_actions.py` | Pod·노드 조치 — Pod 삭제·재생성, cordon·drain, 유휴 Pod 축출 등 |
| `workload_actions.py` | 워크로드 조치 — limit·requests·replica·HPA·Quota·PVC 변경, 롤백, 재시작(변경 계산과 되돌리기 포함) |
| `orchestrated.py` | 자원할당 조치의 오케스트레이터 요청 — 요청 → 완료 통지 → 검증 |
| `validator.py` | 실행 뒤 K8s 상태를 다시 읽어 조치가 반영됐는지 확인 |
| `reasons.py` | 실행·검증 결과 사유 코드 |
