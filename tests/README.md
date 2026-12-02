# RM/module/tests — 시험

모듈 폴더에서 `python3 -m unittest discover -s tests`로 돌린다(이 폴더에는 `__init__.py`가 없어 `-t .`를 붙이지 않는다). 모든 시험은 `_isolate.py`로 외부 주소와 데이터 폴더를 시험용으로 바꾼다.

| 파일 | 설명 |
|---|---|
| `_isolate.py` | 시험 격리 — 외부 주소·토큰·데이터 폴더를 시험용으로 바꾼다 |
| `test_models.py` | 데이터 모델 |
| `test_api.py` | Gateway HTTP API — 상태 사유·사유 코드·실패 응답 |
| `test_gateway.py` | 게이트웨이 제출·승인·반려·실행 대기·완료 |
| `test_gateway_decisions.py` | 게이트웨이 상태 전이 — 결정 가드, 보류·기한, 선점, 원복 |
| `test_policy_lifecycle.py` | 정책 수명 — 해제 시 취소, 중복 생성 방지, 반려 뒤 재승인, 실행 전 재확인 |
| `test_policy_map.py` | 처리 기준표와 확정 조치 |
| `test_active_anomalies.py` | 발화 중 이상 집합과 늦게 온 발화 무시 |
| `test_dpe.py` | 판정 — 증설·회수·재배치·노드 NotReady·경보 유형별 정책 |
| `test_dpe_polling.py` | 60초 폴링 — cordon 노드 제외, 연속 샘플, 노드당 정책 하나, 재제안 억제 |
| `test_state_rules.py` | K8s 상태 규칙 — 판정 조건·지속 시간이 정의문서와 같은지, 발화·해제 |
| `test_state_evaluator.py` | K8s 상태 수집 사이클 — 수집 → 판정 → 기록·알림 → 이벤트 경로 |
| `test_state_baselines.py` | 기준선 규칙 — Pod 시작 지연(#39)·CronJob 실행 시간(#56) |
| `test_virtual_state.py` | 가상 K8s 상태 주입 — 같은 판정식으로 발화하고 실행은 막히는지 |
| `test_heal.py` | 실행 — 기록만·회수·증설·Pod 재시작과 검증 |
| `test_heal_execution_control.py` | 실행 제어 — 선점, 판정 불가 시 원복 안 함, 수동 원복, 오케스트레이터 전달 |
| `test_heal_reasons.py` | 사유 코드와 실패 사유 |
| `test_pod_actions.py` | Pod·노드 조치의 실행 범위·결과·검증 |
| `test_workload_actions.py` | 워크로드 조치의 실행 범위·변경 계산·롤백·검증 |
| `test_orchestrated.py` | 자원할당 조치의 오케스트레이터 요청 → 완료 통지 → 검증 |
| `test_proxy.py` | 오케스트레이터 대행 — 요청 제한, 실행·결과 보고, 통지 재시도, RM과 끝까지 |
| `test_proxy_node_exec.py` | 노드 명령 허용 목록과 일회용 Pod 실행 |
| `test_proxy_node_scale.py` | 노드 스케일링 — EC2 서명·조회, 확장·축소 순서, 안전장치 |
| `test_node_scaling.py` | 노드 스케일링 정책 — 확장·축소·장애 대체, 요청·완료·검증 |
| `test_k8s_client.py` | K8s 클라이언트 — 상태 코드 예외, 목록 쪽 나눔, 삭제 중 표시 |
| `test_labels.py` | 운영자 라벨 — 승인·반려·보류 → 파일 + ClickHouse |
| `test_notifier.py` | 알림 — 기본 발송 꺼짐, 켰을 때 발송, 알림 기록 API |
| `test_response_store.py` | 정책 실행 결과 기록(`response_actions`) |
| `test_c2a.py` | K8s API로 되는 정의문서 조치 단계(노드 명령 없이) |
| `test_c2b.py` | 정리·유지보수 격리 단계(유지보수 cordon, 끝난 Pod 정리 등) |
| `test_c2b2.py` | 원인 노드 격리와 Pod 재생성 단계 |
| `test_c2b3.py` | requests 조정 단계(퇴거·Pending Pod) |
| `test_c2b4.py` | 드물거나 되돌리기 어려운 단계(대기 CSR 미실행 통지, StatefulSet 재생성, 이미지 미리 받기) |
| `test_c2b5.py` | 미사용 쿼터 회수, 낮은 우선순위 Pod 이전 단계 |
| `test_d1.py` | 정의문서 진단 단계 자동 실행 |
| `test_d2.py` | 실행할 수 없는 단계의 미실행 통지 |
| `test_d3.py` | 정의문서 안내 알림 |
| `test_rc1.py` | 재시작을 넘는 정책 기록 보정 |
| `test_rc2.py` | 안내 중복 억제와 기록 보정 |
| `test_rc3.py` | 재시작을 넘긴 드라이버 복구 uncordon(#2) |
| `test_target_controller.py` | 목표 기반 노드 수 제어기(실험용, 기본 꺼짐)와 모드 전환 |
