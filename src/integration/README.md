# RM/module/src/integration — 기록·알림·연동

| 파일 | 설명 |
|---|---|
| `__init__.py` | 패키지 표시 |
| `response_store.py` | 정책 실행 결과 기록 — 정책 흐름이 끝날 때마다 `response_actions`에 한 줄 |
| `labels.py` | 운영자 판정 라벨 — 승인·반려·보류 결정을 원인 이상에 `true_positive`·`false_positive`·`hold`로 남긴다 |
| `anomaly_store.py` | ClickHouse 기록(운영자 라벨 테이블) |
| `notifier.py` | 관리자 알림 — 웹훅·SMTP. 외부 발송은 기본 꺼짐이고, 보냈을 알림을 기록으로 남긴다(검증 대시보드가 보여 준다) |
| `orchestrator.py` | 오케스트레이터 연동 — 승인된 명령을 HTTP로 보내고, 결과는 Gateway API의 완료 통지로 받는다 |
