# RM/module/deploy — 테이블 정의 원본

설치에는 `RM/clickhouse/schema.sql`을 쓴다(같은 내용).

| 파일 | 설명 |
|---|---|
| `response_actions.sql` | 정책 실행 결과 테이블 — 정책 흐름 한 번 = 한 줄. 사건(`anomaly_id`·`episode_id`)으로 `anomaly_events`와 이어진다 |
| `anomaly_labels.sql` | 운영자 판정 테이블 — 승인·반려·보류가 원인 이상에 남기는 라벨 |
