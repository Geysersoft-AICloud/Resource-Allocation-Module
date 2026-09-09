# 개발 메모 (resource-allocation)

실행/API는 README.md. 여기는 설계 결정, 트러블슈팅, 검증 기록.

## 경위

원래는 토큰 하드코딩된 단일 스크립트(`k8s_api_client.py`)로 노드 조회 + 테스트 Pod 배포만 하던 걸 1차년도에 모듈로 쪼갬. k8s 클라이언트 정리 → DPE 규칙 → Gateway → HTTP API → HEAL → 서버 E2E → systemd 순으로 진행. data-node-01에서 실증 및 운영 전환.

## 설계 결정

- 정책 생성 경로 두 개. 폴링(DPE가 주기적으로 클러스터 평가)과 이벤트(탐지 모듈 RCA 결과 수신). 둘 다 같은 Gateway/HEAL을 탄다.
- 1차년도는 안전 우선. 실제 자원 변경은 POD_RESTART, NODE_CORDON만 (둘 다 승인 후). SCALE_IN은 후보 보고, SCALE_OUT/REBALANCE는 KETI 연동 전이라 기록·알림.
- Gateway 영속화는 append-only 이벤트 로그(`data/gateway-state.jsonl`). 상태 전이마다 한 줄 추가. `load_state()`가 replay해서 정책별 마지막 줄을 취하고 미종결(PENDING/AWAITING/APPROVED/AUTO_APPROVED)만 스토어에 올린다. 종결된 건 파일에만 남음.
- `GATEWAY_EXECUTE_ON_APPROVE=true`면 승인 API가 응답 후 백그라운드 스레드에서 실행→검증→원복. HEAL 검증이 최대 120s 폴링이라 요청 스레드에서 돌리면 안 됨.
- rollback은 검증 실패 + `rollback_possible` 정책만. 현재 NODE_CORDON → uncordon. Pod 재시작은 되돌릴 게 없어서 `rollback_possible=False`.
- 같은 (target_node, policy_type)의 미종결 정책이 있으면 폴링/이벤트 모두 submit 안 함. 미결 큐 50 넘으면 REJECTED.

## 트러블슈팅

- 401 Unauthorized (데몬 기동 시)
  구버전 config의 `K8S_TOKEN` 기본값이 빈 문자열 → 빈 Bearer. 한동안 토큰을 config 기본값으로 박아두고 썼는데, 저장소를 밖에 내보내면서 다시 비웠다. 지금은 `/etc/default/aae-allocation`의 `K8S_TOKEN`으로만 주입. `curl -H "Authorization: Bearer $TOKEN" .../livez`로 200 확인.

- 415 Unsupported Media Type (NODE_CORDON 실행 시)
  k8s PATCH는 `application/json`을 안 받는다. `_request()`에서 PATCH일 때 `Content-Type: application/strategic-merge-patch+json`으로 보내도록 수정. uncordon까지 확인.

- 승인 타임아웃이 서버 TZ에 따라 어긋남 (코드 리뷰에서 발견)
  `time.mktime(time.strptime(...))`이 UTC 문자열을 로컬 시간으로 해석. `datetime.fromisoformat` + aware UTC 비교로 교체. `gateway._parse_created_at` 참고.

- CH 조회 SQL 인젭션 여지 (코드 리뷰)
  `node_id`를 f-string으로 쿼리에 박고 있었음. ClickHouse 파라미터 바인딩(`{node:String}` + `param_node`)으로 변경.

- 데몬 재시작하면 POL-A, POL-B 같은 더미 정책이 복원돼서 실행됨
  단위 테스트가 운영 상태 파일 `data/gateway-state.jsonl`에 직접 쓰고 있었고, 개발 PC에서 테스트 돌린 결과물이 동기화로 서버에 들어감. 테스트는 `tempfile` + config 경로 오버라이드로 격리(src.gateway import 전에 바꿔야 함), 양쪽 잔재 파일 삭제, `data/`는 동기화 제외. 테스트 후 `data/` 안 생기는지 확인할 것.

- `bash: 새_POLICY_ID: No such file or directory`
  승인 curl에서 placeholder를 그대로 실행한 것. README 예시처럼 policy_id를 쉘 변수로 뽑아 쓰는 형태로 정리.

## 검증 기록 (data-node-01)

단위 테스트 36개 통과 (models / DPE 규칙 / Gateway / HEAL, k8s는 mock). 테스트 후 `data/` 미생성 확인.

E2E로 확인한 것:

- 탐지 모듈 과열 이벤트 → NODE_CORDON(HIGH, 승인 대기) + MONITOR_ONLY(LOW, 자동 실행 → verified)
- 승인 API → 즉시 실행 → `k8s_node_cordoned` → `unschedulable=True` 검증 → `status=verified`
- uncordon 원복 → `unschedulable=False`
- OOM 이벤트 → POD_RESTART(MEDIUM, target_pod 지정) → 반려 → `rejected`
- 300s 방치 → ESCALATED
- 재시작 복구: `gateway_state_loaded`, 파일 없으면 `gateway_load_state_no_file` + 0건
- 폴링 경로: `k8s_list_nodes count=3`까지는 정상. `gpu_nodes=0`(device plugin 미등록)이라 정책은 아직 안 나옴

아직 못 본 것:

- rollback 자동 발동 (검증 실패 상황이 실제로 안 났음)
- 폴링 경로 정책 생성. GPU device plugin 등록 후
- SCALE_OUT KETI 실연동 (2차년도)

## 운영 명령

```bash
systemctl status aae-policy-engine
journalctl -u aae-policy-engine -f

curl -s http://127.0.0.1:18082/policies/pending | python3 -m json.tool
PID=$(curl -s http://127.0.0.1:18082/policies/pending | python3 -c "import json,sys; ps=json.load(sys.stdin)['policies']; print(ps[0]['policy_id'] if ps else '')")
curl -s -X POST "http://127.0.0.1:18082/policies/$PID/approve" -H 'Content-Type: application/json' -d '{"approved_by": "admin-id"}'
curl -s -X POST "http://127.0.0.1:18082/policies/$PID/reject" -H 'Content-Type: application/json' -d '{"reason": "...", "rejected_by": "admin-id"}'

curl -s http://127.0.0.1:18082/cluster/nodes

# 수동 uncordon
python3 -c "import sys; sys.path.insert(0,'.'); from src.k8s import client as k8s; k8s.uncordon_node('<node>')"
```
