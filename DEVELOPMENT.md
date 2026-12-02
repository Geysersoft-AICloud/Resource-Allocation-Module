# 개발 메모 (resource-management)

실행/API는 README.md. 여기는 설계 결정, 트러블슈팅, 검증 기록.

## 경위

원래는 토큰 하드코딩된 단일 스크립트(`k8s_api_client.py`)로 노드 조회 + 테스트 Pod 배포만 하던 걸 1차년도에 모듈로 쪼갬. k8s 클라이언트 정리 → DPE 규칙 → Gateway → HTTP API → HEAL → 서버 E2E → systemd 순으로 진행. data-node-01에서 실증 및 운영 전환.

## 설계 결정

- 정책 생성 경로 두 개. 폴링(DPE가 주기적으로 클러스터 평가)과 이벤트(탐지 모듈 RCA 결과 수신). 둘 다 같은 Gateway/HEAL을 탄다.
- 1차년도는 안전 우선. 실제 자원 변경은 POD_RESTART, NODE_CORDON만 (둘 다 승인 후). SCALE_IN은 후보 보고, SCALE_OUT/REBALANCE는 KETI 연동 전이라 기록·알림.
- Gateway 영속화는 append-only 이벤트 로그(`data/gateway-state.jsonl`, 코드는 `gateway/store.py`). 상태 전이마다 한 줄 추가. `load_state()`가 replay해서 정책별 마지막 줄을 취하고 미종결(PENDING/AWAITING/APPROVED/AUTO_APPROVED)만 스토어에 올린다. 종결된 건 파일에만 남음.
- `GATEWAY_EXECUTE_ON_APPROVE=true`면 승인 API가 응답 후 백그라운드 스레드에서 실행→검증→원복. HEAL 검증이 최대 120s 폴링이라 요청 스레드에서 돌리면 안 됨.
- rollback은 검증 실패 + `rollback_possible` 정책만. 현재 NODE_CORDON → uncordon. Pod 재시작은 되돌릴 게 없어서 `rollback_possible=False`.
- 같은 (target_node, policy_type)의 미종결 정책이 있으면 폴링/이벤트 모두 submit 안 함. 미결 큐 50 넘으면 REJECTED.

- 검증 결과는 `mark_verified()`로 정책에 되돌려 쓴다. `execute()`의 `mark_done()`은 EXECUTED까지만 기록하므로, 이게 없으면 `/policies`에서 조치가 실제로 먹었는지 구분할 수 없었다(항상 `executed`). 검증 실패는 `status_reason`에 사유를 남긴다. rollback이 성공해 ROLLED_BACK이 된 건은 FAILED로 덮지 않는다.
- 실행 실패도 `mark_done(reason=)`으로 같은 `status_reason`에 남긴다. 이전에는 Pod 없음처럼 예외가 아닌 실패는 사유가 로그·정책 어디에도 남지 않았다(staging 실제 클러스터 검증에서 `failed (reason=-)`로 드러남). 지금은 `result.error` 자유 문자열을 그대로 쓰는 임시 처리이고, 사유 코드 정규화와 비예외 실패의 `failed-actions` 기록은 이월했다(`executor.py`의 TODO).

- 이상 유형 → 조치 종류·priority는 `dpe/policy_map.py`의 처리 기준표 한 곳에서 정한다(Phase 2-a). 예전에는 `build_policies()`의 if/elif 조건에 유형 이름이 흩어져 있어 "알고 있어서 일부러 모니터링만 하는 유형"(운영 alert 7종)과 "모르는 유형"이 코드에서 구분되지 않았다. 옮길 때 동작은 바꾸지 않았다 — 입력 조합 224가지의 정책 출력이 옮기기 전과 바이트 단위로 같고, `tests/test_policy_map.py`가 현재 조치·priority를 고정한다. 표의 `grade`·`scope`는 분석 문서 §3.2 제안값(잠정)이며 아직 판단에 쓰지 않는다.
- POD_RESTART는 대상을 모르면 실행하지 않는다. 예전에는 `target_pod`가 없으면 노드의 "첫 번째 Running Pod"를 지웠는데, 이상과 무관한 워크로드를 죽일 수 있었다. 대신 `event_handler`가 대상 없는 재시작 정책을 MONITOR_ONLY(LOW)로 내려서, 실행 불가능한 정책이 승인 대기에 쌓이지 않게 한다.
- 삭제는 UID precondition으로 한다(`DeleteOptions.preconditions.uid`). 이름은 재사용될 수 있어서(StatefulSet) 이름만으로 지우면 재생성된 다른 Pod를 지울 수 있다. 컨트롤러 owner가 없는 단독 Pod는 지우면 다시 뜨지 않으므로 거부한다.
- **해제(resolved) 이벤트로는 정책을 만들지 않는다.** 탐지 모듈이 alert 해제 알림까지 보내기 시작했는데, `validate_event()`는 `status`를 보지 않았고 `build_policies()`도 `anomaly_type`만 봤다. 그대로 두면 "과열이 해소됐다"는 알림이 도리어 새 NODE_CORDON 정책을 승인 대기로 올린다. `is_actionable()`이 `handle_event()` 초입에서 걸러 빈 리스트를 돌려준다(`dpe_event_ignored_not_firing`).
  - `status` 없는 페이로드는 `firing`으로 본다. 이 필드를 싣지 않는 구버전 탐지 모듈이 붙어 있어도 동작이 바뀌지 않아야 하기 때문이다. `firing`/`resolved` 외의 값은 400으로 거절한다.
  - **이미 올라간 정책은 되돌리지 않는다.** 해제 알림이 와도 승인 대기 중인 정책은 남는다. 활성 이상 집합과 대기 정책 취소는 정책 수명주기 작업(Phase 2)에 속한다. 그 선행 작업으로 저장·영속화·복원을 `gateway/store.py`로 분리했다(`gateway.py` 292→227줄, 동작 불변). 지금은 잘못된 정책이 **새로 생기는 것**만 막는다.
- 활성 이상 집합(`dpe/active_anomalies.py`, Phase 2-b). 예전에는 이벤트로 정책을 만들고 잊어서 노드별로 어떤 이상이 진행 중인지 알 수 없었다. `handle_event()`가 검증 직후, 해제 가드보다 먼저 `observe()`를 부른다(해제 이벤트도 집합에서 빠져야 하므로). 키는 `episode_id`이고 없으면 추적하지 않는다 — 짝이 안 맞으면 영영 빠지지 않는 항목이 생긴다. 정책 결과는 바꾸지 않았다(`build_policies` 입력 224가지와 `handle_event` 이벤트 순서 24건의 출력이 전과 바이트 단위로 같다).
  - **해제 뒤 같은 episode의 firing은 무시한다**(2-g1, 2026-10-04, `stale_firing`). 처음에는 "순서가 뒤바뀌면 해제 기록이 무효"로 보고 다시 활성화했는데, 탐지 모듈 replay가 자원 관리 모듈 재시작 중 실패한 firing을 나중에 재전송하면서 이 경우가 실제로 생긴다. 다시 활성화하면 이미 끝난 이상으로 정책이 생기고 해제가 다시 오지 않아 항목이 영영 남는다. episode는 재발화마다 새로 만들어지므로(웹훅 fingerprint+startsAt, 규칙 경로 새 id) 무시하는 것이 맞다. `dpe_event_ignored_stale_firing` 로그.
  - 메모리에만 둔다. 이 모듈이 재시작하면 비고, 규칙 경로 이상은 반복 전송이 없어 해제 전까지 다시 채워지지 않는다. 탐지 모듈이 재시작하면 규칙 경로 해제가 오지 않아 항목이 남는다. 집합을 판단에 쓰는 단계(2-c)에서 복원·만료를 정한다.
- 정책 수명주기(Phase 2-c). 정책이 `episode_id`를 갖고 다니고, 그것을 키로 네 가지가 붙었다.
  - **해제 시 취소**: 해제 이벤트가 오면 그 사건이 만든 미실행 정책을 `cancelled`로 끝낸다(`gateway.cancel_for_episode`). 실행 단계(EXECUTING 이후)로 넘어간 정책은 이미 클러스터를 건드렸으므로 손대지 않는다.
  - **반려 사유 저장**: 예전에는 사유가 로그에만 남아 `/policies`에서 왜 반려됐는지 알 수 없었다.
  - **ESCALATED 재승인**: 승인 타임아웃으로 끝난 정책도 다시 승인할 수 있다. 예전에는 같은 이상이 다시 올라올 때까지 방법이 없었다.
  - **실행 직전 재확인**: 승인과 해제가 거의 동시에 오면 취소보다 실행이 먼저 시작될 수 있다. `heal/flow.py`가 실행 전에 "해제를 본 적 있는 사건인지" 확인한다. 판단 기준을 "활성 집합에 없음"이 아니라 **"해제를 실제로 봤는가"**로 둔 이유는, 모듈이 재시작하면 집합이 비는데 그걸 해제로 오해하면 멀쩡한 정책까지 막히기 때문이다. 그래서 `active_anomalies`가 최근 해제 에피소드를 따로 기억한다(상한 500개).
  - **멱등 처리**: 같은 사건의 반복 알림으로는 정책을 다시 만들지 않는다. 기존 중복 억제는 "미종결 정책이 있을 때"만 막아서, 정책이 끝난 뒤 재전송되면 같은 내용이 계속 쌓였다.
- 폴링 규칙 재정의(Phase 2-d). 폴링이 정책 이력의 대부분을 만들면서 실제로는 아무것도 회수하지 못하고 있었다(운영 168건 중 145건이 `scale_in` escalated).
  - **전체 네임스페이스 조회**: `default`만 보던 탓에 GPU 워크로드가 다른 네임스페이스에 있으면 `gpu_requested=0`으로 잡혀 유휴 노드로 오인했다. Pod 목록을 한 번에 받아 노드별로 합산한다(`list_pods(namespace=None)`).
  - **cordon 노드 제외**: `unschedulable` 노드는 확장·회수·재배치 대상이 아니다. 여유 용량(`_healthy_gpu_free`) 계산에서도 뺀다. 예전에는 `unschedulable`을 어디서도 보지 않았다.
  - **유휴 노드 회수 금지**: GPU를 요청한 Pod가 없으면 `scale_in`을 만들지 않는다. 회수할 대상이 없는 정책이 승인 대기 → 타임아웃 → 재생성으로 매분 쌓이던 원인이다.
  - **연속 샘플**: 정의만 돼 있던 `DPE_POLICY_CONSECUTIVE_SAMPLES`(3)를 실제로 적용한다. (node, rule)별 연속 성립 횟수를 세고 조건이 깨지면 0으로 되돌린다. 메모리에만 있어 재시작하면 다시 센다.
  - **노드당 1건**: 노드당 GPU가 1장이면 `scale_in`과 `rebalance` 조건이 동시에 성립한다. 한 사이클에 우선순위가 높은 조치 하나만 올린다(재배치 3 > 회수 5).
  - **이상 중인 노드 보류**: 활성 이상 집합에 그 노드가 있으면 회수·재배치를 만들지 않는다(설계 §9.5의 격리 우선). **보류 여부는 이상 유형마다 기준표의 `holds_polling`이 정한다**(2026-09-23). 저사용률 alert(`ALERT-GPU-LOW-UTIL`)만 보류하지 않는다 — 폴링이 잡으려는 "GPU 유휴"와 같은 신호라, 세면 GPU가 놀고 있는 동안 회수·재배치 제안이 영영 나오지 않았다(운영에서 02:08 이후 매 사이클 `dpe_policy_skipped_active_anomaly`). 메모리 복사 과다는 GPU가 실제로 일하고 있다는 뜻이라 보류를 유지한다. 모르는 유형은 보수적으로 보류한다.
- 실행 결과 정리(Phase 2-e).
  - **사유 코드**(`heal/reasons.py`): `코드: 설명` 한 줄로 통일했다. 예전에는 자유 문장이라 원인별로 세거나 거를 수 없었다. 기록은 여전히 문자열 하나여서 대시보드·API는 고치지 않았다. 코드만 떼어 쓸 때는 `reasons.code_of()`를 쓴다(2-e 이전의 자유 문장은 빈 문자열을 돌려준다).
  - **비예외 실패도 기록**: 대상 없음·Pod 없음·owner 없음처럼 예외 없이 끝난 실패도 `failed-actions.jsonl`에 남긴다. 예외 경로에서 중복 저장되지 않도록 저장 지점을 실행 끝 한 곳으로 모았다.
  - **`scale_in`의 의미**: 후보를 전체 네임스페이스에서 찾고(예전에는 정책 네임스페이스만 봐서 늘 0건이었다), 결과에 항상 사유를 남긴다. 이 조치는 상태를 바꾸지 않아 검증기가 바로 `verified`로 넘기는데, 사유가 없으면 "회수 완료"로 읽힌다.
  - **폴링 재생성 쿨다운**(`DPE_POLICY_RECREATE_COOLDOWN_SECONDS`, 기본 30분): 조건이 계속 성립하면 정책이 승인 대기 → 300초 뒤 escalated → 재생성으로 무한히 쌓인다. 쿨다운 키는 `(노드, 상황 지문)`이고 지문은 그 노드의 GPU 점유 Pod 목록·요청량·Ready/cordon 상태다. **다른 워크로드가 같은 상황을 만들면 지문이 달라져 즉시 제안한다.** 조치 종류별로 걸면 재배치가 막힌 자리에 회수가 올라와 번갈아 쌓이므로 상황 단위로 건다. 메모리에만 있어 재시작하면 초기화된다.
- 재시작 검증은 "삭제한 UID 소멸 + 같은 owner의 다른 UID Pod가 Ready"로 본다. 교체 Pod는 다른 노드에 뜰 수 있어서 노드명으로 필터링하지 않는다. Deployment의 owner는 ReplicaSet이고 교체 Pod도 같은 RS를 가리키므로 `(owner_kind, owner_name)` 매칭이 성립한다.

## 트러블슈팅

- 401 Unauthorized (데몬 기동 시)
  구버전 config의 `K8S_TOKEN` 기본값이 빈 문자열 → 빈 Bearer. 한동안 토큰을 config 기본값으로 박아두고 썼는데, 저장소를 밖에 내보내면서 다시 비웠다. 지금은 `/etc/default/aae-rdm`의 `K8S_TOKEN`으로만 주입. `curl -H "Authorization: Bearer $TOKEN" .../livez`로 200 확인.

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

- 이벤트 테스트가 운영 상태 파일에 쓸 뻔함
  `handle_event()`는 `gateway.submit()`까지 타므로 `_persist`가 `data/gateway-state.jsonl`에 append한다. firing 경로 테스트는 `patch.object(gateway, "_persist")`로 막고 앞뒤로 `clear_store()`를 부른다. `_persist`의 정의는 `gateway/store.py`로 옮겼지만 `gateway.py`가 import한 이름으로 호출하므로 patch 대상은 여전히 `gateway` 모듈이다. `store.py` 안에서 `_persist`를 부르는 코드를 새로 넣으면 이 patch로는 막히지 않으니 `store` 모듈도 함께 patch할 것. 테스트 후 `data/`가 안 생기는지 확인할 것(위 더미 정책 항목과 같은 사고).

- 검증 실패 테스트가 120초 동안 멈춤

  `_verify_pod_restart`의 폴링 루프를 빨리 끝내려고 `time.sleep`만 no-op으로 patch했더니, `while time.time() < deadline`이 `HEAL_VERIFY_TIMEOUT_SECONDS`(120초) 동안 바쁜 대기로 돌았다. 루프를 끊는 건 sleep이 아니라 deadline이므로 `@patch("src.config.HEAL_VERIFY_TIMEOUT_SECONDS", 0)`으로 타임아웃 자체를 줄여야 한다. 폴링 루프를 테스트할 때 공통으로 적용할 것.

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
