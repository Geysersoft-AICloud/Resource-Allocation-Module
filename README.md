# 자원 관리 모듈 (resource-management)

AAE GPU 자원 관리 모듈. 이상 탐지 모듈(AD)이 보내는 이상 이벤트와 60초 폴링(K8s 상태 수집·GPU 사용률)으로 정책을 만들고, 승인 게이트웨이(사람 승인)를 거쳐 실행·검증한다. 판정·조치 기준은 이상징후 정의문서 76개 항목이다.

- **역할 경계**: 이 모듈은 자원을 직접 할당하지 않는다. 정책을 만들어 실행을 **요청**하고, 간단한 조치(cordon·uncordon·Pod 삭제·에이전트 재시작·rollout restart)만 직접 한다. 자원 할당 조치는 오케스트레이터에 요청하고 완료 통지를 받는다 — 기관 통합 전까지는 같은 저장소의 **오케스트레이터 대행**(`src/proxy`, :18086)이 같은 규약으로 대신 실행한다.
- **DPE(판단)**: 이벤트 경로 — 처리 기준표 + 대상 확인 + 정의문서 단계 정책 + 노드 스케일링 + 진단·미실행 통지·안내 알림. 폴링 경로 — K8s 상태 수집기(정의문서 판정식·지속시간), GPU 폴링 규칙
- **Gateway(승인)**: LOW는 자동 승인, MEDIUM/HIGH는 사람 승인 대기 → 300초 뒤 escalated(그 뒤에도 승인 가능). 이상이 해제되면 대기 정책 취소. JSONL 영속화·재시작 복구. HTTP API :18082
- **HEAL(실행·검증)**: 실행 직전 재확인 → AAE 직접 실행 또는 오케스트레이터 요청 → 완료 통지 → K8s를 다시 읽어 검증 → 실행 결과를 ClickHouse `response_actions`에 기록

```
[탐지 이벤트 POST /events/anomaly] ─┐
[60초 폴링: K8s 상태 수집 · GPU 규칙] ─┴→ 정책 후보 → 중복 억제 → Gateway
  Gateway: LOW → 자동 승인 / MEDIUM·HIGH → 승인 대기 ─┬→ 승인(API) → HEAL
                                                       ├→ 반려(API) → rejected
                                                       ├→ 300초 → escalated(승인 가능)
                                                       └→ 이상 해제 → cancelled
  HEAL: 실행 직전 재확인(해제됐나 · 가상 대상인가 · 단계 정책은 조건도 다시)
        ├ AAE 직접: cordon·uncordon·Pod 삭제·에이전트 재시작·rollout restart
        └ 오케스트레이터 요청 → 대행 :18086(patch·evict·create·delete·node_scale) → 완료 통지 POST /feedback/orchestrator
        → 검증(K8s 다시 읽기) → verified / failed → response_actions 기록
```

## 구조

```
resource-management/
├── src/
│   ├── config.py               # 설정 (전부 환경변수 오버라이드)
│   ├── models/                 # PolicyCandidate · PolicyType(조치 종류 37) · PolicyStatus · ExecutionResult · NodeResource · PodInfo
│   ├── dpe/                    # 판단(Decision Policy Engine)
│   │   ├── event_handler.py    # 탐지 이벤트 → 활성 이상 갱신 → (해제면 대기 정책 취소 · #2 복구 uncordon) → 정책 후보 → 중복 억제 → Gateway
│   │   ├── policy_map.py       # 처리 기준표 HANDLING_TABLE(이상 유형 88 → 조치 종류·위험도·priority) + ITEM_STEPS(정의문서 단계 조치, 14개 항목)
│   │   ├── action_policies.py  # 조치 정책 생성 + 대상 확인(대상 객체가 이벤트에 없으면 기록으로 강등)
│   │   ├── step_policies.py    # 정의문서 단계 정책 — 단계마다 조건을 K8s에서 읽어 맞을 때만(정리·격리·쿼터 회수·requests 조정·재생성·이미지 사전 받기 등)
│   │   ├── node_scaling.py     # 노드 확장·축소·장애 대체 정책(항목 번호 기준). 확장할 워커가 없으면 '미실행' 기록
│   │   ├── diagnosis.py        # 정의문서 진단(확인) 단계 자동 실행 — 읽기만, LOW 자동
│   │   ├── diag_readers.py     # 진단 읽기 함수(이벤트·Pod 상태·CSR·쿼터·DaemonSet 배치·컨트롤 플레인 Pod 상태·로그·/readyz·/metrics)
│   │   ├── delegation.py       # 실행할 수 없는 정의문서 단계의 미실행 통지(실행 기관 몫·노드 명령·접근 막힘)
│   │   ├── guidance.py         # 정의문서 안내 단계(#8·#9 GPU Pod 소유자 · #69 쿼터 네임스페이스)를 알림 기록으로
│   │   ├── active_anomalies.py # 활성 이상 집합(episode_id · 정의문서 항목 번호 · 가상 여부)
│   │   ├── state_rules.py      # K8s 상태 규칙(정의문서 #27~#69 판정식·지속시간) — 발화·해제
│   │   ├── state_evaluator.py  # 60초 수집 → 판정 → 기록·이벤트(가상 상태 섞기 포함)
│   │   ├── state_baselines.py  # 과거 분포 기준선 규칙(μ+3σ — Pod 시작 시간 #39 · CronJob 실행 시간 #56)
│   │   ├── rules.py            # GPU 폴링 규칙(재배치·회수·확장 권고 — KETI 미연결이면 재배치·확장은 기록만)
│   │   ├── evaluator.py        # 클러스터 순회 + 중복 억제, 확장 권고 → 노드 확장 연계
│   │   └── target_controller.py# RGS 실험용 목표 기반 노드 수 제어기(DPE_CONTROLLER_MODE=target일 때만 — 기본 꺼짐)
│   ├── gateway/
│   │   ├── gateway.py          # 위험도 분기 · 승인/반려/보류/타임아웃 · 이상 해제 취소 · 재시작 복구(이어받지 않는 escalated는 cancelled로 끝 기록)
│   │   ├── store.py            # 정책 저장소 + JSONL 영속화/복원
│   │   └── api.py              # HTTP API (:18082)
│   ├── heal/                   # 실행·검증
│   │   ├── flow.py             # 실행 직전 재확인 → 실행 → 검증 → 상태 반영. 단계 요청은 앞 요청의 완료 통지 뒤 다음 요청
│   │   ├── executor.py         # AAE 직접 조치(cordon·uncordon·Pod 재시작) · 진단 읽기 · #2 복구 uncordon 직전 재확인
│   │   ├── pod_actions.py      # Pod 강제 삭제·완료 Pod 정리·에이전트 재기동·잘못 배치된 DaemonSet Pod 삭제·멈춘 Job Pod 종료(직접), drain·유휴 축출·저우선순위 이전 대상 계산
│   │   ├── workload_actions.py # 워크로드 변경 계획(limit·requests·replica·롤백·restart·Quota·HPA·PVC·CronJob·Job 재실행·StatefulSet 재생성·이미지 사전 받기)
│   │   ├── orchestrated.py     # 오케스트레이터 요청 작성(patch·evict·create·delete·delegate·node_scale)과 완료 통지 반영
│   │   ├── validator.py        # 실행 뒤 K8s를 다시 읽어 확인(값·UID·노드 상태·롤아웃 완료·이미지 받기)
│   │   └── reasons.py          # 사유 코드
│   ├── k8s/
│   │   ├── client.py           # K8s API (urllib, 목록은 limit/continue 페이징)
│   │   ├── state.py            # K8s 상태 수집(노드·Pod·워크로드·이벤트 등)
│   │   ├── workloads.py        # 워크로드 객체 조회·변경 수량 계산(requests 변경 포함)
│   │   ├── virtual_state.py    # 가상 K8s 상태 주입(실제로 일으킬 수 없는 이상 7개의 감지 확인 — 실행하지 않음)
│   │   └── daemon_fit.py       # DaemonSet Pod가 그 노드에서 돌아야 하나·떠 있는 Pod가 계속 돌아도 되나
│   ├── proxy/                  # 오케스트레이터 대행(별도 서비스 :18086, 127.0.0.1)
│   │   ├── server.py           # 요청 큐·작업 스레드 — op: patch·evict·create·delete·approve(CSR)·delegate·node_exec·node_scale, 완료 통지
│   │   ├── node_scale.py       # 노드 확장·축소(논리: uncordon / cordon+drain, 전원: + EC2 시작·정지 — 기본 꺼짐)
│   │   ├── ec2.py              # EC2 API(표준 라이브러리 SigV4)
│   │   └── node_commands.py · node_exec.py   # 노드 명령(일회용 특권 Pod, 워커만) — 구현돼 있지만 쓰지 않는다
│   └── integration/
│       ├── response_store.py   # 실행 결과 → ClickHouse response_actions(정책 흐름 1회 = 1행)
│       ├── labels.py           # 운영자 라벨(승인=true_positive, 반려=false_positive, 보류=hold)
│       ├── anomaly_store.py    # ClickHouse anomaly_labels 기록
│       ├── notifier.py         # 알림 기록(outbox) — 외부 발송(웹훅·SMTP)은 NOTIFY_SEND_ENABLED=true일 때만
│       └── orchestrator.py     # KETI 오케스트레이터 전달(URL이 비면 기록만)
├── scripts/
│   ├── run_policy_engine.py    # 통합 데몬: 상태 복구 + 타임아웃 체커 + Gateway API + 60초 폴링 (systemd에서 이걸 띄움)
│   ├── run_orchestrator_proxy.py # 오케스트레이터 대행(127.0.0.1:18086)
│   └── run_gateway_api.py      # API만 단독(디버깅용)
├── deploy/                  # anomaly_labels.sql, response_actions.sql (유닛·설치: 묶음의 RM/systemd · install.sh)
└── tests/
```

표준 라이브러리만 사용. Python 3.10+.

## 실행

```bash
python3 scripts/run_policy_engine.py        # 정책 엔진 + Gateway API(:18082) + 60초 폴링
python3 scripts/run_orchestrator_proxy.py   # 오케스트레이터 대행(127.0.0.1:18086)
# 서버에서는 systemd
echo 'K8S_TOKEN=<dataplane-admin 토큰>' | sudo tee /etc/default/aae-rdm   # 토큰은 저장소에 없다
sudo bash install.sh   # 묶음 맨 위 — 유닛은 RM/systemd
journalctl -u aae-policy-engine -f
```

대행은 대행 계정 토큰을 `/etc/default/aae-orchestrator-proxy`(묶음의 `RM/env/`)에 넣은 뒤 `sudo systemctl enable --now aae-orchestrator-proxy`로 켠다(대행 계정은 Pod 삭제 권한이 없다 — Pod 삭제는 정책 엔진이 직접 한다).

런타임에 `data/`가 생긴다 — `gateway-state.jsonl`(정책 상태 전이 전체) · `failed-actions.jsonl` · `orchestrator-proxy.jsonl`(대행 요청·결과·완료 통지) · `notifications.jsonl`(알림 기록) · `operator-labels.jsonl` · `state-collector.json`(상태 수집기 이어받기) · `statefulset-recreate/`(재생성 전 spec 백업) · `target-controller.jsonl`(RGS 실험 때만). `data/`는 동기화 대상에서 빼야 한다(DEVELOPMENT.md 트러블슈팅).

테스트:

```bash
python3 -m unittest discover -s tests -v
```

### 환경변수

전부 `src/config.py`에 기본값과 설명이 있다. 자주 보는 것만 묶었다.

| 묶음 | 변수(기본값) | 설명 |
|---|---|---|
| K8s | `K8S_API_URL`(`https://172.31.37.0:6443`) · `K8S_TOKEN`(없음, 필수) · `K8S_LIST_LIMIT`(500) | dataplane-admin 계정 토큰. 목록은 페이징 |
| 폴링 | `POLL_INTERVAL_SECONDS`(60) · `DPE_GPU_SCALEOUT_THRESHOLD_PCT`(85) · `DPE_GPU_SCALEIN_THRESHOLD_PCT`(20) · `DPE_POLICY_CONSECUTIVE_SAMPLES`(3) · `DPE_POLICY_RECREATE_COOLDOWN_SECONDS`(1800) · `DPE_MAX_PENDING_POLICIES`(50) | GPU 폴링 규칙 · 같은 상황 재제안 억제 · 미결 큐 상한 |
| Gateway | `GATEWAY_APPROVAL_TIMEOUT_SECONDS`(300) · `GATEWAY_API_HOST`(0.0.0.0) · `GATEWAY_API_PORT`(18082) · `GATEWAY_EXECUTE_ON_APPROVE`(true) · `GATEWAY_API_TOKEN`(없음) | 토큰을 정하면 모든 POST에 `Authorization: Bearer` 또는 `X-AAE-Token` 필요(탐지 모듈 `MANAGEMENT_API_TOKEN`·대시보드와 같은 값) |
| HEAL | `HEAL_VERIFY_TIMEOUT_SECONDS`(120) · `HEAL_ROLLBACK_ON_VERIFY_FAILURE`(true) · `HEAL_SHUTDOWN_GRACE_SECONDS`(80) · `ACTION_LIVE_NAMESPACES`(`*` — 전 네임스페이스 실제 실행) | 검증 실패 시 원복(판정 불가는 원복하지 않음) |
| 조치 계수 | `ACTION_MEMORY_LIMIT_FACTOR`(1.5) · `ACTION_REPLICA_INCREMENT`(1) · `ACTION_QUOTA_USED_FACTOR`(1.2) · `ACTION_PVC_FACTOR`(1.5) · `ACTION_REQUESTS_LOWER_FACTOR`(0.75) · `ACTION_QUOTA_RECLAIM_*`(1.2) 등 | 정의문서 값과 AAE 기본값 |
| 오케스트레이터 요청 | `ORCHESTRATOR_PROXY_URL`(`http://127.0.0.1:18086/actions`) · `ORCHESTRATOR_CALLBACK_URL`(`…:18082/feedback/orchestrator`) · `ORCHESTRATOR_FEEDBACK_TIMEOUT_SECONDS`(600) | 완료 통지가 기한 안에 없으면 failed(`FEEDBACK_TIMEOUT`) |
| 대행 | `ORCHESTRATOR_PROXY_HOST`(127.0.0.1) · `ORCHESTRATOR_PROXY_PORT`(18086) · `ORCHESTRATOR_PROXY_WORKERS`(4) | |
| 노드 스케일링 | `NODE_SCALE_POOL_LABEL`/`VALUE`(`aae.io/node-pool=scalable`) · `NODE_SCALE_POWER`(false) · `NODE_SCALE_WAIT_SECONDS`(420) · `NODE_SCALE_FEEDBACK_TIMEOUT_SECONDS`(2400) | 라벨이 붙은 GPU 워커만 대상. 전원(EC2)은 권한이 없어 기본 꺼짐 — 서비스 투입·회수만 |
| K8s 상태 수집기 | `STATE_COLLECTOR_ENABLED`(true) · `STATE_RECORD_TO_CLICKHOUSE`(true) · `STATE_*`(정의문서 판정값) · `VIRTUAL_STATE_MAX_MINUTES`(60) | 결과는 탐지 모듈과 같은 `anomaly_events` 형식(labels.source=aae-k8s-state) |
| 진단 | `DIAG_MAX_LINES`(12) · `DIAG_LINE_CHARS`(200) · `DIAG_LOG_TAIL_LINES`(500) | |
| 알림 | `NOTIFY_SEND_ENABLED`(false) · `NOTIFY_WEBHOOK_URL` · `NOTIFY_SMTP_*` | 외부 발송은 꺼 두고 알림 기록만 남긴다 |
| 기록 | `CLICKHOUSE_HTTP_URL`(`http://127.0.0.1:8123/`) · `RESPONSE_RECORD_TO_CLICKHOUSE`(true) · `LABEL_FEEDBACK_ENABLED`(true) | |
| KETI | `KETI_ORCHESTRATOR_URL`(없음) · `KETI_API_TOKEN` · `KETI_FEEDBACK_TIMEOUT_SECONDS`(3600) | 비면 폴링 재배치·확장 권고는 승인 요청 없이 기록 |
| RGS 실험(기본 꺼짐) | `DPE_CONTROLLER_MODE`(rule) · `RGS_SUPPRESS_EVENT_NODE_SCALING`(false) · `GATEWAY_AUTO_APPROVE_NODES`/`_RULES`(없음) · `RGS_TARGET_*` | target 모드면 목표 기반 제어기가 서비스 GPU 워커 수를 정한다. 자동 승인은 목록의 노드에 목록의 규칙이 만든 노드 스케일링 정책만 — 실험할 때만 켠다 |

## Gateway API (:18082)

| Method | Path | 설명 |
|---|---|---|
| GET | `/healthz` · `/readyz` | 프로세스 생존 · K8s API 연결 |
| GET | `/policies` · `/policies/pending` · `/policies/<policy_id>` | 정책 목록(`?status=` 필터) · 사람 결정 대기(awaiting_approval + escalated) · 단건 |
| GET | `/audit?limit=N` · `/labels?limit=N` | 상태 전이 이력(최대 1000) · 운영자 라벨 |
| GET | `/cluster/nodes` · `/cluster/state` | 노드 현황 · K8s 상태 수집 결과 |
| GET | `/notifications` | 알림 기록 |
| GET · POST | `/virtual-state` · POST `/virtual-state/clear` | 가상 K8s 상태 조회·등록·비우기 |
| POST | `/policies/<policy_id>/approve` | `{"approved_by": "admin-id", "label": "true_positive"(선택)}` |
| POST | `/policies/<policy_id>/reject` | `{"rejected_by": "admin-id", "reason": "...", "label": "false_positive"(선택)}` |
| POST | `/policies/<policy_id>/hold` | `{"held_by": "admin-id", "extend_seconds": 1800, "note": "..."}` 승인 기한 연장. escalated면 대기로 복귀 |
| POST | `/policies/<policy_id>/rollback` | `{"requested_by": "admin-id"}` 실행된 node_cordon을 uncordon |
| POST | `/events/anomaly` | 탐지 모듈 이벤트 수신 → 정책 생성. 페이로드 형식은 탐지 모듈 README |
| POST | `/feedback/orchestrator` | 오케스트레이터(대행) 완료 통지 `{"request_id", "policy_id", "status": "success"\|"failed"\|"not_executed", "detail"}` — `not_executed`는 '미실행'이 결과인 통지 |

처리자 ID(`approved_by`·`rejected_by`·`held_by`·`requested_by`)는 필수다(없으면 400). 없는 정책은 404, 지금 상태에서 할 수 없는 결정(이미 승인된 정책 반려 등)은 409다.
원복은 `verified`이거나 검증 단계에서 실패한(`VERIFY_TIMEOUT`·`VERIFY_INCONCLUSIVE`) cordon만 받는다. cordon 호출 자체가 실패한 정책은 받지 않는다(사람이 따로 건 cordon을 풀지 않게). 원복이 실패하면 502를 주고 이전 상태로 되돌린다.

승인 예시 (policy_id를 쉘 변수로 뽑아서 사용):

```bash
PID=$(curl -s http://127.0.0.1:18082/policies/pending | python3 -c "import json,sys; ps=json.load(sys.stdin)['policies']; print(ps[0]['policy_id'] if ps else '')")
curl -s -X POST "http://127.0.0.1:18082/policies/$PID/approve" -H 'Content-Type: application/json' -d '{"approved_by": "admin-id"}'
```

### 정책 상태

`/policies`의 `status` 값이자 `?status=` 필터에 쓰는 값이다.

```
pending → auto_approved(LOW) | awaiting_approval(MEDIUM/HIGH)
        → approved | rejected | escalated(300s 타임아웃) | cancelled(이상 해제됨 · 재시작으로 이어받지 않음)
        → executing → executed → verified | failed | rolled_back
```

- `awaiting_approval`은 `approval_deadline`(생성 + 300초)이 지나면 `escalated`가 된다. 보류(hold)로 기한을 늘린다. `escalated`도 다시 승인할 수 있고, 승인 뒤 실행 직전에 이상이 이미 해제됐는지 한 번 더 확인한다.
- 실행 직전에 선점(`approved`/`auto_approved` → `executing`)에 성공한 정책만 실행한다. 승인 API와 폴링 루프가 같은 정책을 동시에 잡아도 한 번만 실행된다.
- 오케스트레이터 요청 정책은 요청 뒤 완료 통지를 기다리는 동안 `executed`다. 통지가 오면 상태를 다시 읽어 검증한다.
- 재시작 때는 `pending`·`auto_approved`·`awaiting_approval`·`approved`를 복원한다. `executing`으로 남은 정책은 `failed`(`INTERRUPTED`), 기한이 지난 `escalated`는 `cancelled`(`RESTART_NOT_RESUMED`)로 끝 기록을 남긴다. 정책을 만든 사건은 되살려, 같은 사건의 재전송으로 정책을 다시 만들지 않는다. 실행된 cordon도 사건별로 되살려 #2 복구 uncordon의 짝으로 쓴다.
- `executed`는 실행만 끝난 상태다. 조치가 실제로 먹었는지는 `verified`까지 가야 알 수 있다. 클러스터를 바꾸지 않는 정책(기록·진단·미실행 통지·안내)도 `verified`로 끝난다.
- `failed`·`rejected`·`cancelled`로 끝나면 `status_reason`에 `코드: 설명`이 들어간다(`src/heal/reasons.py`). 코드는 `TARGET_MISSING`·`POD_NOT_FOUND`·`POD_NO_OWNER`·`K8S_ERROR`·`ROLLBACK_FAILED`·`INTERRUPTED`·`ORCHESTRATOR_FAILED`·`VERIFY_TIMEOUT`·`VERIFY_NO_UID`·`VERIFY_INCONCLUSIVE`·`FEEDBACK_TIMEOUT`·`ANOMALY_RESOLVED`·`NO_CANDIDATES`·`REPORT_ONLY`·`MANUAL_ROLLBACK`·`DRY_RUN`·`VIRTUAL_TARGET`·`RESTART_NOT_RESUMED`. `VERIFY_INCONCLUSIVE`는 검증 내내 K8s를 읽지 못한 경우로, 원복하지 않는다. 실패는 `data/failed-actions.jsonl`에도 남는다.
- `cancelled`는 실행 전 상태(pending·auto_approved·awaiting_approval·approved·escalated)만 된다. `executing` 이후는 이미 클러스터를 건드렸으므로 그대로 둔다.

### 이상 → 정책

`status`가 `firing`인 이벤트 하나에서 정책이 여러 개 생길 수 있다.

| 무엇 | 정본 | 내용 |
|---|---|---|
| 기준표 조치 | `dpe/policy_map.py` `HANDLING_TABLE` | 이상 유형 88개 → 조치 종류·위험도·priority. 한 유형이 여러 정의문서 항목을 묶으면 항목 번호로 나눈다. 대상 객체가 이벤트에 없으면 기록(monitor_only)으로 강등 |
| 정의문서 단계 정책 | `dpe/step_policies.py`, `ITEM_STEPS` | 항목에 정해진 단계마다 조건을 K8s에서 읽어 맞을 때만 만든다. 승인은 정책에 실린 대상(이름·UID)에 대한 것이고, 실행 직전에 조건을 다시 본다 |
| 노드 스케일링 | `dpe/node_scaling.py` | 항목 번호가 확장·축소·장애 대체 단계일 때. 확장은 서비스에서 빠진 워커를 다시 넣고(없으면 '미실행' 기록), 축소는 다른 워커가 서비스 중일 때만, 장애 대체는 장애 워커 cordon·drain 전에 대기 워커를 먼저 넣는다 |
| 진단 · 미실행 통지 · 안내 | `dpe/diagnosis.py` · `delegation.py` · `guidance.py` | LOW 자동. 진단은 읽기만, 미실행 통지는 AAE가 실행할 수 없는 단계를 오케스트레이터에 접수하고 '미실행'으로 남기고, 안내는 알림 기록에 남긴다 |

- 운영 GPU alert 7종(`ALERT-GPU-*`)은 같은 이상의 정본 경로(메트릭·커널 로그)가 있어 기록만 한다. 예외로 `GPULowUtilization`은 #8, `GPUMemoryCopyUtilizationHigh`는 #9로 본다(유일한 탐지 경로).
- 이미지 사전 받기 네임스페이스(`aae-image-prepull`) 객체의 이상은 기록만 한다.

조치 종류(`PolicyType`)는 37가지다. 실행 주체로 나누면 다음과 같다.

- **AAE 직접**: `node_cordon` · `node_uncordon` · `pod_restart` · `pod_force_delete` · `pod_cleanup` · `daemon_pod_restart` · `misscheduled_pod_delete` · `job_pod_kill` · `rollout_restart` · `diagnose`(읽기)
- **오케스트레이터 요청**(대행이 실행 → 완료 통지): 워크로드 변경(`memory_limit_raise` · `cpu_limit_raise` · `replica_scale_out` · `workload_rollback` · `hpa_max_raise` · `quota_raise` · `pvc_expand` · `cronjob_run_once` · `cronjob_forbid` · `job_rerun`), 축출(`node_drain` · `idle_pod_evict` · `low_priority_evict`), `job_cleanup` · `quota_reclaim` · `requests_adjust` · `statefulset_recreate`(지우기 → 만들기 두 요청) · `image_prepull` · `node_scale_out` · `node_scale_in` · `delegate_notice`(미실행 통지)
- **기록·보고**: `monitor_only` · `no_action` · `guide_notice`(안내) · `scale_in`(회수 후보 보고) · `scale_out` · `rebalance`(KETI 미연결이면 기록)

### 해제(resolved) 이벤트

탐지 모듈은 해제 알림까지 보낸다. 두 경로 모두에서 온다 — Alertmanager alert의 resolved와, 탐지 모듈 자체 규칙의 해제 판정이다. K8s 상태 수집기도 해제를 같은 방식으로 만든다. `status`가 `firing`이 아닌 이벤트는 **정책을 새로 만들지 않는다**(`dpe_event_ignored_not_firing`).

- `status`가 없는 페이로드는 `firing`으로 본다(구버전 호환). `firing`/`resolved` 외의 값은 400으로 거절한다.
- **해제되면 그 이상이 만든 미실행 정책을 취소한다**(`cancelled`, `ANOMALY_RESOLVED`). 이미 실행된 정책은 건드리지 않는다.
- 예외: #2(드라이버 자체 복구 상태)가 해제되면 같은 사건으로 실행된 cordon을 푸는 `node_uncordon` 정책을 사건마다 하나 만든다(실행 직전에 노드 스케일링 상태·다른 격리 이상·이미 풀렸는지를 다시 본다).
- 모든 이벤트에는 `episode_id`가 실려 온다. `dpe/active_anomalies.py`가 이 값으로 발화 중인 이상(정의문서 항목 번호·가상 여부 포함)을 기억하고 해제되면 뺀다.
- **같은 사건(episode)의 반복 알림으로는 정책을 다시 만들지 않는다**(`dpe_event_policy_skipped_same_episode`). 노드가 다르면 다른 사건이라 각각 만들고, 해제 후 다시 발화하면 새 사건이라 다시 만든다.

## 실행 범위

- 모든 네임스페이스에서 실제로 실행한다(`ACTION_LIVE_NAMESPACES=*`). 클러스터를 바꾸는 정책은 모두 사람 승인(MEDIUM/HIGH)을 거친다.
- 노드 스케일링은 논리 방식이다 — 축소는 cordon → 축출 → 노드 주석 `aae.io/scale-state=out-of-service`, 확장은 Ready·GPU 장치 플러그인 확인 → uncordon. EC2 전원 방식은 구현돼 있지만 권한이 없어 꺼 두었다(`NODE_SCALE_POWER`). Control Plane 노드는 대상이 아니다.
- 노드 명령(일회용 특권 Pod)은 구현돼 있지만 쓰지 않는다. 그 단계는 미실행 통지로 남는다.
- 가상 K8s 상태로 만든 이상의 정책은 승인해도 실행하지 않는다(`VIRTUAL_TARGET`).
- KETI 오케스트레이터가 연결되기 전에는 폴링 재배치·확장 권고를 승인 요청 없이 기록(LOW)으로 남긴다.

## 이 폴더의 파일

| 파일·폴더 | 설명 |
|---|---|
| `README.md` | 이 문서 — 역할 경계, 처리 흐름, 실행, 환경 변수, Gateway API, 정책 상태, 조치 종류 |
| `DEVELOPMENT.md` | 개발 메모 — 설계 판단과 문제 해결 기록 |
| `pyproject.toml` | 파이썬 패키지 정보(`aae-resource-management`, 시험 설정) |
| `requirements.txt` | 실행 의존성 없음(표준 라이브러리만). 시험에 pytest를 쓸 수 있다 |
| `.gitignore` | 저장소에 넣지 않을 파일(실행 상태 `data/` 등) |
| `src/` | 모듈 코드(폴더 README) |
| `scripts/` | 실행 진입점(폴더 README) |
| `deploy/` | 테이블 정의 원본(폴더 README) |
| `tests/` | 단위·통합 시험(폴더 README) |

실행 상태(게이트웨이 상태 로그·알림 기록 등)는 `data/`에 생긴다(설치 때 만들어진다).
