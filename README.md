# 자원 할당 모듈 (resource-allocation)

AAE 1차년도 GPU 자원 할당 모듈. K8s 클러스터의 GPU 노드 상태를 보고 자원 할당·회수·재배치·노드 격리 정책을 만들고, 관리자 승인을 거쳐 실행/검증/원복까지 수행한다. 이상 탐지 모듈(`../anomaly-detection`)이 보내는 AnomalyContext 이벤트도 같은 경로로 처리.

- DPE: 폴링(GPU util 임계치, 예약/사용 불균형, NotReady) + 이벤트(탐지 모듈) 두 경로로 PolicyCandidate 생성
- Gateway: 위험도 분기. LOW는 자동 승인, MEDIUM/HIGH는 관리자 승인 대기. 타임아웃 300s → ESCALATED. JSONL 영속화 + 재시작 복구. HTTP 승인 API
- HEAL: k8s API로 Pod 재시작 / 노드 cordon 실행 → 상태 폴링 검증 → 실패 시 rollback(uncordon)

```
[DPE 폴링]───┐                    ┌ LOW ──→ 자동 승인 → HEAL 실행 → 검증 → (실패 시 rollback)
             ├→ Gateway submit ──┤
[탐지 이벤트]─┘  (중복 억제/큐 상한) └ MED/HIGH → 승인 대기 ─┬→ 승인(API) → HEAL ...
                                                          ├→ 반려(API) → REJECTED
                                                          └→ 300s 경과 → ESCALATED
```

## 구조

```
resource-allocation/
├── src/
│   ├── config.py           # 설정 (환경변수 오버라이드)
│   ├── models/             # NodeResource, PodInfo, PolicyCandidate, ExecutionResult
│   ├── dpe/
│   │   ├── rules.py        # 폴링 규칙 4종
│   │   ├── evaluator.py    # 클러스터 순회 + dedup
│   │   └── event_handler.py# 탐지 모듈 이벤트 → 정책
│   ├── gateway/
│   │   ├── gateway.py      # 분기/승인/반려/타임아웃/영속화
│   │   └── api.py          # HTTP API (:18082)
│   ├── k8s/client.py       # K8s API (urllib)
│   └── heal/
│       ├── executor.py     # 타입별 실행 + rollback
│       ├── validator.py    # Pod Running / cordon 확인
│       └── flow.py         # 실행→검증→원복
├── scripts/
│   ├── run_policy_engine.py # 통합 데몬 (systemd에서 이걸 띄움)
│   └── run_gateway_api.py   # API만 단독
├── deploy/                  # aae-policy-engine.service, install.sh
└── tests/
```

표준 라이브러리만 사용. Python 3.10+.

## 실행

```bash
python3 scripts/run_policy_engine.py
# 서버에서는 systemd
echo 'K8S_TOKEN=<dataplane-admin 토큰>' | sudo tee /etc/default/aae-allocation   # 토큰은 저장소에 없다
sudo bash deploy/install.sh
journalctl -u aae-policy-engine -f
```

`data/gateway-state.jsonl`, `data/failed-actions.jsonl`이 런타임에 생긴다. `data/`는 동기화 대상에서 빼야 함 (아래 DEVELOPMENT.md 트러블슈팅 참고).

테스트:

```bash
python3 -m unittest discover -s tests -v
```

### 환경변수

| 변수 | 기본값 | 설명 |
|---|---|---|
| `K8S_API_URL` | `https://172.31.37.0:6443` | K8s API |
| `K8S_TOKEN` | (없음) | dataplane-admin ServiceAccount 토큰. 필수 |
| `DPE_GPU_SCALEOUT_THRESHOLD_PCT` | `85.0` | 이 이상 + 여유 GPU 0 → SCALE_OUT |
| `DPE_GPU_SCALEIN_THRESHOLD_PCT` | `20.0` | 이 이하 → SCALE_IN / REBALANCE |
| `DPE_MAX_PENDING_POLICIES` | `50` | 미결 큐 상한. 넘으면 submit 거부 |
| `GATEWAY_APPROVAL_TIMEOUT_SECONDS` | `300` | 승인 대기 타임아웃 → ESCALATED |
| `GATEWAY_API_PORT` | `18082` | |
| `GATEWAY_EXECUTE_ON_APPROVE` | `true` | 승인 즉시 실행. false면 다음 폴링 때 |
| `HEAL_VERIFY_TIMEOUT_SECONDS` | `120` | 검증 폴링 상한 |
| `HEAL_ROLLBACK_ON_VERIFY_FAILURE` | `true` | 검증 실패 시 자동 원복 |
| `POLL_INTERVAL_SECONDS` | `60` | DPE 폴링 주기 |

## Gateway API (:18082)

| Method | Path | 설명 |
|---|---|---|
| GET | `/healthz` | 프로세스 생존 |
| GET | `/readyz` | k8s API 연결 확인 |
| GET | `/policies` | 전체 목록. `?status=awaiting_approval` 필터 |
| GET | `/policies/pending` | 승인 대기 목록 |
| GET | `/policies/<policy_id>` | 단건 |
| POST | `/policies/<policy_id>/approve` | `{"approved_by": "admin-id"}` |
| POST | `/policies/<policy_id>/reject` | `{"reason": "...", "rejected_by": "admin-id"}` |
| POST | `/events/anomaly` | 탐지 모듈 이벤트 수신 → 정책 생성. 페이로드 형식은 anomaly-detection README |
| GET | `/cluster/nodes` | 노드 현황 (GPU allocatable, Ready, cordon 여부) |

승인 예시 (policy_id를 쉘 변수로 뽑아서 사용):

```bash
PID=$(curl -s http://127.0.0.1:18082/policies/pending | python3 -c "import json,sys; ps=json.load(sys.stdin)['policies']; print(ps[0]['policy_id'] if ps else '')")
curl -s -X POST "http://127.0.0.1:18082/policies/$PID/approve" -H 'Content-Type: application/json' -d '{"approved_by": "admin-id"}'
```

### 이상 유형 → 정책

| anomaly_type | 정책 | 위험도 |
|---|---|---|
| `RULE-GPU-TEMP-HIGH` (critical) | NODE_CORDON + MONITOR_ONLY | HIGH(승인) + LOW(자동) |
| `RULE-GPU-STALL` / `RULE-GPU-MEM-LEAK` / `RULE-POD-OOM` | POD_RESTART | MEDIUM(승인) |
| `ALERT-FIRING` / 기타 | MONITOR_ONLY | LOW(자동) |

## 1차년도 실행 범위

실제로 k8s 상태를 바꾸는 건 POD_RESTART(Pod 삭제)와 NODE_CORDON만. SCALE_IN은 회수 후보 Pod 목록만 보고하고, SCALE_OUT/REBALANCE는 KETI 오케스트레이터 연동 전이라 요청 기록 + 알림까지만 한다. rollback은 현재 NODE_CORDON → uncordon 하나.
