# RM/module/src/k8s — 클러스터 접근

| 파일 | 설명 |
|---|---|
| `__init__.py` | 패키지 — K8s 클라이언트의 조회·조치 함수를 내보낸다 |
| `client.py` | K8s API 클라이언트(표준 라이브러리만) — 노드·Pod 조회(쪽 나눔), Pod 삭제, cordon·uncordon, GPU 사용률 조회 |
| `state.py` | K8s 상태 수집기 — 판정에 쓰는 클러스터 상태(노드·Pod·워크로드·쿼터·이벤트 등)를 모은다 |
| `workloads.py` | 워크로드 객체 조회·변경 — Deployment·StatefulSet·DaemonSet·Job·CronJob·HPA·ResourceQuota·PVC |
| `daemon_fit.py` | DaemonSet Pod가 그 노드에 있어야 하는지 판단(잘못 배치된 Pod 정리용) |
| `virtual_state.py` | 가상 K8s 상태 주입 — 실제 클러스터에서 일으킬 수 없는 이상의 감지를 확인하는 검증 기능(가상 대상은 실행하지 않는다) |
