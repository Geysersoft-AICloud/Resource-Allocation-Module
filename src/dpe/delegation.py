import uuid

from src.dpe import node_scaling
from src.models import PolicyCandidate, PolicyType, RiskLevel

NODE_ACTION = "노드 명령(조치) — 쓰지 않기로 함(10-15 결정)"
NODE_DIAG = "노드 명령(진단) — 쓰지 않기로 함(10-15 결정)"
BLOCKED_WORKER_LOG = "접근 막힘 — 워커 Pod 로그(Control Plane에서 워커 kubelet 10250 차단)"
BLOCKED_CONFIGMAP = "접근 막힘 — configmap 읽기 권한 없음"

DELEGATE_STEPS: dict[str, tuple[tuple[str, str, str, str, str], ...]] = {
    "#1": (("3", "IPMI/BMC 로그 확인 → GPU 교체(RMA) 티켓", "실행 기관 몫 — 하드웨어", "노드·GPU·Xid", "EC2라 BMC 없음, 티켓 시스템 미연결"),),
    "#2": (("3a", "nvidia-smi 헬스체크", NODE_DIAG, "노드 명령 gpu-smi — 노드", "선행: 상태 0 복귀"), ("3c", "복구 실패면 IPMI Power Cycle", "실행 기관 몫 — 클라우드(EC2 재부팅)", "인스턴스", "선행: 5분 안에 0 미복귀"),),
    "#3": (("2", "학습 파드에 체크포인트 저장 시그널", "실행 기관 몫 — 애플리케이션", "소유자가 Job·StatefulSet인 GPU Pod", "시그널·체크포인트 규약이 애플리케이션마다 다르다"), ("3", "서빙 엔진 메모리 파라미터·동시 요청 수 조정", "실행 기관 몫 — 애플리케이션", "서빙 Pod", ""),),
    "#4": (("1", "nvidia-bug-report.sh 덤프 수집", NODE_DIAG, "노드 명령 gpu-bug-report — /var/tmp/aae/에 저장, 경로·크기·끝 50줄 회신", "1~2분 걸린다"), ("2", "ECC 단일 비트 오류 누적 확인", NODE_DIAG, "노드 명령 gpu-query(ECC) — GPU 번호", ""), ("3b", "dcgmproftester 부하 진단", NODE_ACTION, "노드 명령 gpu-proftest — GPU 번호, 60초", "선행: 3a. dcgmproftester 미설치(10-13 inventory(gpu-worker-02)) — 설치 전까지 '도구 없음' 미실행 통지"),),
    "#5": (("1", "lspci -vvv로 링크 속도·폭(LnkSta)", NODE_DIAG, "노드 명령 pci-link — NVIDIA 장치", ""), ("2", "dmesg에서 PCIe Bus Error", NODE_DIAG, "노드 명령 dmesg-grep(pcie) — 끝 200줄", ""), ("3", "슬롯 청소·카드 재장착", "실행 기관 몫 — 물리", "노드·GPU", ""),),
    "#6": (("1", "IPMI 팬 최대 속도", "실행 기관 몫 — 하드웨어", "노드", "EC2는 팬 제어 불가"), ("2", "특정 노드만 과열이면 배치 파이프라인 감속", "실행 기관 몫 — 애플리케이션", "노드의 학습 워크로드", "감속 방법이 애플리케이션 몫"), ("3", "필터 청소·써멀 구리스·팬 점검", "실행 기관 몫 — 물리", "노드", ""),),
    "#7": (("2", "nvidia-smi -q -d POWER", NODE_DIAG, "노드 명령 gpu-query(POWER) — GPU 번호", ""), ("3", "AC Power Cycle(콜드 리셋)", "실행 기관 몫 — 클라우드(EC2 stop/start)", "인스턴스", ""),),
    "#9": (("2", "공유 스토리지 병목이면 로컬 NVMe 프리페칭 전환", "실행 기관 몫 — 애플리케이션·스토리지", "워크로드", ""), ("3", "Nsight Systems 프로파일링·메모리 병합 최적화", "실행 기관 몫 — 애플리케이션", "워크로드", ""),),
    "#10": (("1", "free -h·vmstat 1로 메모리·스왑 확인", NODE_DIAG, "노드 명령 mem-status", ""), ("2a", "메모리 과점유 프로세스 상위 10", NODE_DIAG, "노드 명령 top-mem — PID → Pod 매핑(cgroup)", ""), ("3", "스왑 비활성 정책 유지 확인", NODE_DIAG, "노드 명령 swap-status", ""),),
    "#11": (("1", "CPU 점유 상위 컨테이너 확인", NODE_DIAG, "노드 명령 top-cpu — PID → Pod", ""),),
    "#12": (("2", "클라우드 콘솔에서 물리 호스트 경합 확인", "실행 기관 몫 — 클라우드", "인스턴스", ""), ("3", "VM Stop/Start 재배치·Dedicated Host 이전", "실행 기관 몫 — 클라우드", "인스턴스", ""),),
    "#13": (("1", "pidstat -w로 컨텍스트 스위칭 점검", NODE_DIAG, "노드 명령 ctx-switch", "pidstat 없으면 vmstat cs"), ("2", "Worker Thread Pool 크기 조정", "실행 기관 몫 — 애플리케이션", "상위 Pod", ""), ("3a", "CFS Quota 스로틀링 점검", NODE_DIAG, "노드 명령 cfs-throttle — Pod cgroup cpu.stat 상위 10", ""),),
    "#14": (("1", "메모리 점유 프로세스 확인", NODE_DIAG, "노드 명령 top-mem", ""), ("2", "긴급하면 drop_caches", NODE_ACTION, "노드 명령 drop-caches", "'긴급한 경우' 판단 = 승인"),),
    "#15": (("1", "iostat·iotop으로 장치·프로세스 식별", NODE_DIAG, "노드 명령 io-stat, io-top", "도구가 없으면 /proc/diskstats·/proc/*/io"), ("2", "체크포인트를 NFS → 로컬 NVMe로 마운트 변경", "실행 기관 몫 — 스토리지·애플리케이션", "정의문서 단계 그대로", ""), ("3", "비동기 I/O 전환", "실행 기관 몫 — 애플리케이션", "정의문서 단계 그대로", ""),),
    "#16": (("3", "다음 프로비저닝 때 작은 사양으로", "실행 기관 몫 — 클라우드", "정의문서 단계 그대로", ""),),
    "#17": (("1", "인메모리 캐시·벡터 DB 파드를 이 노드에 우선 배치", "실행 기관 몫 — 스케줄링 정책", "정의문서 단계 그대로", "대상 워크로드를 가를 기준(라벨 등)이 없다. 기준이 생기면 nodeAffinity 선호 patch(요청·API)"), ("2", "노드 그룹 메모리 사양 축소", "실행 기관 몫 — 클라우드", "정의문서 단계 그대로", ""),),
    "#18": (("1a", "오래된 시스템 저널 삭제", NODE_ACTION, "노드 명령 journal-vacuum — --vacuum-time=1d", ""), ("1b", "미사용 이미지 회수", NODE_ACTION, "노드 명령 image-prune — crictl rmi --prune", "crictl 미설치(10-13 inventory(gpu-worker-02)) — cri-tools 설치 뒤 실행(사용자 결정 A). 그 전까지 '도구 없음' 미실행 통지"), ("2", "용량 큰 디렉토리 추적", NODE_DIAG, "노드 명령 disk-usage — du 상위 30", "ncdu는 대화형이라 du로"), ("3", "lvextend -r 또는 디스크 증설", "실행 기관 몫 — 클라우드 스토리지", "정의문서 단계 그대로", "루트는 ext4(nvme1n1p1), LVM 볼륨 그룹 없음(10-13 inventory(gpu-worker-02)) — EBS 확장(클라우드 몫) 확정"),),
    "#19": (("1", "파일이 몰린 디렉토리 특정", NODE_DIAG, "노드 명령 inode-dirs — /var/log·/tmp", ""), ("2", "오래된 소용량 파일 일괄 정리", NODE_ACTION, "노드 명령 tmp-clean — /tmp·/var/tmp·/var/log/pods, 7일 미접근·1MiB 미만", "기준은 AAE 기본"), ("3", "체크포인트 메타데이터를 TAR·DB로", "실행 기관 몫 — 애플리케이션", "정의문서 단계 그대로", ""),),
    "#20": (("1", "다운된 물리 NIC 확인", NODE_DIAG, "노드 명령 bond-status", "본딩이 없으면 '본딩 없음' 회신"), ("2", "NIC·ToR 스위치·케이블 점검", "실행 기관 몫 — 물리", "정의문서 단계 그대로", ""), ("3a", "slave NIC down/up 재시도", NODE_ACTION, "노드 명령 nic-retry — 1에서 down인 slave", "본딩 없음 확인(10-13 inventory(gpu-worker-02)) → 대상 없음으로 끝난다"), ("3b", "재시도 실패 시 케이블 교체", "실행 기관 몫 — 물리", "정의문서 단계 그대로", ""),),
    "#21": (("1", "await ≥ 100ms 병목 장치 찾기", NODE_DIAG, "노드 명령 io-stat", ""), ("2", "백그라운드 작업 I/O 우선순위 낮춤", NODE_ACTION, "노드 명령 ionice — io-top 최다 프로세스(보호 목록 제외)", "선행: 1에서 병목 장치가 있을 때. 보호 목록: kubelet·containerd·systemd·etcd·kube-apiserver·sshd"), ("3", "NVMe 스케줄러 none/mq-deadline", NODE_ACTION, "노드 명령 io-scheduler — 1의 NVMe 장치 → none", "NVMe 2개 모두 이미 none(10-13 inventory(gpu-worker-02)) → 대상 없음으로 끝난다"),),
    "#22": (("1", "24시간 동안 가장 커진 디렉토리", NODE_DIAG, "노드 명령 disk-growth — 최근 1일 수정 파일 크기 합(디렉토리별)", "ncdu 대체"), ("2", "logrotate 일 단위·compress", NODE_ACTION, "노드 명령 logrotate-daily — /etc/logrotate.conf(백업)", "호스트 설정 영구 변경이라 HIGH"), ("3", "클라우드 볼륨 온라인 확장", "실행 기관 몫 — 클라우드", "정의문서 단계 그대로", ""),),
    "#23": (("1", "파일 디스크립터 다수 프로세스 식별", NODE_DIAG, "노드 명령 open-files — /var", "lsof 없으면 /proc/*/fd"), ("2a", "임시 디렉토리 정리 실행", NODE_ACTION, "노드 명령 tmp-clean — /tmp·/var/tmp", ""), ("2b", "Cron 정기 정리 등록", NODE_ACTION, "노드 명령 tmp-clean-cron — /etc/cron.daily/aae-tmp-clean", "호스트 설정 영구 변경"), ("3", "체크포인트를 아카이브로 저장", "실행 기관 몫 — 애플리케이션", "정의문서 단계 그대로", ""),),
    "#24": (("1", "smartctl로 배드 섹터 확인", NODE_DIAG, "노드 명령 smart — io-stat 장치", "smartctl 미설치(10-13 inventory(gpu-worker-02)) — 설치 전까지 '도구 없음' 미실행 통지. EBS NVMe는 SMART 일부만"), ("2", "iotop -oPa로 비정상 프로세스", NODE_DIAG, "노드 명령 io-top", ""), ("3a", "StorageClass IOPS 제한", "실행 기관 몫 — 스토리지", "정의문서 단계 그대로", "StorageClass 없음"),),
    "#25": (("1", "유입 소스 IP·파드 식별", NODE_DIAG, "노드 명령 net-top — ss·/proc/net/dev(+tcpdump -c 100)", "iftop 대체"), ("2", "NIC 수신 링 버퍼 최대", NODE_ACTION, "노드 명령 nic-ring(rx) — 주 NIC, ethtool -g 최대값", "ENA는 적용 때 링크가 잠깐 재설정될 수 있다"), ("3", "데이터 로더 샤딩·인입 속도 제어", "실행 기관 몫 — 애플리케이션", "정의문서 단계 그대로", ""),),
    "#26": (("1", "대역폭 독점 소켓·프로세스 식별", NODE_DIAG, "노드 명령 net-top", "nload 대체"), ("2", "송신 링 버퍼·txqueuelen 상향", NODE_ACTION, "노드 명령 nic-ring(tx) — tx 최대, txqueuelen 10000", ""),),
    "#27": (("2", "커널 패닉·OOM 멈춤 확인", NODE_DIAG, "노드 명령 dmesg-grep(panic·oom)", "kubelet이 Pod를 띄울 수 있을 때만 — 120초 안에 못 띄우면 '기관 몫(SSH·콘솔)' 통지"), ("3a", "kubelet·containerd 재시작", NODE_ACTION, "노드 명령 containerd-restart, kubelet-restart", "같은 조건"), ("3b", "응답 없으면 IPMI Power Cycle", "실행 기관 몫 — 클라우드(EC2 재부팅)", "인스턴스", "선행: 3a 불가·실패"),),
    "#28": (("1", "Cilium 로그에서 IPAM·BGP 오류", BLOCKED_WORKER_LOG, "pod logs — kube-system cilium(노드) 끝 500줄", ""), ("3a", "라우팅·iptables 무결성 확인", NODE_DIAG, "노드 명령 route-fw", "hostNetwork Pod라 CNI 장애와 무관하게 뜬다"), ("3b", "필요하면 CNI 재설치", "실행 기관 몫 — 클러스터 애드온", "정의문서 단계 그대로", ""),),
    "#29": (("2", "kubelet mTLS 인증서 만료 확인", "실행 기관 몫 — 컨트롤 플레인 호스트", "정의문서 단계 그대로", "컨트롤 플레인은 노드 명령 대상에서 제외(10-13)"), ("3", "CP 전송 네트워크 스위치·라우팅 복구", "실행 기관 몫 — 네트워크(물리·VPC)", "정의문서 단계 그대로", ""),),
    "#30": (("1", "systemctl status kubelet", NODE_DIAG, "노드 명령 kubelet-status", "kubelet이 Pod를 띄울 수 있을 때(#27과 같음)"), ("2", "kubelet 로그·containerd.sock 연결", NODE_DIAG, "노드 명령 kubelet-status", "같음"), ("3", "containerd → kubelet 재시작", NODE_ACTION, "노드 명령 containerd-restart, kubelet-restart", "같음. 불가면 기관 몫(SSH) 통지"),),
    "#32": (("1", "미사용 이미지 즉시 정리", NODE_ACTION, "노드 명령 image-prune", "crictl 미설치(10-13 inventory(gpu-worker-02)) — cri-tools 설치 뒤 실행(사용자 결정 A). 그 전까지 '도구 없음' 미실행 통지"), ("2", "고아 컨테이너 로그 정리", NODE_ACTION, "노드 명령 orphan-podlogs — /var/log/pods 중 crictl pods에 없는 것", "crictl 미설치(10-13 inventory(gpu-worker-02)) — cri-tools 설치 뒤 실행(사용자 결정 A). 그 전까지 '도구 없음' 미실행 통지"), ("3a", "emptyDir 과점유 확인", NODE_DIAG, "노드 명령 emptydir-usage", ""),),
    "#33": (("2", "kubelet CPU 부족·스로틀링 확인", NODE_DIAG, "노드 명령 kubelet-cpu", "Ready인 사이에 실행된다"), ("3a", "패킷 손실·지터 측정", NODE_DIAG, "노드 명령 net-quality — CP IP로 ping 20회", ""), ("3b", "스위치 포트 오류 점검", "실행 기관 몫 — 네트워크 물리", "정의문서 단계 그대로", ""),),
    "#34": (("3b", "kubelet --max-pods 상향", NODE_ACTION, "노드 명령 max-pods — config.yaml maxPods ×1.5(백업) + kubelet 재시작", "선행: 3a 여유 충분. 값은 AAE 기본"),),
    "#35": (("3", "부트스트랩 토큰·RBAC 유효 확인", "실행 기관 몫 — 컨트롤 플레인 호스트", "kubeadm token list", "컨트롤 플레인은 노드 명령 대상에서 제외(10-13). Secret 조회 권한도 주지 않는다"),),
    "#36": (("2", "서버 인증서 유효기간", NODE_DIAG, "노드 명령 kubelet-cert", "serverTLSBootstrap 설정도 함께"), ("3b", "kubelet 재시작", NODE_ACTION, "노드 명령 kubelet-restart", ""),),
    "#38": (("1", "crictl pods·info 응답 속도", NODE_DIAG, "노드 명령 crictl-health", "crictl 미설치(10-13 inventory(gpu-worker-02)) — cri-tools 설치 뒤 실행(사용자 결정 A). 그 전까지 '도구 없음' 미실행 통지"), ("2", "Exited 컨테이너 정리", NODE_ACTION, "노드 명령 exited-rm", "crictl 미설치(10-13 inventory(gpu-worker-02)) — cri-tools 설치 뒤 실행(사용자 결정 A). 그 전까지 '도구 없음' 미실행 통지"), ("3", "containerd 선제 재시작", NODE_ACTION, "노드 명령 containerd-restart", ""),),
    "#41": (("3a", "pod-0부터 로그 확인", BLOCKED_WORKER_LOG, "pod logs", ""), ("3b", "초기화 데드락 해결", "실행 기관 몫 — 애플리케이션", "정의문서 단계 그대로", ""),),
    "#42": (("2", "메모리 추세로 누수·스파이크 구분", "실행 기관 몫 — 모니터링", "정의문서 단계 그대로", "컨테이너 메모리 시계열(cAdvisor)을 수집하지 않는다"),),
    "#43": (("1", "직전 종료 로그(--previous)", BLOCKED_WORKER_LOG, "pod logs", ""),),
    "#45": (("1b", "헬스체크 포트 실제 응답", NODE_DIAG, "노드 명령 probe-check — Pod 노드에서 podIP:port/path", "httpGet probe일 때"), ("3a", "노드 CPU 스로틀링 점검", NODE_DIAG, "노드 명령 cfs-throttle — 그 Pod의 cgroup", ""),),
    "#46": (("2b", "DNS 등록 확인", NODE_DIAG, "노드 명령 dns-check — <pod>.<svc>.<ns>.svc", ""),),
    "#49": (("3", "NoSchedule taint 점검·적용", "실행 기관 몫 — 클러스터 운영 정책", "정의문서 단계 그대로", "점검(현 taint)은 1에 포함. 어떤 키로 막을지는 운영 정책 몫"),),
    "#50": (("2", "초기화·마이그레이션 데드락 로그", BLOCKED_WORKER_LOG, "pod logs", ""),),
    "#52": (("2", "실패 파드 로그", BLOCKED_WORKER_LOG, "pod logs", ""), ("3a", "문제 수정", "실행 기관 몫 — 애플리케이션", "정의문서 단계 그대로", ""),),
    "#53": (("2", "stdout/stderr·Traceback", BLOCKED_WORKER_LOG, "pod logs", "S3/NFS 로그는 기관 몫"),),
    "#55": (("1", "NCCL WARN·timeout 로그", BLOCKED_WORKER_LOG, "pod logs", ""), ("2", "py-spy dump로 데드락 확인", NODE_DIAG, "노드 명령 py-spy", "py-spy 미설치(10-13 inventory(gpu-worker-02)) — 설치 전까지 '도구 없음' 미실행 통지"),),
    "#56": (("1", "입력 데이터 크기 증가 확인", "실행 기관 몫 — 애플리케이션 데이터", "정의문서 단계 그대로", ""), ("2", "외부 DB·서비스 지연 확인", "실행 기관 몫 — 외부 서비스", "정의문서 단계 그대로", ""),),
    "#57": (("2", "CSI node·프로비저너 로그", BLOCKED_WORKER_LOG, "pod logs", "CSI 드라이버가 없으면 대상 없음"), ("3", "백엔드 접근성·재생성·재바인딩", "실행 기관 몫 — 스토리지", "정의문서 단계 그대로", ""),),
    "#58": (("3", "스토리지 풀 확보·PVC 용량/AccessMode 수정", "실행 기관 몫 — 스토리지·애플리케이션", "정의문서 단계 그대로", "Pending PVC spec은 바꿀 수 없어 재생성 — 값은 애플리케이션 몫"),),
    "#59": (("1", "마운트 경로별 실제 사용량", NODE_DIAG, "노드 명령 volume-df — Pod 노드의 볼륨 경로 df", "kubectl exec 대신 호스트에서(exec 권한을 주지 않는다)"), ("2", "오래된 체크포인트·임시 로그 정리", "실행 기관 몫 — 애플리케이션", "정의문서 단계 그대로", "무엇을 지워도 되는지가 앱 규약"),),
    "#60": (("1", "Top-K 체크포인트 보존", "실행 기관 몫 — 애플리케이션", "정의문서 단계 그대로", ""), ("2", "스토리지 백엔드 여유 확인", "실행 기관 몫 — 스토리지", "정의문서 단계 그대로", ""),),
    "#62": (("1", "5xx·p99 영향 확인", "실행 기관 몫 — 서비스 메트릭", "정의문서 단계 그대로", "APM·서비스 메트릭 없음"),),
    "#63": (("2b", "노드 TLS 인증서 무결성", NODE_DIAG, "노드 명령 kubelet-cert — 전 워커", ""), ("3", "Prometheus-Adapter·KEDA 로그", BLOCKED_WORKER_LOG, "pod logs", "없으면 대상 없음"),),
    "#65": (("1", "테넌트별 쿼터·요청·사용량 차이", NODE_DIAG, "노드 명령 read: resourcequota + node: pod-usage", ""),),
    "#67": (("1", "실제 사용량 vs 메모리 Request", NODE_DIAG, "노드 명령 pod-usage — 전 워커 memory.current", "metrics-server가 없어 kubectl top 대신 cgroup"), ("2b", "중요 파드 보호 설정", "실행 기관 몫 — 운영 정책", "정의문서 단계 그대로", "어느 파드를 중요로 둘지는 운영 정책 몫"),),
    "#70": (("1", "APM 지연 그래프와 일치 확인", "실행 기관 몫 — 모니터링(APM)", "정의문서 단계 그대로", "APM 없음"), ("3", "멀티스레딩 조정", "실행 기관 몫 — 애플리케이션", "정의문서 단계 그대로", ""),),
    "#71": (("1", "apiserver 수집 설정·타깃 셀렉터", "실행 기관 몫 — 컨트롤 플레인 호스트", "정의문서 단계 그대로", "컨트롤 플레인은 노드 명령 대상에서 제외(10-13). Prometheus Operator 없음"), ("2", "Prometheus → 6443 접근", "실행 기관 몫 — 컨트롤 플레인 호스트", "정의문서 단계 그대로", "컨트롤 플레인은 노드 명령 대상에서 제외(10-13)"),),
    "#72": (("1", "마스터 OS 패닉·메모리 고갈", "실행 기관 몫 — 컨트롤 플레인 호스트(SSH·콘솔)", "정의문서 단계 그대로", "컨트롤 플레인은 노드 명령 대상에서 제외(10-13)"), ("3a", "매니페스트 무결성", "실행 기관 몫 — 컨트롤 플레인 호스트", "정의문서 단계 그대로", "컨트롤 플레인은 노드 명령 대상에서 제외(10-13)"), ("3b", "kubelet 재기동으로 Static Pod 복구", "실행 기관 몫 — 컨트롤 플레인 호스트", "정의문서 단계 그대로", "컨트롤 플레인은 노드 명령 대상에서 제외(10-13)"),),
    "#73": (("3b", "etcd 쿼럼·디스크 I/O 지연", "실행 기관 몫 — 컨트롤 플레인 호스트", "정의문서 단계 그대로", "컨트롤 플레인은 노드 명령 대상에서 제외(10-13)"),),
    "#74": (("1", "Audit Log 401/403 주체", "실행 기관 몫 — 컨트롤 플레인 호스트", "정의문서 단계 그대로", "컨트롤 플레인은 노드 명령 대상에서 제외(10-13). audit 로그 설정도 미확인"), ("2", "Role·ClusterRole 권한 부여", "실행 기관 몫 — 보안 정책", "정의문서 단계 그대로", "필요한 권한은 운영 정책 몫"), ("3b", "레거시 클라이언트 수정", "실행 기관 몫 — 애플리케이션", "정의문서 단계 그대로", ""),),
    "#75": (("3a", "마스터 CPU 증설", "실행 기관 몫 — 클라우드", "정의문서 단계 그대로", ""), ("3b", "In-flight 동시성 상향", "실행 기관 몫 — 컨트롤 플레인 호스트", "--max-requests-inflight", "컨트롤 플레인은 노드 명령 대상에서 제외(10-13) — 앞선 HIGH 결정을 대체"),),
    "#76": (("1", "etcd WAL fsync 지연", "실행 기관 몫 — 컨트롤 플레인 호스트", "정의문서 단계 그대로", "컨트롤 플레인은 노드 명령 대상에서 제외(10-13)"), ("2a", "대형 ConfigMap 찾기", BLOCKED_CONFIGMAP, "configmaps 크기", ""), ("2b", "대형 Secret 찾기", "실행 기관 몫 — 컨트롤 플레인 호스트(etcd)", "정의문서 단계 그대로", "컨트롤 플레인은 노드 명령 대상에서 제외(10-13). Secret 조회 권한도 주지 않는다"), ("3", "etcd NVMe 교체·API 서버 복제본 증설", "실행 기관 몫 — 클라우드·컨트롤 플레인", "정의문서 단계 그대로", ""),),
}


def _num(item: str) -> int:
    return int(item.lstrip("#")) if item.lstrip("#").isdigit() else 999


def steps_of(items) -> list[dict]:
    return [{"item": item, "step": step, "title": title, "category": why, "how": how, "note": note}
            for item in sorted(set(items), key=_num) for step, title, why, how, note in DELEGATE_STEPS.get(item, ())]


def for_event(node_id: str, description: str, evidence: dict, common: dict) -> list[PolicyCandidate]:
    delegated = steps_of(node_scaling.items_of(evidence))
    if not delegated:
        return []
    items = sorted({d["item"] for d in delegated}, key=_num)
    listed = ", ".join(f"{d['item']} {d['step']} {d['title']}" for d in delegated[:6]) + (f" 외 {len(delegated) - 6}개" if len(delegated) > 6 else "")
    return [PolicyCandidate(
        policy_id=f"POL-NOTE-{uuid.uuid4().hex[:8]}",
        policy_type=PolicyType.DELEGATE_NOTICE,
        risk_level=RiskLevel.LOW,
        description=(f"[이상 탐지 연계·정의문서 미실행 통지] {description[:80]} - 정의문서 {'·'.join(items)}의 단계 {len(delegated)}개({listed})는 "
                     "AAE가 실행할 수 없어 실행 기관·운영자 몫으로 오케스트레이터에 접수하고 '미실행'으로 남깁니다(실행 기관 몫 · 노드 명령 미사용 · 접근 막힘)."),
        target_node=node_id,
        target_namespace=str(evidence.get("namespace") or ""),
        estimated_impact="미실행 통지: 클러스터를 바꾸지 않는다(처리는 실행 기관·운영자)",
        rollback_possible=False,
        action_params={"items": items, "delegated": delegated, "alert": False},
        **common,
    )]
