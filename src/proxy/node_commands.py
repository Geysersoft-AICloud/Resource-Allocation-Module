import re
from dataclasses import dataclass

READ, MEDIUM, HIGH = "진단", "M", "H"

_NODE_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
PARAM_RE = {
    "gpu": re.compile(r"^[0-9]{1,2}$"),
    "display": re.compile(r"^(ECC|POWER)$"),
    "pattern": re.compile(r"^(pcie|panic-oom|nvrm)$"),
    "device": re.compile(r"^(nvme[0-9]{1,2}n[0-9]{1,2}|xvd[a-z]{1,2}|sd[a-z]{1,2})$"),
    "nvme": re.compile(r"^nvme[0-9]{1,2}n[0-9]{1,2}$"),
    "nic": re.compile(r"^[a-z][a-z0-9]{0,14}$"),
    "direction": re.compile(r"^(rx|tx)$"),
    "pid": re.compile(r"^[1-9][0-9]{0,6}$"),
    "ip": re.compile(r"^(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}$"),
    "port": re.compile(r"^[1-9][0-9]{0,4}$"),
    "path": re.compile(r"^/[A-Za-z0-9._~/-]{0,200}$"),
    "fqdn": re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$"),
    "pod_uid": re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
    "scope": re.compile(r"^(tmp|tmp-podlogs)$"),
}

_PRELUDE = r"""
export CONTAINER_RUNTIME_ENDPOINT=unix:///run/containerd/containerd.sock   # crictl이 런타임을 찾아 헤매지 않게(C-1c)
need() { command -v "$1" >/dev/null 2>&1 || { echo "도구 없음: $1"; exit 127; }; }
podof() { u=$(grep -o 'pod[0-9a-f_-]\{36\}' "/proc/$1/cgroup" 2>/dev/null | head -n 1 | sed 's/^pod//; s/_/-/g'); echo "${u:--}"; }
"""

WRAPPER = r"""
o=$(mktemp); trap 'rm -f "$o" "$o.json" "$o.err"' EXIT
if [ "$AAE_NSENTER" = 1 ]; then nsenter -t 1 -m -u -i -n -p -- /bin/sh -c "$AAE_SCRIPT" aae-exec "$@" >"$o" 2>&1
else /bin/sh -c "$AAE_SCRIPT" aae-exec "$@" >"$o" 2>&1; fi
rc=$?
cat "$o"
t=${AAE_TOKEN:-/var/run/secrets/kubernetes.io/serviceaccount/token}
up=""
if [ -r "$t" ] && [ -n "$AAE_API" ]; then
  printf '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"%s-out","labels":{"aae.io/node-exec":"true"}},"data":{"rc":"%s"},"binaryData":{"out":"%s"}}' \
    "$POD_NAME" "$rc" "$(tail -c 65536 "$o" | base64 | tr -d '\n')" > "$o.json"
  wget -q -T 10 -O /dev/null --no-check-certificate --header "Authorization: Bearer $(cat "$t")" --header "Content-Type: application/json" \
    --post-file "$o.json" "$AAE_API/api/v1/namespaces/$AAE_NS/configmaps" >"$o.err" 2>&1 \
    || up="(출력 업로드 실패: $(head -c 300 "$o.err" | tr '\n' ' '))"
fi
[ -z "$up" ] || echo "$up"
{ if [ -n "$up" ]; then echo "$up"; tail -c 3200 "$o"; else tail -c 3500 "$o"; fi > "${AAE_TERMINATION:-/dev/termination-log}"; } 2>/dev/null
exit $rc
"""

_DIAG_IO_PROC = r"""
snap() { for p in /proc/[0-9]*; do [ -r "$p/io" ] || continue
  awk -v pid="${p#/proc/}" '/^read_bytes|^write_bytes/{s+=$2} END{print pid, s}' "$p/io" 2>/dev/null; done; }
a=$(snap); sleep 5; b=$(snap)
echo "# top-io (5초간 읽기+쓰기 바이트, PID 바이트 COMM POD)"
printf '%s\n--\n%s\n' "$a" "$b" | awk '$0=="--"{m=1;next} !m{x[$1]=$2;next} {d=$2-x[$1]; if(d>0) print $1, d}' \
  | sort -k2 -rn | head -n 10 | while read -r pid bytes; do echo "$pid $bytes $(cat /proc/$pid/comm 2>/dev/null) $(podof "$pid")"; done
"""


@dataclass(frozen=True)
class Command:
    kind: str
    script: str
    params: tuple = ()
    optional: tuple = ()
    timeout: int = 120
    nsenter: bool = True
    cluster_dns: bool = False

    def names(self) -> tuple:
        return self.params + self.optional


COMMANDS: dict[str, Command] = {
    "inventory": Command(READ, r"""
echo "# 도구"
for t in nvidia-smi nvidia-bug-report.sh dcgmproftester12 dcgmproftester11 dcgmproftester lspci pidstat iostat iotop lsof \
         smartctl tcpdump ethtool crictl ctr journalctl ionice py-spy kubeadm kubectl openssl nc curl logrotate lvs ping ss; do
  printf '%s: %s\n' "$t" "$(command -v "$t" || echo 없음)"; done
echo "# 런타임"; containerd --version 2>&1 | head -n 1; (command -v crictl >/dev/null && crictl --version 2>&1 && crictl info >/dev/null 2>&1 && echo "crictl → containerd 연결됨") || true
echo "# 루트 파일시스템"; findmnt -n -o SOURCE,FSTYPE,SIZE /; df -h /
echo "# LVM"; (command -v vgs >/dev/null && vgs 2>&1) || echo "LVM 도구 없음"
echo "# 본딩"; ls /proc/net/bonding 2>/dev/null || echo "본딩 없음"
echo "# NIC"; ip -br link
echo "# 블록 장치 스케줄러"; for f in /sys/block/*/queue/scheduler; do echo "$f: $(cat "$f")"; done
echo "# 스왑"; swapon --show; echo "(swapon 끝)"
echo "# kubelet 설정"; grep -E 'serverTLSBootstrap|rotateCertificates|maxPods|cgroupDriver' /var/lib/kubelet/config.yaml 2>&1
echo "# cgroup"; stat -fc %T /sys/fs/cgroup
echo "# kubelet 인증·인가(10250 보안)"; grep -A4 -E '^(authentication|authorization):' /var/lib/kubelet/config.yaml 2>&1
"""),
    "gpu-smi": Command(READ, r"""need nvidia-smi; nvidia-smi"""),
    "gpu-query": Command(READ, r"""need nvidia-smi; nvidia-smi -q -i "$1" -d "$2" """, params=("gpu", "display")),
    "gpu-bug-report": Command(READ, r"""
need nvidia-bug-report.sh; mkdir -p /var/tmp/aae
f=/var/tmp/aae/nvidia-bug-report-$(date -u +%Y%m%dT%H%M%SZ).log
nvidia-bug-report.sh --output-file "$f" >/dev/null 2>&1; rc=$?
ls -l "$f".gz 2>/dev/null || ls -l "$f"
(zcat "$f".gz 2>/dev/null || cat "$f") | tail -n 50
exit $rc
""", timeout=300),
    "gpu-proftest": Command(HIGH, r"""
t=$(command -v dcgmproftester12 || command -v dcgmproftester11 || command -v dcgmproftester) || { echo "도구 없음: dcgmproftester"; exit 127; }
timeout 150 "$t" -i "$1" -t 1004 -d 60 --no-dcgm-validation 2>&1 | tail -n 40
""", params=("gpu",), timeout=180),
    "pci-link": Command(READ, r"""need lspci; lspci -vvv -d 10de: | grep -E '^[0-9a-f]|LnkCap:|LnkSta:'"""),
    "dmesg-grep": Command(READ, r"""
case "$1" in pcie) p='PCIe Bus Error|AER';; panic-oom) p='Kernel panic|Out of memory|oom-kill|hung_task|soft lockup';; nvrm) p='NVRM';; esac
echo "(일치 $(dmesg -T | grep -cE "$p")줄, 마지막 200줄)"; dmesg -T | grep -E "$p" | tail -n 200
""", params=("pattern",)),
    "mem-status": Command(READ, r"""free -h; echo; vmstat 1 5"""),
    "swap-status": Command(READ, r"""
swapon --show; echo "(swapon 끝)"; cat /proc/swaps
grep -iE 'failSwapOn|swap' /var/lib/kubelet/config.yaml 2>/dev/null || echo "kubelet 설정에 swap 항목 없음"
"""),
    "top-mem": Command(READ, r"""
ps aux --sort=-%mem | head -n 11
echo "# PID → Pod UID"; ps -eo pid --sort=-%mem --no-headers | head -n 10 | while read -r p; do echo "$p $(podof "$p")"; done
"""),
    "top-cpu": Command(READ, r"""
if command -v pidstat >/dev/null 2>&1; then pidstat -u 1 5 | tail -n 25; else top -b -n 1 | head -n 30; fi
echo "# PID → Pod UID"; ps -eo pid --sort=-%cpu --no-headers | head -n 10 | while read -r p; do echo "$p $(podof "$p")"; done
"""),
    "ctx-switch": Command(READ, r"""
if command -v pidstat >/dev/null 2>&1; then pidstat -w 1 5 | tail -n 40; else echo "pidstat 없음 → vmstat cs 열"; vmstat 1 5; fi
"""),
    "cfs-throttle": Command(READ, r"""
echo "# throttled_usec nr_throttled nr_periods POD (상위 10)"
find /sys/fs/cgroup -name cpu.stat -path '*kubepods*' 2>/dev/null | grep -E 'pod[0-9a-f_-]{36}(\.slice)?/cpu.stat$' | while read -r f; do
  u=$(echo "$f" | grep -oE 'pod[0-9a-f_-]{36}' | head -n 1 | sed 's/^pod//; s/_/-/g')
  [ -n "$1" ] && [ "$u" != "$1" ] && continue
  awk -v u="$u" '/^throttled_usec|^throttled_time/{t=$2} /^nr_throttled/{n=$2} /^nr_periods/{p=$2} END{print t+0, n+0, p+0, u}' "$f"
done | sort -rn | head -n 10
""", optional=("pod_uid",)),
    "pod-usage": Command(READ, r"""
snap() { find /sys/fs/cgroup -name cpu.stat -path '*kubepods*' 2>/dev/null | grep -E 'pod[0-9a-f_-]{36}(\.slice)?/cpu.stat$' | while read -r f; do
  d=${f%/cpu.stat}; u=$(echo "$d" | grep -oE 'pod[0-9a-f_-]{36}' | head -n 1 | sed 's/^pod//; s/_/-/g')
  echo "$u $(awk '/^usage_usec/{print $2}' "$f") $(cat "$d/memory.current" 2>/dev/null || echo 0)"; done; }
a=$(snap); sleep 5; b=$(snap)
echo "# POD cpu_millicores memory_mib"
printf '%s\n--\n%s\n' "$a" "$b" | awk '$0=="--"{m=1;next} NF<3{next} !m{x[$1]=$2;next} {printf "%s %d %d\n", $1, ($2-x[$1])/5000, $3/1048576}' | sort -k2 -rn
"""),
    "io-stat": Command(READ, r"""
if command -v iostat >/dev/null 2>&1; then iostat -xz 1 5; exit 0; fi
echo "iostat 없음 → /proc/diskstats 5초 차 (장치 util% await_ms)"
a=$(cat /proc/diskstats); sleep 5; b=$(cat /proc/diskstats)
printf '%s\n--\n%s\n' "$a" "$b" | awk '$0=="--"{m=1;next}
  !m{io[$3]=$4+$8; tm[$3]=$7+$11; tk[$3]=$13; next}
  {dio=$4+$8-io[$3]; if (dio<=0 && $13==tk[$3]) next; printf "%s %.1f %.1f\n", $3, ($13-tk[$3])/50, (dio>0 ? ($7+$11-tm[$3])/dio : 0)}'
"""),
    "io-top": Command(READ, r"""
if command -v iotop >/dev/null 2>&1; then iotop -b -o -n 3 -d 1 | head -n 40; fi
""" + _DIAG_IO_PROC),
    "disk-usage": Command(READ, r"""df -h /; echo; du -xh --max-depth=2 / 2>/dev/null | sort -h | tail -n 30""", timeout=240),
    "disk-growth": Command(READ, r"""
echo "# 최근 1일 수정 파일 크기 합(MiB) 디렉토리"
find /var /opt /home /tmp -xdev -type f -mtime -1 -printf '%s %h\n' 2>/dev/null \
  | awk '{s[$2]+=$1} END{for (d in s) printf "%d %s\n", s[d]/1048576, d}' | sort -rn | head -n 20
""", timeout=240),
    "inode-dirs": Command(READ, r"""
df -i /; echo "# 항목 수 디렉토리(상위 20)"
find /var/log /tmp -xdev -printf '%h\n' 2>/dev/null | sort | uniq -c | sort -rn | head -n 20
"""),
    "open-files": Command(READ, r"""
if command -v lsof >/dev/null 2>&1; then echo "# 열린 수 COMMAND PID (/var 아래)"
  timeout 100 lsof +D /var 2>/dev/null | awk 'NR>1{c[$1" "$2]++} END{for (k in c) print c[k], k}' | sort -rn | head -n 10
else echo "lsof 없음 → /proc/*/fd 개수"; for p in /proc/[0-9]*; do echo "$(ls "$p/fd" 2>/dev/null | wc -l) ${p#/proc/} $(cat "$p/comm" 2>/dev/null)"; done | sort -rn | head -n 10; fi
"""),
    "smart": Command(READ, r"""need smartctl; smartctl -a "/dev/$1" """, params=("device",)),
    "emptydir-usage": Command(READ, r"""
echo "# KiB 경로(Pod UID 포함, 상위 10)"
du -s /var/lib/kubelet/pods/*/volumes/kubernetes.io~empty-dir/* 2>/dev/null | sort -rn | head -n 10
"""),
    "volume-df": Command(READ, r"""
found=0; for d in /var/lib/kubelet/pods/"$1"/volumes/*/*; do [ -d "$d" ] || continue; found=1
  echo "$(df -h "$d" | tail -n 1)  $d"; done
[ "$found" = 1 ] || { echo "Pod 볼륨 없음: $1"; exit 3; }
""", params=("pod_uid",)),
    "bond-status": Command(READ, r"""
if ls /proc/net/bonding/* >/dev/null 2>&1; then cat /proc/net/bonding/*; else echo "본딩 없음"; fi; echo; ip -br link
"""),
    "net-top": Command(READ, r"""
echo "# 연결 수 상대주소 (상위 20)"; ss -tnH state established | awk '{print $4}' | sed 's/:[0-9]*$//' | sort | uniq -c | sort -rn | head -n 20
echo "# 프로세스별 연결 (상위 20)"; ss -tnpH state established | grep -oE 'users:\(\("[^"]*",pid=[0-9]+' | sort | uniq -c | sort -rn | head -n 20
echo "# 인터페이스 Mbps(5초 평균) rx tx"
a=$(cat /proc/net/dev); sleep 5; b=$(cat /proc/net/dev)
printf '%s\n--\n%s\n' "$a" "$b" | tr ':' ' ' | awk '$0=="--"{m=1;next} NF<17{next} !m{r[$1]=$2;t[$1]=$10;next} {printf "%s %.1f %.1f\n", $1, ($2-r[$1])*8/5e6, ($10-t[$1])*8/5e6}'
if [ -n "$1" ] && command -v tcpdump >/dev/null 2>&1; then echo "# tcpdump 100패킷 ($1)"; timeout 15 tcpdump -nn -c 100 -i "$1" 2>&1 | tail -n 100; fi
""", optional=("nic",)),
    "route-fw": Command(READ, r"""ip route; echo; iptables -L -n -v 2>&1 | head -n 100"""),
    "net-quality": Command(READ, r"""ping -c 20 -i 0.2 -W 1 "$1" | tail -n 3""", params=("ip",)),
    "kubelet-status": Command(READ, r"""
systemctl status kubelet --no-pager -l | head -n 30; echo; journalctl -u kubelet -n 100 --no-pager
echo; ls -l /run/containerd/containerd.sock; echo "containerd: $(systemctl is-active containerd)"
"""),
    "kubelet-cpu": Command(READ, r"""
echo "loadavg: $(cat /proc/loadavg)  cpus: $(nproc)"
if p=$(pidof kubelet); then top -b -n 1 -p "$p" | tail -n 2; else echo "kubelet 프로세스 없음"; fi
f=/sys/fs/cgroup/system.slice/kubelet.service/cpu.stat
if [ -f "$f" ]; then echo "# kubelet cgroup"; cat "$f"; fi
"""),
    "crictl-health": Command(READ, r"""
need crictl
for c in pods info; do s=$(date +%s%N); crictl "$c" >/dev/null 2>&1; rc=$?; e=$(date +%s%N); echo "crictl $c: rc=$rc $(( (e - s) / 1000000 ))ms"; done
echo "pod sandbox 수: $(crictl pods -q | wc -l), 컨테이너 수: $(crictl ps -a -q | wc -l)"
"""),
    "kubelet-cert": Command(READ, r"""
need openssl
for f in /var/lib/kubelet/pki/kubelet-client-current.pem /var/lib/kubelet/pki/kubelet-server-current.pem /var/lib/kubelet/pki/kubelet.crt; do
  [ -e "$f" ] && echo "$f $(openssl x509 -enddate -noout -in "$f")"; done
grep -E 'serverTLSBootstrap|rotateCertificates' /var/lib/kubelet/config.yaml || echo "serverTLSBootstrap 지정 없음"
"""),
    "probe-check": Command(READ, r"""wget -T 3 -S -O - "http://$1:$2$3" 2>&1 | head -n 40""",
                           params=("ip", "port", "path"), nsenter=False),
    "dns-check": Command(READ, r"""nslookup "$1" """, params=("fqdn",), nsenter=False, cluster_dns=True),
    "py-spy": Command(READ, r"""need py-spy; py-spy dump --pid "$1" """, params=("pid",)),
    "journal-vacuum": Command(MEDIUM, r"""journalctl --disk-usage; journalctl --vacuum-time=1d; journalctl --disk-usage"""),
    "image-prune": Command(MEDIUM, r"""
need crictl; echo "전: $(df -h /var/lib/containerd | tail -n 1)"; crictl rmi --prune; echo "후: $(df -h /var/lib/containerd | tail -n 1)"
"""),
    "orphan-podlogs": Command(MEDIUM, r"""
need crictl; live=$(crictl pods -o json | grep -oE '"uid": *"[0-9a-f-]{36}"' | grep -oE '[0-9a-f-]{36}')
[ -n "$live" ] || { echo "실행 중 Pod 목록을 읽지 못함 — 지우지 않는다"; exit 1; }
echo "전: $(du -sh /var/log/pods | cut -f1)"; n=0
for d in /var/log/pods/*_*_*; do [ -d "$d" ] || continue; u=${d##*_}
  echo "$u" | grep -qE '^[0-9a-f-]{36}$' || continue
  echo "$live" | grep -qx "$u" && continue
  echo "삭제 $(du -sh "$d" | cut -f1) $d"; rm -rf -- "$d"; n=$((n + 1)); done
echo "후: $(du -sh /var/log/pods | cut -f1), 정리 ${n}개"; [ "$n" -gt 0 ] || exit 3
"""),
    "tmp-clean": Command(MEDIUM, r"""
echo "전: $(df -i / | tail -n 1)"
n=$(find /tmp /var/tmp -xdev -type f -atime +7 -size -1M -print -delete 2>/dev/null | wc -l)
if [ "$1" = tmp-podlogs ]; then m=$(find /var/log/pods -xdev -type f \( -name '*.log.*' -o -name '*.gz' \) -atime +7 -size -1M -print -delete 2>/dev/null | wc -l); n=$((n + m)); fi
echo "후: $(df -i / | tail -n 1), 정리 ${n}개(7일 미접근·1MiB 미만)"; [ "$n" -gt 0 ] || exit 3
""", params=("scope",)),
    "drop-caches": Command(MEDIUM, r"""free -h; sync; echo 3 > /proc/sys/vm/drop_caches; echo "# 후"; free -h"""),
    "exited-rm": Command(MEDIUM, r"""
need crictl; ids=$(crictl ps -a -q --state Exited); n=$(echo "$ids" | grep -c .)
[ "$n" -gt 0 ] || { echo "Exited 컨테이너 없음"; exit 3; }
crictl rm $ids; echo "정리 ${n}개, 남은 Exited $(crictl ps -a -q --state Exited | grep -c .)"
"""),
    "ionice": Command(MEDIUM, r"""
c=$(cat "/proc/$1/comm" 2>/dev/null) || { echo "프로세스 없음: $1"; exit 3; }
case "$c" in kubelet|containerd*|systemd*|etcd|kube-apiserver|sshd) echo "보호 프로세스: $c"; exit 3;; esac
echo "전: $c $(ionice -p "$1")"; ionice -c 3 -p "$1"; echo "후: $c $(ionice -p "$1")"
""", params=("pid",)),
    "io-scheduler": Command(MEDIUM, r"""
f=/sys/block/$1/queue/scheduler; [ -f "$f" ] || { echo "장치 없음: $1"; exit 3; }
echo "전: $(cat "$f")"
case "$(cat "$f")" in *"[none]"*|*"[mq-deadline]"*) echo "이미 none·mq-deadline"; exit 3;; esac
echo none > "$f"; echo "후: $(cat "$f")"
""", params=("nvme",)),
    "kubelet-restart": Command(HIGH, r"""
echo "전: $(systemctl is-active kubelet)"; systemctl restart kubelet
i=0; while [ $i -lt 30 ]; do [ "$(systemctl is-active kubelet)" = active ] && break; sleep 2; i=$((i + 1)); done
echo "후: $(systemctl is-active kubelet)"; [ "$(systemctl is-active kubelet)" = active ]
"""),
    "containerd-restart": Command(HIGH, r"""
echo "전: $(systemctl is-active containerd)"; systemctl restart containerd
i=0; while [ $i -lt 30 ]; do [ "$(systemctl is-active containerd)" = active ] && break; sleep 2; i=$((i + 1)); done
echo "후: $(systemctl is-active containerd)"; crictl info >/dev/null 2>&1 && echo "crictl info 응답"
[ "$(systemctl is-active containerd)" = active ]
"""),
    "nic-retry": Command(HIGH, r"""
grep -qs "Slave Interface: $1\$" /proc/net/bonding/* || { echo "본딩 slave 아님: $1"; exit 3; }
echo "전: $(ip -br link show "$1")"; ip link set "$1" down; sleep 2; ip link set "$1" up; sleep 5; echo "후: $(ip -br link show "$1")"
"""),
    "nic-ring": Command(HIGH, r"""
need ethtool; D=$(echo "$2" | tr a-z A-Z)
max=$(ethtool -g "$1" | awk -v d="$D:" '/maximums/{m=1} /Current/{m=0} m && $1==d {print $2; exit}')
cur=$(ethtool -g "$1" | awk -v d="$D:" '/Current/{m=1} m && $1==d {print $2; exit}')
echo "전: $D $cur / 최대 $max"; [ -n "$max" ] || { echo "링 버퍼 정보 없음"; exit 3; }
if [ "$cur" = "$max" ] && [ "$2" = rx ]; then echo "이미 최대"; exit 3; fi
[ "$cur" = "$max" ] || ethtool -G "$1" "$2" "$max"
[ "$2" = tx ] && ip link set "$1" txqueuelen 10000
echo "후: $D $(ethtool -g "$1" | awk -v d="$D:" '/Current/{m=1} m && $1==d {print $2; exit}') $(ip link show "$1" | grep -oE 'qlen [0-9]+')"
""", params=("nic", "direction")),
    "logrotate-daily": Command(HIGH, r"""
need logrotate; f=/etc/logrotate.conf; b=$f.aae-$(date -u +%Y%m%dT%H%M%SZ); cp -p "$f" "$b"; echo "백업 $b"
sed -i -E 's/^(weekly|monthly)$/daily/; s/^#[[:space:]]*compress$/compress/' "$f"; grep -q '^compress' "$f" || echo compress >> "$f"
diff "$b" "$f"; if cmp -s "$b" "$f"; then rm -f -- "$b"; echo "이미 daily·compress"; exit 3; fi
logrotate -d "$f" >/dev/null 2>&1 && echo "logrotate -d 통과" || { cp -p "$b" "$f"; echo "검사 실패 → 복원"; exit 1; }
"""),
    "tmp-clean-cron": Command(HIGH, r"""
f=/etc/cron.daily/aae-tmp-clean; [ -e "$f" ] && { echo "이미 있음: $f"; cat "$f"; exit 3; }
printf '#!/bin/sh\n# AAE 정의문서 #23 — 7일 미접근·1MiB 미만 임시 파일 정리\nfind /tmp /var/tmp -xdev -type f -atime +7 -size -1M -delete\n' > "$f"
chmod 755 "$f"; cat "$f"; run-parts --test /etc/cron.daily | grep aae-tmp-clean
"""),
    "max-pods": Command(HIGH, r"""
f=/var/lib/kubelet/config.yaml; cur=$(awk '/^maxPods:/{print $2}' "$f"); cur=${cur:-110}; new=$(( (cur * 3 + 1) / 2 ))
b=$f.aae-$(date -u +%Y%m%dT%H%M%SZ); cp -p "$f" "$b"; echo "백업 $b, maxPods $cur → $new"
if grep -q '^maxPods:' "$f"; then sed -i "s/^maxPods:.*/maxPods: $new/" "$f"; else echo "maxPods: $new" >> "$f"; fi
systemctl restart kubelet; sleep 10
if [ "$(systemctl is-active kubelet)" != active ]; then cp -p "$b" "$f"; systemctl restart kubelet; echo "kubelet 기동 실패 → 복원"; exit 1; fi
echo "kubelet: active"
"""),
}


def build(command_id: str, params: dict | None) -> tuple[Command, list[str]]:
    cmd = COMMANDS.get(command_id)
    if cmd is None:
        raise ValueError(f"허용 목록에 없는 노드 명령: {command_id}")
    params = params or {}
    if not isinstance(params, dict):
        raise ValueError("params must be an object")
    unknown = set(params) - set(cmd.names())
    if unknown:
        raise ValueError(f"{command_id}: 모르는 파라미터 {sorted(unknown)}")
    args = []
    for name in cmd.names():
        value = params.get(name)
        if value in (None, "") and name in cmd.optional:
            args.append("")
            continue
        if not isinstance(value, str) or not PARAM_RE[name].match(value):
            raise ValueError(f"{command_id}: 파라미터 {name} 형식이 맞지 않음")
        args.append(value)
    return cmd, args


def valid_node(name) -> bool:
    return isinstance(name, str) and bool(_NODE_RE.match(name))


def script(cmd: Command) -> str:
    return _PRELUDE + cmd.script
