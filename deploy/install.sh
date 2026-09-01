#!/usr/bin/env bash
# 자원 할당 모듈 systemd 설치 (데이터 노드). sudo bash deploy/install.sh
set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "[1/3] systemd 유닛 설치"
install -m 644 "$DEPLOY_DIR/aae-policy-engine.service" /etc/systemd/system/

echo "[2/3] daemon-reload 및 활성화"
systemctl daemon-reload
systemctl enable --now aae-policy-engine.service

echo "[3/3] 상태 확인"
systemctl --no-pager --lines=0 status aae-policy-engine || true

echo
echo "완료. 헬스체크:"
echo "  curl -s http://127.0.0.1:18082/healthz"
echo "  curl -s http://127.0.0.1:18082/readyz"
