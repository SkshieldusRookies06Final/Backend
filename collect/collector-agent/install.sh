#!/bin/bash
# 수집 에이전트를 EC2에 설치하고 시작함
# sudo bash install.sh <NLB 주소> <인증서 경로>
set -euo pipefail    # 하나라도 실패하면 멈춤

if [ "$#" -ne 2 ] || [ "$(id -u)" -ne 0 ]; then
    echo "sudo bash install.sh <NLB 주소> <인증서 경로>" >&2
    exit 1
fi

NLB_HOST=$1
CA_FILE=$2

# 이 파일이 있는 폴더
SRC_DIR=$(cd "$(dirname "$0")" && pwd)
APP_DIR=/opt/collector-agent
CONF_DIR=/etc/collector-agent
SERVICE=collector-agent

# 1. Python 3.12와 전용 계정
export DEBIAN_FRONTEND=noninteractive    # 입력 창 없이 설치
apt-get update
apt-get install -y software-properties-common
add-apt-repository -y ppa:deadsnakes/ppa
apt-get update
apt-get install -y python3.12 python3.12-venv

if ! id "$SERVICE" >/dev/null 2>&1; then
    useradd --system --shell /sbin/nologin "$SERVICE"
fi

# 2. 에이전트 코드와 라이브러리
mkdir -p "$APP_DIR"
python3.12 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install "$SRC_DIR"

# 3. 설정 파일과 인증서
mkdir -p "$CONF_DIR"
sed "s/__NLB_HOST__/$NLB_HOST/g" \
    "$SRC_DIR/config.cloud.toml" \
    > "$CONF_DIR/config.toml"
install -m 644 "$CA_FILE" "$CONF_DIR/ca.pem"

# 4. 서비스 등록과 시작
install -m 644 "$SRC_DIR/$SERVICE.service" \
    /etc/systemd/system/
systemctl daemon-reload
# 이미 돌고 있으면 새 설정으로 다시 시작함
systemctl restart "$SERVICE"

# 5. 바로 꺼지지 않았는지 확인
sleep 3
if ! systemctl is-active --quiet "$SERVICE"; then
    journalctl -u "$SERVICE" -n 20 --no-pager
    exit 1
fi
echo "수집 에이전트가 돌고 있음"