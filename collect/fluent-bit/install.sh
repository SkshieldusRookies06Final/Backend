#!/bin/bash
# Fluent Bit을 관제 대상 EC2에 설치하고 시작한다. 여러 번 돌려도 된다.
# sudo bash install.sh <NLB 주소> <인증서 경로>
set -euo pipefail

if [ "$#" -ne 2 ] || [ "$(id -u)" -ne 0 ]; then
    echo "sudo bash install.sh <NLB 주소> <인증서 경로>" >&2
    exit 1
fi
NLB=$1
SRC=$(cd "$(dirname "$0")" && pwd)
APP=${APP:-/opt/fluent-bit}
LOGS=${LOGS:-/var/log/juice-shop}    # 시험에서만 바꾼다
NAME=zerolog-fluent-bit

[ -d "$LOGS" ] || { echo "[중단] $LOGS가 없다. Juice Shop을 먼저 띄운다" >&2; exit 1; }
openssl x509 -in "$2" -noout || { echo "[중단] 인증서가 아니다: $2" >&2; exit 1; }

mkdir -p "$APP"
install -m 644 "$SRC/fluent-bit.conf" "$SRC/docker-compose.yml" "$APP/"
install -m 644 "$2" "$APP/ca.pem"
echo "KAFKA_BROKERS=$NLB:5140,$NLB:5141,$NLB:5142" > "$APP/.env"
docker compose --project-directory "$APP" up -d --force-recreate

# 연결 오류는 몇 초 뒤에 나온다
sleep "${WAIT:-10}"
LOG=$(docker logs --since 10s "$NAME" 2>&1)
if [ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$NAME")" != "true 0" ] ||
    grep -qE 'certificate verify failed|Connect to .* failed|Failed to resolve|brokers are down' <<< "$LOG"; then
    tail -n 20 <<< "$LOG"
    echo "[실패] 브로커에 붙지 못했다. NLB 주소 · 인증서 · NLB가 이 서버를 허용하는지 본다" >&2
    exit 1
fi
echo "Fluent Bit이 돌고 있음"
