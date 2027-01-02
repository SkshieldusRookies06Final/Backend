#!/bin/sh
# 컨테이너를 내리고 올리는 알림 시험을 돌린다(G07a-T-003). 저장소 맨 위에서:
#   sh tests/acceptance/alert/run_with_host.sh -k test_detect_db_outage_reprocesses_batch
# 인자는 그대로 pytest에 간다. 먼저 컴포즈를 올려 둔다(docker compose -f infra/docker-compose.yml --env-file .env up -d).
#
# 시험 컨테이너는 다른 컨테이너를 멈추지 못한다. 그래서 시험이 /control에 부탁 파일(request.<id> — "<id> stop|start <서비스>")을
# 쓰면 이 스크립트가 docker compose stop · start를 부르고 답 파일(answer.<id> — 종료 코드)을 쓴다.
# G-02가 로그를 호스트에서 보는 것(G-02 결정 20)과 같은 방식이다.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
# Windows(Git Bash)에서는 docker에 C:/… 꼴의 경로를 준다
root=$(cd "$here/../../.." && (pwd -W 2>/dev/null || pwd))
control="$here/.control"
rm -rf "$control"
mkdir -p "$control"

# COMPOSE_FILE을 주면 그 파일들을 쓴다(예: 포트를 바꾸는 덧붙임 파일을 겹칠 때)
compose() {
  if [ -n "${COMPOSE_FILE:-}" ]; then
    docker compose --env-file "$root/.env" "$@"
  else
    docker compose -f "$root/infra/docker-compose.yml" --env-file "$root/.env" "$@"
  fi
}

# -v · -e의 값을 Git Bash가 바꾸지 않게 한다
mount=$(cd "$control" && (pwd -W 2>/dev/null || pwd))
MSYS_NO_PATHCONV=1 compose --profile test run --rm -v "$mount:/control" -e HOST_CONTROL=/control test pytest "$@" &
runner=$!

answer() {
  for req in "$control"/request.*; do
    [ -e "$req" ] || continue
    read -r id verb service < "$req"
    rm -f "$req"
    case "$verb" in
      stop|start)
        echo "[host] docker compose $verb $service" >&2
        if compose "$verb" "$service" >&2; then code=0; else code=$?; fi ;;
      *) code=2 ;;
    esac
    echo "$code" > "$control/.answer.$id"
    mv "$control/.answer.$id" "$control/answer.$id"
  done
}

while kill -0 "$runner" 2>/dev/null; do
  answer
  sleep 0.2
done
wait "$runner"
