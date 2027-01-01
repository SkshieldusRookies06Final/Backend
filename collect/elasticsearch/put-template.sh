#!/bin/sh
# 이벤트 색인 틀을 Elasticsearch에 올림. 여러 번 돌려도 결과가 같음

# 로컬
# sh put-template.sh

# 클라우드
# ES_URL=http://주소:9200 sh put-template.sh

set -eu    # 하나라도 실패하면 멈춤

ES_URL=${ES_URL:-http://localhost:9200}    # 주소를 안 주면 로컬 주소
cd "$(dirname "$0")"    # 틀 파일이 있는 폴더로 이동

# Elasticsearch가 요청을 받을 수 있을 때까지 2초마다 최대 30번 확인
count=0
until curl -sf -m 5 -o /dev/null \
    "$ES_URL/_cluster/health"; do
    count=$((count + 1))
    if [ "$count" -ge 30 ]; then
        echo "Elasticsearch에 연결하지 못함: $ES_URL" >&2
        exit 1
    fi
    sleep 2
done

# 응답 본문 다음 줄에 HTTP 상태 코드를 붙여 받음
response=$(curl -sS -w '\n%{http_code}' \
    -X PUT "$ES_URL/_index_template/events" \
    -H "Content-Type: application/json" \
    --data-binary @events-template.json)
echo "$response"

# 마지막 줄의 상태 코드가 200이 아니면 실패로 끝냄
[ "$(echo "$response" | tail -n 1)" = "200" ]