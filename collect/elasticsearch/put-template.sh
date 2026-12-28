#!/bin/sh
# 이벤트 색인 틀을 Elasticsearch에 올림. 여러 번 돌려도 결과가 같음

# 로컬
# sh put-template.sh

# 클라우드
# ES_URL=http://주소:9200 sh put-template.sh

set -eu    # 하나라도 실패하면 멈춤

ES_URL=${ES_URL:-http://localhost:9200}    # 주소를 안 주면 로컬 주소
cd "$(dirname "$0")"    # 틀 파일이 있는 폴더로 이동

# Elasticsearch가 켜질 때까지 2초마다 최대 30번 다시 시도
curl -sf -o /dev/null --retry 30 --retry-delay 2 --retry-all-errors "$ES_URL"

# events라는 이름으로 틀을 올림. 같은 이름이 있으면 덮어씀
curl -sS --fail-with-body -X PUT "$ES_URL/_index_template/events" \
    -H "Content-Type: application/json" \
    --data-binary @events-template.json