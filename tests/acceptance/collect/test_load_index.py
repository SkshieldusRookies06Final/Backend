import os
import subprocess

from pathlib import Path
from uuid import uuid4

import requests

# Elasticsearch 주소, 환경 변수 ES_URL이 없으면 로컬 주소를 사용
ES_URL = os.environ.get("ES_URL", "http://127.0.0.1:9200")
BACKEND_REPO = Path(__file__).resolve().parents[3]
PUT_TEMPLATE = BACKEND_REPO / "collect/elasticsearch/put-template.sh"

# G-05 명세의 색인 타입 표. keyword는 필드가 많아 이름을 모아둔 리스트를 따로 작성
KEYWORD_FIELDS = [
    "event_id", "source_type", "host", "action", "event_name",
    "user", "user_type", "cloud_account", "cloud_region", "src_country",
    "http_method", "url_path", "user_agent", "rule_labels",
    "asset_name", "asset_criticality", "src_ip",
]

EXPECTED_FIELDS = {
    **{field: {"type": "keyword"} for field in KEYWORD_FIELDS},
    "@timestamp": {"type": "date"},
    "ingested_at": {"type": "date"},
    "dst_ip": {"type": "ip"},
    "dst_port": {"type": "integer_range"},
    "event_count": {"type": "integer"},
    "message": {"type": "text"},
    "url_query": {"type": "text"},
    "http_headers": {"type": "text"},
    # index: False -> 저장만 하고 검색하지 않음
    "raw": {"type": "text", "index": False},
}

# 색인 틀을 올린 뒤 만든 색인의 필드, 타입, 설정이 명세와 같은지 확인
def test_load_mapping_matches_spec():
    # put-template.sh로 색인 틀을 올림
    subprocess.run(
        ["sh", PUT_TEMPLATE.as_posix()],
        env={**os.environ, "ES_URL": ES_URL}, check=True,
    )

    # events-로 시작하는 새 색인을 만들면 틀이 적용됨
    index = f"events-test-{uuid4().hex}"
    requests.put(f"{ES_URL}/{index}", timeout=10).raise_for_status()

    try:
        # 위에서 정의한 색인의 정보 조회
        response = requests.get(f"{ES_URL}/{index}", timeout=10)
        response.raise_for_status()
        created = response.json()[index]     # 색인 이름(index)으로 그 색인의 필드 타입과 설정을 꺼냄
    finally:
        requests.delete(f"{ES_URL}/{index}", timeout=10)    # 시험용 색인은 시험 이후 삭제

    # 만들어진 색인이 명세의 색인 타입 표와 같은지 확인
    assert created["mappings"]["properties"] == EXPECTED_FIELDS
    assert created["mappings"]["dynamic"] == "strict"    # 표에 없는 필드는 거부
    assert created["settings"]["index"]["refresh_interval"] == "1s"
