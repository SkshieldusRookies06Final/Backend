# G36-T-002 인수 시험
# 기준: Document docs/stories/G-36.md 인수조건 test_ml_bad_or_missing_row_is_skipped
# 전제: ML 서비스가 떠 있다. ML_SERVICE_URL로 주소를 바꿀 수 있다

import os

import requests

ML_SERVICE_URL = os.environ.get("ML_SERVICE_URL", "http://ml-service:8000")
TIMEOUT_SECONDS = 3  # ml_predict_timeout_seconds

NORMAL_ALERT = {
    "detection_id": "a" * 64,
    "rule_id": "R-006",
    "engine": "simple",
    "source_type": "aws_waf",
    "http_method": "GET",
    "url_path": "/rest/products/search",
    "url_query": "q=apple",
}


def predict(**body):
    return requests.post(f"{ML_SERVICE_URL}/predict", timeout=TIMEOUT_SECONDS, **body)


def test_ml_bad_or_missing_row_is_skipped():
    """깨진 요청과 계산 대상이 아닌 요청은 4xx로 넘기고, 정상 요청에는 확률을 돌려준다."""
    broken = predict(data=b"{not-valid-json", headers={"Content-Type": "application/json"})
    not_target = predict(json={**NORMAL_ALERT, "engine": "threshold"})
    normal = predict(json=NORMAL_ALERT)

    assert broken.status_code in (400, 422), broken.text
    assert not_target.status_code in (400, 422), not_target.text

    assert normal.status_code == 200, normal.text
    body = normal.json()
    assert set(body) == {"probability"}
    assert type(body["probability"]) in (int, float)
    assert 0 <= body["probability"] <= 1

    # 서비스가 계속 돈다
    health = requests.get(f"{ML_SERVICE_URL}/health", timeout=TIMEOUT_SECONDS)
    assert health.status_code == 200
