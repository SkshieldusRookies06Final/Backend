# loss_support.py의 단위 테스트
import json

from loss_support import (
    POST_NORMALIZE_DLQ,
    compute_event_id,
    get_dlq_event_id,
    make_samples,
)

# 정규화 후 DLQ 메시지를 만들어 바이트로 반환
def make_post_dlq_message(stage, reason, raw):
    # 정규화 이벤트 중 event_id 계산에 필요한 필드만 넣음
    event = {
        "source_type": "cloudtrail",
        "raw": raw.decode("utf-8"),
    }
    message = {
        "stage": stage,
        "reason": reason,
        "original": json.dumps(event),
    }
    return json.dumps(message).encode("utf-8")

# 적재 실패 메시지로 계산한 event_id가 처음 원본의 것과 같은지 확인
def test_index_rejected_message_returns_event_id():
    raw = make_samples(1, broken_count=0)[0]    # sample 1개
    # stage: index -> 적재 과정
    value = make_post_dlq_message("index", "INDEX_REJECTED", raw)

    event_id = get_dlq_event_id(POST_NORMALIZE_DLQ, value)
    assert event_id == compute_event_id("cloudtrail", raw)

# 탐지 실패 메시지는 적재 결과가 아니므로 None을 반환하는지 확인
def test_rule_error_message_returns_none():
    raw = make_samples(1, broken_count=0)[0]
    # stage: detect -> 탐지 과정
    value = make_post_dlq_message("detect", "RULE_ERROR", raw)
    # 이유가 INDEX_REJECTED가 아니면 해당 event_id를 반환하지 않음
    event_id = get_dlq_event_id(POST_NORMALIZE_DLQ, value)
    assert event_id is None

# original이 JSON이 아니면 None을 반환하는지 확인
def test_unreadable_message_returns_none():
    message = {
        "stage": "index",
        "reason": "INDEX_REJECTED",
        "original": "{broken",
    }
    value = json.dumps(message).encode("utf-8")
    event_id = get_dlq_event_id(POST_NORMALIZE_DLQ, value)
    assert event_id is None
