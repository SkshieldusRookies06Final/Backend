import json

from load_support import (
    POST_NORMALIZE_DLQ,
    PRE_NORMALIZE_DLQ,
    count_dlq_messages,
    delete_documents,
    find_documents,
    make_event,
    send,
    wait_for_dlq_message,
    wait_until_loaded,
)

# 잘못된 이벤트는 정규화 후 DLQ에만 1건 남고, 함께 보낸 정상 이벤트는 저장되는지 확인
def check_rejected(rejected):
    normal = make_event("2026-12-03T14:30:00Z") # 정규화된 이벤트 제작

    try:
        send(rejected)
        send(normal)
        key, message = wait_for_dlq_message(rejected)
        wait_until_loaded(normal)
        documents = find_documents(rejected)
    finally:
        # 시험이 실패해도 저장된 문서를 삭제
        delete_documents(rejected)
        delete_documents(normal)

    # 문서 0건, 정규화 후 DLQ 1건, 정규화 전 DLQ 0건
    assert documents == []
    assert count_dlq_messages(POST_NORMALIZE_DLQ, rejected) == 1
    assert count_dlq_messages(PRE_NORMALIZE_DLQ, rejected) == 0

    assert key == b"cloudtrail"    # 메시지 키는 로그 소스
    assert set(message) == {"stage", "reason", "original"}
    assert message["stage"] == "index"
    assert message["reason"] == "INDEX_REJECTED"
    # original은 문자열이므로 JSON으로 읽어 보낸 이벤트와 비교
    assert json.loads(message["original"]) == rejected

# 색인 틀에 없는 필드가 있는 이벤트
def test_load_unknown_field_is_rejected():
    event = make_event("2026-12-03T14:30:00Z")
    event["unknown_field"] = "test"
    check_rejected(event)

# IP 주소 필드에 글자가 들어 있는 이벤트
def test_load_wrong_type_is_rejected():
    event = make_event("2026-12-03T14:30:00Z")
    event["dst_ip"] = "not-an-ip"
    check_rejected(event)
