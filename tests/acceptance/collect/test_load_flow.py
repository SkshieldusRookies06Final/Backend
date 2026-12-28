from load_support import (
    delete_documents,
    make_event,
    send,
    wait_until_loaded,
)

# event_id가 같은 이벤트를 두 번 전송하면 문서가 1건인지 확인
def test_load_same_event_twice_is_one_document():
    first = make_event("2026-12-03T14:30:00Z")
    # event_id는 같고 ingested_at(정규화 시각)만 다른 이벤트
    second = {**first, "ingested_at": "2026-12-03T17:00:00Z"}

    try:
        send(first)
        wait_until_loaded(first)
        send(second)
        documents = wait_until_loaded(second)
    finally:
        delete_documents(first)

    # 문서가 1건인지 확인
    assert len(documents) == 1
    # 문서 ID(_id)가 event_id와 같은지 확인
    assert documents[0]["_id"] == first["event_id"]
    # 이벤트 본문(_source)에 event_id가 있는지 확인
    assert documents[0]["_source"]["event_id"] == first["event_id"]

# 한국 날짜가 다른 두 이벤트가 각 날짜의 색인에 저장되는지 확인
def test_load_index_name_follows_event_date():
    # 한국 시각 12월 3일 23:30
    before_midnight = make_event("2026-12-03T14:30:00Z")
    # 한국 시각 12월 4일 00:30
    after_midnight = make_event("2026-12-03T15:30:00Z")

    try:
        send(before_midnight)
        send(after_midnight)
        before = wait_until_loaded(before_midnight)
        after = wait_until_loaded(after_midnight)
    finally:
        delete_documents(before_midnight)
        delete_documents(after_midnight)

    # 저장된 색인 이름(_index)이 한국 날짜와 같은지 확인
    assert before[0]["_index"] == "events-2026.12.03"
    assert after[0]["_index"] == "events-2026.12.04"