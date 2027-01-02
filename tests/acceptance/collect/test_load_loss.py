from loss_support import (
    compute_event_id,
    delete_stored,
    make_samples,
    reconcile,
    send_samples,
)

# raw 토픽에 넣은 1,000건이 모두 Elasticsearch나 DLQ에 있는지 확인
def test_load_stored_count_equals_ingested():
    samples = make_samples(1000, broken_count=10)
    # 대조용 event_id 저장
    event_ids = {
        compute_event_id("cloudtrail", raw) for raw in samples
    }
    assert len(event_ids) == 1000

    try:
        send_samples(samples)
        result = reconcile(event_ids)
    finally:
        # 시험이 실패해도 저장된 로그를 삭제
        delete_stored(event_ids)

    # 찾은 곳별 건수
    counts = {place: len(ids) for place, ids in result.items()}
    print(counts)
    assert not result["missing"], f"대조 결과: {counts}"