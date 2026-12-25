import pytest
from botocore.exceptions import EndpointConnectionError
from collector_agent.log_groups import read_batches

# 로그 이벤트 형태로 만들어주는 함수
def event(event_id, timestamp):
    return {"eventId" : event_id, "timestamp" : timestamp, "message" : '{"eventName" : "x"}'}

# 정해 둔 쪽들을 차례로 돌려주는 가짜 CloudWatch Logs 클라이언트
class FakeLogsClient:
    def __init__(self, pages, fail_at=None):
        self.pages = pages  # 쪽마다의 로그 목록
        self.fail_at = fail_at  # fail_at에 저장된 숫자 번째의 호출에서 조회 실패를 냄
        self.calls = [] # filter_log_events가 받은 인자들

    def filter_log_events(self, **params):
        self.calls.append(params)
        n = len(self.calls) # 지금이 몇 번째 호출인지 명시

        if n == self.fail_at:
            raise EndpointConnectionError(endpoint_url="http://localhost:4566")

        response = {"events" : self.pages[n - 1]}
        if n < len(self.pages): # 마지막 쪽이 아니면 nextToken을 생성
            response["nextToken"] = f"token-{n}"
        return response

# 체크포인트에 기록이 없으면 로그 그룹 처음부터 읽는지 확인
def test_no_record_reads_from_beginning():
    client = FakeLogsClient([[event("A", 1000)]])

    batches = list(read_batches(client, "soc-cloudtrail", None))

    assert batches == [[event("A", 1000)]]
    # record가 None이었으므로 startTime이라는 필드가 없음
    assert client.calls == [{"logGroupName" : "soc-cloudtrail"}]

# 기록이 있으면 가장 늦은 시각 - 900초부터 읽는지 확인
def test_record_starts_lookback_before_latest():
    record = {"timestamp" : 1_000_000, "event_ids" : {}}
    client = FakeLogsClient([[]])

    list(read_batches(client, "soc-cloudtrail", record))
    assert client.calls[0]["startTime"] == 1_000_000 - 900 * 1000

# 체크포인트의 eventId 목록에 있는 로그는 빼고 내주는지 확인
def test_skips_already_sent_events():
    record = {"timestamp" : 5000, "event_ids" : {"A" : 4000}}
    client = FakeLogsClient([[event("A", 4000), event("B", 5000)]])

    batches = list(read_batches(client, "soc-cloudtrail", record))

    assert batches == [[event("B", 5000)]]  # 이미 보낸 A는 batch에서 제외되어야 함

# nextToken이 없을 때까지 쪽마다 한 묶음씩 내주는지 확인
def test_follows_next_token_page_by_page():
    client = FakeLogsClient([
        [event("A", 1000)],
        [], # 로그는 없지만 nextToken이 붙은 쪽으로, 넘겨야 정상
        [event("B", 2000)],
    ])

    batches = list(read_batches(client, "soc-cloudtrail", None))

    assert batches == [[event("A", 1000)], [], [event("B", 2000)]]  # 쪽 하나 = 묶음 하나
    assert [call.get("nextToken") for call in client.calls] == [None, "token-1", "token-2"]

# 조회가 실패하면 예외를 잡지 않고 그대로 넘기는지 확인(실패 전 쪽까지만 넘김)
def test_fetch_failure_is_raised_after_earlier_pages():
    client = FakeLogsClient([[event("A", 1000)], [event("B", 2000)]], fail_at=2)
    batches = []

    with pytest.raises(EndpointConnectionError):
        for batch in read_batches(client, "soc-cloudtrail", None):
            batches.append(batch)

    assert batches == [[event("A", 1000)]]  # fail_at = 2이므로 2번째 요청전까지만 들어있음