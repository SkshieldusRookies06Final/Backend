import json
import pytest

from replay.records import check_records, read_records, sort_records

A = {"eventName": "A"}
B = {"eventName": "B"}

# 파일 모양이 달라도 같은 리스트가 나오는지 확인
@pytest.mark.parametrize("text", [
    json.dumps({"Records": [A, B]}),
    json.dumps([A, B]),
    json.dumps(A) + "\n" + json.dumps(B) + "\n",
])
def test_read_records_from_each_shape(tmp_path, text):
    path = tmp_path / "records.json"
    path.write_text(text, encoding="utf-8")

    assert read_records(path) == [A, B]

# 한 줄뿐인 파일도 리스트로 나오는지 확인
def test_read_single_line(tmp_path):
    path = tmp_path / "records.json"
    path.write_text(json.dumps(A) + "\n", encoding="utf-8")

    assert read_records(path) == [A]

# 읽을 수 없는 줄이 있으면 건너뛰지 않고 오류가 나는지 확인
def test_broken_line_raises(tmp_path):
    path = tmp_path / "records.json"
    path.write_text(json.dumps(A) + "\n{broken\n", encoding="utf-8")

    with pytest.raises(json.JSONDecodeError):
        read_records(path)


OK = {"eventTime": "2023-07-10T12:15:00Z"}

# 모든 기록에 시각이 있으면 오류가 나지 않는지 확인
def test_valid_records_pass():
    check_records([OK, OK])

# 보낼 수 없는 기록이 하나라도 있으면 오류가 나는지 확인
@pytest.mark.parametrize("records", [
    [],                            # 기록이 한 건도 없음
    [OK, 3],                       # JSON 객체가 아님
    [OK, {}],                      # eventTime 키가 없음
    [OK, {"eventTime": None}],     # 값이 문자열이 아님
    [OK, {"eventTime": "x"}],      # 시각 형식이 아님
])
def test_invalid_records_raise(records):
    with pytest.raises(ValueError):
        check_records(records)

LOGIN = {"eventName": "로그인", "eventTime": "2023-07-10T10:00:01Z"}
USER = {"eventName": "사용자 만들기", "eventTime": "2023-07-10T10:00:05Z"}
GRANT = {"eventName": "권한 주기", "eventTime": "2023-07-10T10:00:05Z"}

# 파일에 적힌 방향이 달라도 일어난 순서가 같은지 확인
@pytest.mark.parametrize("records", [
    [LOGIN, USER, GRANT],    # 오래된 기록부터 적힘
    [GRANT, USER, LOGIN],    # 최근 기록부터 적힘
    [USER, LOGIN, GRANT],    # 순서가 섞임
])
def test_sort_records_by_time(records):
    assert sort_records(records) == [LOGIN, USER, GRANT]
