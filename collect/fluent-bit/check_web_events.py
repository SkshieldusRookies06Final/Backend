"""raw 토픽과 정규화 토픽을 대조한다. test_web_normalize.sh가 부른다.

check_web_events.py <실행 이름> <raw> <정규화> <DLQ> <event-schema.json> [Elasticsearch 검색 결과]
환경 변수 ENRICH=1이면 자산 · 국가(G-04c)도 본다.
"""
import hashlib
import json
import os
import re
import sys

run, *paths = sys.argv[1:]
raw, events, dlq = ([json.loads(x) for x in open(p, encoding="utf-8") if x.strip()] for p in paths[:3])
fields = set(json.load(open(paths[3], encoding="utf-8"))["fields"])
bad = 0


def check(name, ok, note=""):
    global bad
    print("PASS" if ok else "FAIL", name, note)
    bad |= not ok


def of(mark):
    return [e for e in events if run + mark in e["raw"]]


def ids(found):
    return {e["event_id"] for e in found}


def expected(r):
    return hashlib.sha256("\n".join(["web", r["path"], str(r["offset"]), r["log"]]).encode()).hexdigest()


same, login, other = of("same"), of("login"), of("other")
check("같은 두 줄이 이벤트 2건이다(식별자가 서로 다르다)", len(ids(same)) == 2, f"식별자 {len(ids(same))}개")
check("다시 읽어 또 들어와도 식별자는 늘지 않는다", len(same) >= 4 and len(ids(same)) == 2, f"메시지 {len(same)}건")
check("식별자가 명세의 계산과 같고 빠진 줄이 없다", bool(raw) and {expected(r) for r in raw} == ids(events),
      f"로그 {len({expected(r) for r in raw})}줄 · 이벤트 {len(ids(events))}건")
check("모든 이벤트가 26개 필드이고 web이다", bool(events) and all(set(e) == fields and e["source_type"] == "web" and e["host"] == "juice-shop" for e in events))
check("틀린 로그인은 failure이고 출발지가 있다", bool(login) and all(
    e["action"] == "failure" and re.fullmatch(r"[0-9a-fA-F.:]+", e["src_ip"] or "") for e in login), str([e["message"] for e in login[:1]]))
check("다른 주소의 401은 failure가 아니다", bool(other) and all(e["action"] is None for e in other))
check("시각은 읽은 시각이 아니라 로그 줄의 시각이다", bool(same) and {e["@timestamp"] for e in same} == {"2026-12-30T01:00:00Z"})
if os.environ.get("ENRICH") == "1":
    check("자산 이름 · 중요도와 출발지 국가가 붙는다", bool(same) and all(e["asset_name"] and e["asset_criticality"] for e in events)
          and {e["src_country"] for e in same} == {"KR"}, str([(e["asset_name"], e["asset_criticality"], e["src_country"]) for e in same[:1]]))
check("DLQ로 간 것이 없다", not dlq, f"{len(dlq)}건")

if len(paths) > 4:
    docs = json.load(open(paths[4], encoding="utf-8"))["hits"]["hits"]
    want = {expected(r) for r in raw if run + "down" in r["log"]}
    sent = [r for r in raw if run + "down" in r["log"]]
    check("브로커가 꺼진 사이의 줄이 raw 토픽에 1건 이상 있다", len(sent) >= 1 and len(want) == 1, f"{len(sent)}건")
    check("그 줄의 식별자가 Elasticsearch에 1건 있다", [d["_id"] for d in docs if run + "down" in d["_source"]["raw"]] == list(want))
    check("보낸 줄이 모두 Elasticsearch에 한 건씩 있다", sorted(d["_id"] for d in docs) == sorted({expected(r) for r in raw}),
          f"토픽 {len(raw)}건 · 문서 {len(docs)}건")
print("모두 통과" if not bad else "실패")
sys.exit(bad)
