"""G17b-T-001 인수조건: R-010 차단 IP 재접근 알림 생성 및 규칙 메타데이터 확인."""

from __future__ import annotations

import json
import sys
from pathlib import Path

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from g17b_rule_harness import (  # noqa: E402
    SeedRule,
    evaluate_event,
    iter_leaf_conditions,
    load_seed_rules,
    resolve_g17b_fixtures_dir,
    resolve_seed_sql_path,
    validate_condition_tree,
)

SEED_SQL_PATH = resolve_seed_sql_path()
FIXTURES_DIR = resolve_g17b_fixtures_dir()
REQUIRED_REPETITIONS = 3


def _load_r010_rule() -> SeedRule:
    rules = load_seed_rules(SEED_SQL_PATH)
    r010_rules = [rule for rule in rules if rule.id == "R-010"]
    assert len(r010_rules) == 1, f"R-010 규칙이 정확히 1개여야 한다 (현재: {len(r010_rules)}개)"
    return r010_rules[0]


def _load_fixture_events() -> dict[str, dict]:
    ndjson_path = FIXTURES_DIR / "r010_cases.ndjson"
    events: dict[str, dict] = {}
    for line in ndjson_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        event = json.loads(line)
        events[event["event_id"]] = event
    return events


def test_g17b_r010_seed_rule_metadata_and_constraints() -> None:
    """R-010 시드 SQL의 컬럼·조건 JSON·연산자(prefix)·멱등성 제약을 검증한다."""
    rule = _load_r010_rule()

    assert rule.source_file.name == "R-010_blocklist_reaccess.sql"
    assert rule.engine == "simple"
    assert rule.source_types == ("aws_waf",)
    assert rule.on_missing == "skip"
    assert rule.priority == "P2"
    assert rule.group_by == "src_ip"

    validate_condition_tree(rule.condition)
    assert set(rule.condition.keys()) == {"all"}, "R-010 최상위 조건은 all 조합이어야 한다"

    leaves = iter_leaf_conditions(rule.condition)
    assert {"field": "action", "op": "equal", "value": "deny"} in leaves
    assert {"field": "rule_labels", "op": "prefix", "value": "soc:blocklist"} in leaves
    assert all(
        not (leaf["field"] == "rule_labels" and leaf["op"] != "prefix")
        for leaf in leaves
    ), "G-06a 계약상 rule_labels 배열 필드는 prefix 연산자만 사용해야 한다"

    sql_text = rule.source_file.read_text(encoding="utf-8")
    assert "ON CONFLICT (id) DO NOTHING" in sql_text


def test_detect_r010_blocklist_label_alerts() -> None:
    """G17b-T-001: aws_waf deny + soc:blocklist 표시 이벤트에 R-010 알림 1건(P2, src_ip)이 생성된다."""
    r010 = _load_r010_rule()
    events = _load_fixture_events()
    spec = json.loads((FIXTURES_DIR / "r010_expected.json").read_text(encoding="utf-8"))
    positive_cases = [case for case in spec["cases"] if case["category"] == "positive"]
    assert positive_cases, "R-010 일치 견본 케이스가 최소 1건 이상 있어야 한다"

    for case in positive_cases:
        event = events[case["event_id"]]
        for attempt in range(1, REQUIRED_REPETITIONS + 1):
            result = evaluate_event([r010], event)
            assert result["errors"] == [], f"[{case['event_id']} #{attempt}] RULE_ERROR 발생: {result['errors']}"
            assert len(result["matched_rules"]) == 1, (
                f"[{case['event_id']} #{attempt}] R-010 알림 1건 기대, 실제: {result['matched_rules']}"
            )
            matched = result["matched_rules"][0]
            assert matched["rule_id"] == "R-010"
            assert matched["priority"] == r010.priority == "P2"
            assert matched["group"] == {"name": "src_ip", "value": case["expected_src_ip"]}
            assert result["alert"] is not None
            assert result["alert"]["rule_id"] == "R-010"
            assert result["alert"]["priority"] == r010.priority
