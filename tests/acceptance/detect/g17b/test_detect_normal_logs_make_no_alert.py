"""G17b-T-002 인수조건: 정상 로그 알림·정규화 후 DLQ 0건 및 규칙 일치 정상 활동 알림 생성 확인."""

from __future__ import annotations

import json
import sys
from pathlib import Path

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from g17b_rule_harness import (  # noqa: E402
    SeedRule,
    build_cloudtrail_reference_rules,
    evaluate_event,
    load_seed_rules,
    resolve_g17b_fixtures_dir,
    resolve_seed_sql_path,
)

SEED_SQL_PATH = resolve_seed_sql_path()
FIXTURES_DIR = resolve_g17b_fixtures_dir()
REQUIRED_REPETITIONS = 3


def _load_active_rules() -> list[SeedRule]:
    """95_seed_rules.sql의 모든 규칙을 로드하고, 미통합 CloudTrail 기준 규칙(R-001~R-005)을 보완한다."""
    seed_rules = load_seed_rules(SEED_SQL_PATH)
    by_id = {rule.id: rule for rule in seed_rules}
    for ref_rule in build_cloudtrail_reference_rules():
        by_id.setdefault(ref_rule.id, ref_rule)
    return list(by_id.values())


def _load_normal_fixture_events() -> dict[str, dict]:
    ndjson_path = FIXTURES_DIR / "normal_logs.ndjson"
    events: dict[str, dict] = {}
    for line in ndjson_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        event = json.loads(line)
        events[event["event_id"]] = event
    return events


def test_detect_normal_logs_make_no_alert() -> None:
    """G17b-T-002: 모든 탐지 규칙에 불일치하는 CloudTrail · AWS WAF 정상 로그는 알림 0건 · DLQ 0건이다."""
    rules = _load_active_rules()
    rule_ids = {rule.id for rule in rules}
    assert "R-010" in rule_ids, "시드 규칙에 R-010이 포함되어 있어야 한다"
    assert {"R-001", "R-002", "R-003", "R-004", "R-005"}.issubset(rule_ids), (
        "CloudTrail 기준 규칙(R-001~R-005)이 평가 대상에 포함되어 있어야 한다"
    )

    events = _load_normal_fixture_events()
    spec = json.loads((FIXTURES_DIR / "normal_logs_expected.json").read_text(encoding="utf-8"))
    ct_ids = spec["normal_no_alert_ids"]["cloudtrail"]
    waf_ids = spec["normal_no_alert_ids"]["aws_waf"]
    assert len(ct_ids) >= 5, "CloudTrail 정상 견본이 충분해야 한다"
    assert len(waf_ids) >= 5, "AWS WAF 정상 견본이 충분해야 한다"

    all_normal_ids = [*ct_ids, *waf_ids]
    total_alerts = 0
    total_dlq_errors = 0

    for event_id in all_normal_ids:
        event = events[event_id]
        for attempt in range(1, REQUIRED_REPETITIONS + 1):
            result = evaluate_event(rules, event)
            total_dlq_errors += len(result["errors"])
            total_alerts += len(result["matched_rules"])
            assert result["errors"] == [], (
                f"[{event_id} #{attempt}] 정상 로그에서 정규화 후 DLQ(RULE_ERROR) 발생: {result['errors']}"
            )
            assert result["matched_rules"] == [], (
                f"[{event_id} #{attempt}] 정상 로그에서 오탐 알림 발생: {result['matched_rules']}"
            )
            assert result["alert"] is None

    assert total_alerts == 0
    assert total_dlq_errors == 0


def test_detect_normal_activity_matching_rule_alerts() -> None:
    """G17b-T-002 세부 규칙: 정상 활동이라도 탐지 규칙 조건을 충족하면 예외 없이 알림을 생성한다."""
    rules = _load_active_rules()
    events = _load_normal_fixture_events()
    spec = json.loads((FIXTURES_DIR / "normal_logs_expected.json").read_text(encoding="utf-8"))

    for case in spec["benign_matching_cases"]:
        event = events[case["event_id"]]
        result = evaluate_event(rules, event)
        assert result["errors"] == [], f"[{case['event_id']}] RULE_ERROR 발생: {result['errors']}"
        assert result["alert"] is not None, f"[{case['event_id']}] 규칙 일치 정상 활동 알림 누락"
        matched_ids = [item["rule_id"] for item in result["matched_rules"]]
        assert case["expected_rule_id"] in matched_ids, (
            f"[{case['event_id']}] 기대 규칙 {case['expected_rule_id']} 미일치 (실제: {matched_ids})"
        )
        matched_entry = next(
            item for item in result["matched_rules"] if item["rule_id"] == case["expected_rule_id"]
        )
        assert matched_entry["priority"] == case["expected_priority"]
        assert matched_entry["group"] == case["expected_group"]
