"""G17b-T-001 인수조건: soc:blocklist 표시 없는 deny·allow·누락·타 소스 이벤트는 R-010 알림 0건 확인."""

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
    load_seed_rules,
    resolve_g17b_fixtures_dir,
    resolve_seed_sql_path,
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


def test_detect_r010_deny_without_label_no_alert() -> None:
    """G17b-T-001: soc:blocklist 없는 deny·allow·필드 누락·타 소스는 R-010 알림 0건 및 DLQ 0건이다."""
    r010 = _load_r010_rule()
    events = _load_fixture_events()
    spec = json.loads((FIXTURES_DIR / "r010_expected.json").read_text(encoding="utf-8"))
    negative_cases = [case for case in spec["cases"] if case["category"] == "negative"]
    assert len(negative_cases) >= 5, "미일치 경계 케이스(표시 없음·allow·누락·타 소스 등)가 충분해야 한다"

    for case in negative_cases:
        event = events[case["event_id"]]
        for attempt in range(1, REQUIRED_REPETITIONS + 1):
            result = evaluate_event([r010], event)
            assert result["errors"] == [], (
                f"[{case['event_id']} #{attempt}] 미일치 이벤트에서 RULE_ERROR 발생({case['note']}): {result['errors']}"
            )
            assert result["matched_rules"] == [], (
                f"[{case['event_id']} #{attempt}] R-010 오탐 발생({case['note']}): {result['matched_rules']}"
            )
            assert result["alert"] is None
