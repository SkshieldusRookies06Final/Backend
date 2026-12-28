"""G17a-T-003 인수조건: 공격 변형·일반 정상·유사 정상·다른 공격 견본 검증."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parents[4]
THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from rule_harness import evaluate_event, load_seed_rules  # noqa: E402

SEED_SQL_PATH = ROOT_DIR / "data" / "postgres-init" / "95_seed_rules.sql"

G17A_REQUIRED_RULES: set[str] = {
    "R-006",
    "R-007",
    "R-008",
    "R-009",
    "R-011",
    "R-012",
    "R-013",
    "R-014",
    "R-015",
    "R-016",
    "R-017",
    "R-018",
    "R-019",
    "R-020",
    "R-021",
    "R-022",
    "R-023",
    "R-024",
}

REQUIRED_CATEGORIES: set[str] = {"variant", "normal", "similar_normal", "other_attack"}


def _load_fixture_pair(fixtures_dir: Path) -> tuple[dict[str, dict], list[dict]]:
    ndjson_path = fixtures_dir / "g17a" / "variant_and_normal.ndjson"
    cases_path = fixtures_dir / "g17a" / "variant_and_normal_cases.json"

    events_by_id: dict[str, dict] = {}
    for line in ndjson_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        event_id = event["event_id"]
        assert event_id not in events_by_id, f"중복 event_id 발견: {event_id}"
        events_by_id[event_id] = event

    cases = json.loads(cases_path.read_text(encoding="utf-8"))
    return events_by_id, cases


def test_variant_and_normal_fixture_integrity(fixtures_dir: Path) -> None:
    """견본 NDJSON과 기대 결과 JSON의 정합성 및 4개 범주·18개 규칙 전수 커버리지를 검증한다."""
    events_by_id, cases = _load_fixture_pair(fixtures_dir)
    failures: list[str] = []

    case_ids = [case["event_id"] for case in cases]
    if len(case_ids) != len(set(case_ids)):
        failures.append("variant_and_normal_cases.json에 중복 event_id가 있다")

    missing_events = sorted(set(case_ids) - set(events_by_id))
    unused_events = sorted(set(events_by_id) - set(case_ids))
    if missing_events:
        failures.append(f"NDJSON에 없는 event_id: {missing_events}")
    if unused_events:
        failures.append(f"cases JSON에 매핑되지 않은 NDJSON 이벤트: {unused_events}")

    for event_id, event in events_by_id.items():
        if event.get("source_type") != "aws_waf":
            failures.append(f"[{event_id}] source_type이 aws_waf가 아니다: {event.get('source_type')}")

    categories_present = {case["category"] for case in cases}
    missing_categories = sorted(REQUIRED_CATEGORIES - categories_present)
    if missing_categories:
        failures.append(f"누락된 범주: {missing_categories}")

    for per_rule_category in ("variant", "similar_normal", "other_attack"):
        covered = {
            case["target_rule_id"]
            for case in cases
            if case["category"] == per_rule_category and case.get("target_rule_id")
        }
        missing_rules = sorted(G17A_REQUIRED_RULES - covered)
        if missing_rules:
            failures.append(f"[{per_rule_category}] 누락된 규칙: {missing_rules}")

    normal_count = sum(1 for case in cases if case["category"] == "normal")
    if normal_count == 0:
        failures.append("[normal] 일반 정상 견본이 1건도 없다")

    if failures:
        pytest.fail(
            f"G17a-T-003 견본 정합성 검증 실패 ({len(failures)}건):\n"
            + "\n".join(f"  - {msg}" for msg in failures)
        )


def test_detect_web_variant_and_normal(fixtures_dir: Path) -> None:
    """G17a-T-003: 공격 변형·일반 정상·유사 정상·다른 공격 견본 전체를 끝까지 평가하고 기대 결과와 대조한다."""
    rules = load_seed_rules(SEED_SQL_PATH)
    events_by_id, cases = _load_fixture_pair(fixtures_dir)
    failures: list[str] = []

    for case in cases:
        event_id = case["event_id"]
        category = case["category"]
        label = f"[{category}][{case.get('target_rule_id') or 'ALL'}][{event_id[-4:]}]"
        desc = case["description"]

        if event_id not in events_by_id:
            failures.append(f"{label} 견본 이벤트 없음: {desc}")
            continue

        result = evaluate_event(rules, events_by_id[event_id])
        if result["errors"]:
            failures.append(f"{label} 평가 오류 발생 ({desc}): {result['errors']}")

        matched_by_id = {item["rule_id"]: item for item in result["matched_rules"]}
        actual_ids = set(matched_by_id)
        expected_ids = set(case["expected_rule_ids"])
        excluded_ids = set(case["excluded_rule_ids"])

        if category in {"normal", "similar_normal"}:
            if actual_ids:
                failures.append(
                    f"{label} 오탐 발생 ({desc}): 기대=[], 실제={sorted(actual_ids)}"
                )
            continue

        missing_expected = sorted(expected_ids - actual_ids)
        if missing_expected:
            failures.append(
                f"{label} 기대 규칙 미탐지 ({desc}): 누락={missing_expected}, 실제={sorted(actual_ids)}"
            )

        unexpected_excluded = sorted(excluded_ids & actual_ids)
        if unexpected_excluded:
            failures.append(
                f"{label} 배제 대상 규칙 오탐지 ({desc}): 배제위반={unexpected_excluded}, 실제={sorted(actual_ids)}"
            )

        if category == "variant":
            target_id = case["target_rule_id"]
            if target_id in matched_by_id:
                item = matched_by_id[target_id]
                if item["priority"] != case["expected_priority"]:
                    failures.append(
                        f"{label} 등급 불일치 ({desc}): 실제={item['priority']}, 기대={case['expected_priority']}"
                    )
                if item["group"] != case["expected_group"]:
                    failures.append(
                        f"{label} 그룹 키 불일치 ({desc}): 실제={item['group']}, 기대={case['expected_group']}"
                    )

    if failures:
        pytest.fail(
            f"G17a-T-003 정상·변형 견본 검증 실패 — 총 {len(failures)}건 (전체 {len(cases)}건 검증 완료):\n"
            + "\n".join(f"  - {msg}" for msg in failures)
        )
