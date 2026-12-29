"""G17a-T-004 인수조건: 타 로그 소스·필드 누락 및 on_missing 정책 검증."""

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

REQUIRED_CATEGORIES: set[str] = {
    "other_source",
    "missing_all_fields",
    "missing_negated_op",
    "missing_partial_any",
    "missing_partial_all",
    "missing_group_key",
    "type_error_vs_missing",
}

NEGATED_OP_RULES: set[str] = {"R-018", "R-020", "R-022"}


def _load_fixture_pair(fixtures_dir: Path) -> tuple[dict[str, dict], list[dict]]:
    ndjson_path = fixtures_dir / "g17a" / "missing_and_other_source.ndjson"
    cases_path = fixtures_dir / "g17a" / "missing_and_other_source_cases.json"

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


def test_missing_and_other_source_fixture_integrity(fixtures_dir: Path) -> None:
    """타 소스·필드 누락 견본 NDJSON과 기대 결과 JSON의 정합성 및 18개 규칙 전수 커버리지를 검증한다."""
    events_by_id, cases = _load_fixture_pair(fixtures_dir)
    failures: list[str] = []

    case_ids = [case["event_id"] for case in cases]
    if len(case_ids) != len(set(case_ids)):
        failures.append("missing_and_other_source_cases.json에 중복 event_id가 있다")

    missing_events = sorted(set(case_ids) - set(events_by_id))
    unused_events = sorted(set(events_by_id) - set(case_ids))
    if missing_events:
        failures.append(f"NDJSON에 없는 event_id: {missing_events}")
    if unused_events:
        failures.append(f"cases JSON에 매핑되지 않은 NDJSON 이벤트: {unused_events}")

    categories_present = {case["category"] for case in cases}
    missing_categories = sorted(REQUIRED_CATEGORIES - categories_present)
    if missing_categories:
        failures.append(f"누락된 범주: {missing_categories}")

    covered_missing_rules = {
        case["target_rule_id"]
        for case in cases
        if case["category"] == "missing_all_fields" and case.get("target_rule_id")
    }
    uncovered_rules = sorted(G17A_REQUIRED_RULES - covered_missing_rules)
    if uncovered_rules:
        failures.append(f"[missing_all_fields] 누락된 규칙: {uncovered_rules}")

    covered_negated_rules = {
        case["target_rule_id"]
        for case in cases
        if case["category"] == "missing_negated_op" and case.get("target_rule_id")
    }
    uncovered_negated = sorted(NEGATED_OP_RULES - covered_negated_rules)
    if uncovered_negated:
        failures.append(f"[missing_negated_op] 누락된 부정 연산자 규칙: {uncovered_negated}")

    other_sources = {
        events_by_id[case["event_id"]].get("source_type")
        for case in cases
        if case["category"] == "other_source" and case["event_id"] in events_by_id
    }
    for required_src in ("cloudtrail", "web", None):
        if required_src not in other_sources:
            failures.append(f"[other_source] 필수 타 소스 케이스 누락: {required_src!r}")

    if failures:
        pytest.fail(
            f"G17a-T-004 타 소스·누락 견본 정합성 검증 실패 ({len(failures)}건):\n"
            + "\n".join(f"  - {msg}" for msg in failures)
        )


def test_detect_web_missing_or_other_source(fixtures_dir: Path) -> None:
    """G17a-T-004: 다른 로그 소스·필드 누락 및 공통 on_missing 정책 전체를 끝까지 검증한다."""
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
        matched_by_id = {item["rule_id"]: item for item in result["matched_rules"]}
        actual_matched = set(matched_by_id)
        actual_skipped = set(result["skipped"])
        actual_errors = {rule_id for rule_id, _ in result["errors"]}

        if case.get("expect_zero_errors", True) and result["errors"]:
            failures.append(f"{label} 평가 오류 발생 ({desc}): {result['errors']}")

        expected_errors = set(case.get("expected_error_rule_ids", []))
        missing_errors = sorted(expected_errors - actual_errors)
        if missing_errors:
            failures.append(
                f"{label} 기대 평가 오류 미발생 ({desc}): 누락={missing_errors}, 실제={sorted(actual_errors)}"
            )

        forbid_errors = set(case.get("forbid_error_rule_ids", []))
        unexpected_errors = sorted(forbid_errors & actual_errors)
        if unexpected_errors:
            failures.append(
                f"{label} 금지된 평가 오류 발생 ({desc}): 위반={unexpected_errors}, 실제={result['errors']}"
            )

        expected_matched = set(case.get("expected_rule_ids", []))
        if not expected_matched:
            if actual_matched:
                failures.append(
                    f"{label} 미일치 기대 위반 ({desc}): 기대=[], 실제={sorted(actual_matched)}"
                )
        else:
            missing_matched = sorted(expected_matched - actual_matched)
            if missing_matched:
                failures.append(
                    f"{label} 기대 규칙 미탐지 ({desc}): 누락={missing_matched}, 실제={sorted(actual_matched)}"
                )
            target_id = case.get("target_rule_id")
            if target_id and target_id in matched_by_id:
                item = matched_by_id[target_id]
                if "expected_priority" in case and item["priority"] != case["expected_priority"]:
                    failures.append(
                        f"{label} 등급 불일치 ({desc}): 실제={item['priority']}, 기대={case['expected_priority']}"
                    )
                if "expected_group" in case and item["group"] != case["expected_group"]:
                    failures.append(
                        f"{label} 그룹 키 불일치 ({desc}): 실제={item['group']}, 기대={case['expected_group']}"
                    )

        if category == "other_source" and actual_skipped:
            failures.append(
                f"{label} 타 로그 소스가 소스 필터에서 건너뛰어지지 않음 ({desc}): skipped={sorted(actual_skipped)}"
            )

        expected_skipped = set(case.get("expected_skipped_rule_ids", []))
        missing_skipped = sorted(expected_skipped - actual_skipped)
        if missing_skipped:
            failures.append(
                f"{label} on_missing=skip 미적용 ({desc}): 누락={missing_skipped}, 실제={sorted(actual_skipped)}"
            )

        expected_not_skipped = set(case.get("expected_not_skipped_rule_ids", []))
        wrongly_skipped = sorted(expected_not_skipped & actual_skipped)
        if wrongly_skipped:
            failures.append(
                f"{label} skip 대상이 아닌 규칙이 skipped 처리됨 ({desc}): 위반={wrongly_skipped}"
            )

    if failures:
        pytest.fail(
            f"G17a-T-004 타 소스·필드 누락 검증 실패 — 총 {len(failures)}건 (전체 {len(cases)}건 검증 완료):\n"
            + "\n".join(f"  - {msg}" for msg in failures)
        )
