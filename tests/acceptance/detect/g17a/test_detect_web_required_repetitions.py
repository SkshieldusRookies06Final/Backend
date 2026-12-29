"""G17a-T-004 인수조건: 필수 시험 목록(6개 범주 + 인코딩 변형) 각 사례별 3회 반복 검증."""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from rule_harness import evaluate_event, load_seed_rules, resolve_seed_sql_path  # noqa: E402

SEED_SQL_PATH = resolve_seed_sql_path()
REQUIRED_REPETITIONS = 3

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

ENCODED_CHANGED_RULES: set[str] = {
    "R-006",
    "R-007",
    "R-008",
    "R-011",
    "R-012",
    "R-014",
    "R-015",
    "R-016",
    "R-023",
    "R-024",
}


def _load_ndjson(path: Path) -> dict[str, dict[str, Any]]:
    events: dict[str, dict[str, Any]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        events[event["event_id"]] = event
    return events


def _clone_for_repetition(event: dict[str, Any], base_id: str, rep: int) -> dict[str, Any]:
    cloned = copy.deepcopy(event)
    cloned["event_id"] = hashlib.sha256(f"{base_id}:rep:{rep}".encode("utf-8")).hexdigest()
    return cloned


def _build_required_suite(fixtures_dir: Path) -> list[dict[str, Any]]:
    """G-17a 정본 필수 시험 6개 범주 + GoTestWAF 인코딩 변형/유사 정상을 단일 목록으로 구성한다."""
    g17a_dir = fixtures_dir / "g17a"
    suite: list[dict[str, Any]] = []

    # 1) 공격 (T-002 expected_attacks)
    attack_events = _load_ndjson(g17a_dir / "expected_attacks.ndjson")
    attack_cases = json.loads((g17a_dir / "expected_cases.json").read_text(encoding="utf-8"))
    for case in attack_cases:
        eid = case["event_id"]
        suite.append(
            {
                "suite_category": "expected_attack",
                "base_id": eid,
                "target_rule_id": case["expected_rule_id"],
                "event": attack_events[eid],
                "expected_rule_ids": [case["expected_rule_id"]],
                "excluded_rule_ids": [],
                "expected_priority": case["expected_priority"],
                "expected_group": case["expected_group"],
                "expected_skipped_rule_ids": [],
                "expected_not_skipped_rule_ids": [],
                "expected_error_rule_ids": [],
                "forbid_error_rule_ids": [],
                "expect_zero_errors": True,
                "strict_empty_match": False,
                "description": f"필수 공격 {case['expected_rule_id']}",
            }
        )

    # 2~5) 변형 · 일반 정상 · 유사 정상 · 다른 공격 (T-003 variant_and_normal)
    vn_events = _load_ndjson(g17a_dir / "variant_and_normal.ndjson")
    vn_cases = json.loads((g17a_dir / "variant_and_normal_cases.json").read_text(encoding="utf-8"))
    for case in vn_cases:
        eid = case["event_id"]
        cat = case["category"]
        entry: dict[str, Any] = {
            "suite_category": cat,
            "base_id": eid,
            "target_rule_id": case.get("target_rule_id"),
            "event": vn_events[eid],
            "expected_rule_ids": list(case["expected_rule_ids"]),
            "excluded_rule_ids": list(case["excluded_rule_ids"]),
            "expected_skipped_rule_ids": [],
            "expected_not_skipped_rule_ids": [],
            "expected_error_rule_ids": [],
            "forbid_error_rule_ids": [],
            "expect_zero_errors": True,
            "strict_empty_match": cat in {"normal", "similar_normal"},
            "description": case["description"],
        }
        if cat == "variant":
            entry["expected_priority"] = case["expected_priority"]
            entry["expected_group"] = case["expected_group"]
        suite.append(entry)

    # 보완) GoTestWAF 인코딩 변형 · 유사 정상 (T-002 encoded_variants)
    encoded_data = json.loads((g17a_dir / "encoded_variants.json").read_text(encoding="utf-8"))
    for idx, case in enumerate(encoded_data["attacks"], start=1):
        event = {
            "source_type": "aws_waf",
            "action": "allow",
            "http_method": "GET",
            "url_path": case["url_path"],
            "url_query": case["url_query"],
            "http_headers": case.get("http_headers", "host: juice-shop\nuser-agent: Mozilla/5.0"),
            "user_agent": "Mozilla/5.0",
            "src_ip": "198.51.100.42",
        }
        suite.append(
            {
                "suite_category": "encoded_variant",
                "base_id": f"encoded-attack-{idx:02d}-{case['expected_rule_id']}",
                "target_rule_id": case["expected_rule_id"],
                "event": event,
                "expected_rule_ids": [case["expected_rule_id"]],
                "excluded_rule_ids": [],
                "expected_skipped_rule_ids": [],
                "expected_not_skipped_rule_ids": [],
                "expected_error_rule_ids": [],
                "forbid_error_rule_ids": [],
                "expect_zero_errors": True,
                "strict_empty_match": False,
                "description": f"인코딩 변형({case['expected_rule_id']}): {case['name']}",
            }
        )
    for idx, case in enumerate(encoded_data["normals"], start=1):
        event = {
            "source_type": "aws_waf",
            "action": "allow",
            "http_method": "GET",
            "url_path": case["url_path"],
            "url_query": case["url_query"],
            "http_headers": case.get("http_headers", "host: juice-shop\nuser-agent: Mozilla/5.0"),
            "user_agent": "Mozilla/5.0",
            "src_ip": "198.51.100.42",
        }
        suite.append(
            {
                "suite_category": "encoded_similar_normal",
                "base_id": f"encoded-normal-{idx:02d}",
                "target_rule_id": None,
                "event": event,
                "expected_rule_ids": [],
                "excluded_rule_ids": sorted(ENCODED_CHANGED_RULES),
                "expected_skipped_rule_ids": [],
                "expected_not_skipped_rule_ids": [],
                "expected_error_rule_ids": [],
                "forbid_error_rule_ids": [],
                "expect_zero_errors": True,
                "strict_empty_match": False,
                "description": f"인코딩 유사 정상: {case['name']}",
            }
        )

    # 6) 다른 소스 · 필드 누락 (T-004 missing_and_other_source)
    mo_events = _load_ndjson(g17a_dir / "missing_and_other_source.ndjson")
    mo_cases = json.loads((g17a_dir / "missing_and_other_source_cases.json").read_text(encoding="utf-8"))
    for case in mo_cases:
        eid = case["event_id"]
        entry = {
            "suite_category": f"missing_or_other:{case['category']}",
            "base_id": eid,
            "target_rule_id": case.get("target_rule_id"),
            "event": mo_events[eid],
            "expected_rule_ids": list(case.get("expected_rule_ids", [])),
            "excluded_rule_ids": [],
            "expected_skipped_rule_ids": list(case.get("expected_skipped_rule_ids", [])),
            "expected_not_skipped_rule_ids": list(case.get("expected_not_skipped_rule_ids", [])),
            "expected_error_rule_ids": list(case.get("expected_error_rule_ids", [])),
            "forbid_error_rule_ids": list(case.get("forbid_error_rule_ids", [])),
            "expect_zero_errors": case.get("expect_zero_errors", True),
            "strict_empty_match": len(case.get("expected_rule_ids", [])) == 0,
            "forbid_skipped": case["category"] == "other_source",
            "description": case["description"],
        }
        if "expected_priority" in case:
            entry["expected_priority"] = case["expected_priority"]
        if "expected_group" in case:
            entry["expected_group"] = case["expected_group"]
        suite.append(entry)

    return suite


def _check_single_run(item: dict[str, Any], result: dict[str, Any], rep: int) -> list[str]:
    label = f"[{item['suite_category']}][{item.get('target_rule_id') or 'ALL'}][rep={rep}]"
    desc = item["description"]
    errors: list[str] = []

    matched_by_id = {m["rule_id"]: m for m in result["matched_rules"]}
    actual_matched = set(matched_by_id)
    actual_skipped = set(result["skipped"])
    actual_errors = {rule_id for rule_id, _ in result["errors"]}

    if item.get("expect_zero_errors", True) and result["errors"]:
        errors.append(f"{label} 평가 오류 발생 ({desc}): {result['errors']}")

    missing_errors = sorted(set(item["expected_error_rule_ids"]) - actual_errors)
    if missing_errors:
        errors.append(f"{label} 기대 평가 오류 미발생 ({desc}): 누락={missing_errors}")

    unexpected_errors = sorted(set(item["forbid_error_rule_ids"]) & actual_errors)
    if unexpected_errors:
        errors.append(f"{label} 금지된 평가 오류 발생 ({desc}): 위반={unexpected_errors}")

    if item.get("strict_empty_match", False):
        if actual_matched:
            errors.append(f"{label} 오탐 발생 ({desc}): 기대=[], 실제={sorted(actual_matched)}")
    else:
        missing_matched = sorted(set(item["expected_rule_ids"]) - actual_matched)
        if missing_matched:
            errors.append(
                f"{label} 기대 규칙 미탐지 ({desc}): 누락={missing_matched}, 실제={sorted(actual_matched)}"
            )

    unexpected_excluded = sorted(set(item["excluded_rule_ids"]) & actual_matched)
    if unexpected_excluded:
        errors.append(
            f"{label} 배제 규칙 오탐지 ({desc}): 위반={unexpected_excluded}, 실제={sorted(actual_matched)}"
        )

    target_id = item.get("target_rule_id")
    if target_id and target_id in matched_by_id:
        matched_item = matched_by_id[target_id]
        if "expected_priority" in item and matched_item["priority"] != item["expected_priority"]:
            errors.append(
                f"{label} 등급 불일치 ({desc}): 실제={matched_item['priority']}, 기대={item['expected_priority']}"
            )
        if "expected_group" in item and matched_item["group"] != item["expected_group"]:
            errors.append(
                f"{label} 그룹 키 불일치 ({desc}): 실제={matched_item['group']}, 기대={item['expected_group']}"
            )

    if item.get("forbid_skipped", False) and actual_skipped:
        errors.append(f"{label} 타 로그 소스가 skipped 처리됨 ({desc}): {sorted(actual_skipped)}")

    missing_skipped = sorted(set(item["expected_skipped_rule_ids"]) - actual_skipped)
    if missing_skipped:
        errors.append(
            f"{label} on_missing=skip 미적용 ({desc}): 누락={missing_skipped}, 실제={sorted(actual_skipped)}"
        )

    wrongly_skipped = sorted(set(item["expected_not_skipped_rule_ids"]) & actual_skipped)
    if wrongly_skipped:
        errors.append(f"{label} skip 금지 규칙이 skipped 처리됨 ({desc}): 위반={wrongly_skipped}")

    return errors


def test_required_repetitions_coverage(fixtures_dir: Path) -> None:
    """필수 시험 목록이 정본 6개 범주와 18개 필수 규칙을 모두 포함하는지 확인한다."""
    suite = _build_required_suite(fixtures_dir)
    failures: list[str] = []

    for per_rule_cat in (
        "expected_attack",
        "variant",
        "similar_normal",
        "other_attack",
        "missing_or_other:missing_all_fields",
    ):
        covered = {
            item["target_rule_id"]
            for item in suite
            if item["suite_category"] == per_rule_cat and item.get("target_rule_id")
        }
        missing = sorted(G17A_REQUIRED_RULES - covered)
        if missing:
            failures.append(f"[{per_rule_cat}] 누락된 규칙: {missing}")

    if not any(item["suite_category"] == "normal" for item in suite):
        failures.append("[normal] 일반 정상 사례가 없다")
    if not any(item["suite_category"] == "missing_or_other:other_source" for item in suite):
        failures.append("[missing_or_other:other_source] 타 로그 소스 사례가 없다")
    if not any(item["suite_category"] == "encoded_variant" for item in suite):
        failures.append("[encoded_variant] 인코딩 변형 사례가 없다")

    if failures:
        pytest.fail(
            f"G17a-T-004 필수 시험 커버리지 검증 실패 ({len(failures)}건):\n"
            + "\n".join(f"  - {msg}" for msg in failures)
        )


def test_detect_web_required_repetitions(fixtures_dir: Path) -> None:
    """G17a-T-004: 필수 시험 목록 전체(157개 사례)를 각 3회 반복(471회) 평가해 기대 결과 및 결정성을 검증한다."""
    rules = load_seed_rules(SEED_SQL_PATH)
    suite = _build_required_suite(fixtures_dir)
    failures: list[str] = []

    for item in suite:
        rep_snapshots: list[tuple[Any, ...]] = []
        for rep in range(1, REQUIRED_REPETITIONS + 1):
            event_copy = _clone_for_repetition(item["event"], item["base_id"], rep)
            result = evaluate_event(rules, event_copy)
            failures.extend(_check_single_run(item, result, rep))

            snapshot = (
                tuple(
                    (m["rule_id"], m["priority"], m["group"]["name"], m["group"]["value"])
                    for m in result["matched_rules"]
                ),
                tuple(result["skipped"]),
                tuple(result["errors"]),
            )
            rep_snapshots.append(snapshot)

        if len(set(rep_snapshots)) != 1:
            failures.append(
                f"[{item['suite_category']}][{item['base_id']}] 3회 반복 결과가 서로 다름 ({item['description']})"
            )

    if failures:
        pytest.fail(
            f"G17a-T-004 필수 사례 3회 반복 검증 실패 — 총 {len(failures)}건 "
            f"(전체 {len(suite)}건 × {REQUIRED_REPETITIONS}회 = {len(suite) * REQUIRED_REPETITIONS}회 검증 완료):\n"
            + "\n".join(f"  - {msg}" for msg in failures)
        )
