"""G17a-T-002 인수조건: AWS WAF 웹 공격 필수 규칙 기대 규칙·등급·그룹 확인."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from rule_harness import (  # noqa: E402
    evaluate_event,
    iter_leaf_conditions,
    load_seed_rules,
    resolve_seed_sql_path,
    validate_condition_tree,
)

SEED_SQL_PATH = resolve_seed_sql_path()

EXPECTED_RULE_PRIORITIES: dict[str, str] = {
    "R-006": "P2",
    "R-007": "P2",
    "R-008": "P2",
    "R-009": "P1",
    "R-011": "P1",
    "R-012": "P1",
    "R-013": "P2",
    "R-014": "P1",
    "R-015": "P2",
    "R-016": "P1",
    "R-017": "P3",
    "R-018": "P3",
    "R-019": "P3",
    "R-020": "P3",
    "R-021": "P2",
    "R-022": "P3",
    "R-023": "P2",
    "R-024": "P2",
}


def test_g17a_seed_rules_metadata_and_constraints() -> None:
    """95_seed_rules.sql 및 규칙별 SQL 파일의 G-17a 18개 필수 규칙 메타데이터·분리·제약을 끝까지 검증한다."""
    rules = load_seed_rules(SEED_SQL_PATH)
    g17a_rules = [rule for rule in rules if "g17a" in rule.source_file.parts]
    by_id = {rule.id: rule for rule in g17a_rules}
    failures: list[str] = []

    missing_ids = sorted(set(EXPECTED_RULE_PRIORITIES) - set(by_id))
    extra_ids = sorted(set(by_id) - set(EXPECTED_RULE_PRIORITIES))
    if missing_ids:
        failures.append(f"[전체] 누락된 규칙: {missing_ids}")
    if extra_ids:
        failures.append(f"[전체] g17a 시드 폴더에 기대하지 않은 규칙: {extra_ids}")
    if "R-010" in by_id:
        failures.append("[R-010] R-010은 rules/g17b/ 범위이다")

    source_files: dict[Path, list[str]] = {}
    for rule_id, expected_priority in EXPECTED_RULE_PRIORITIES.items():
        if rule_id not in by_id:
            continue
        rule = by_id[rule_id]
        source_files.setdefault(rule.source_file, []).append(rule_id)

        if not rule.source_file.name.startswith(f"{rule_id}_"):
            failures.append(
                f"[{rule_id}] 규칙별 SQL 파일명 규칙 불일치: {rule.source_file.name} ('{rule_id}_*.sql' 필요)"
            )
        if rule.engine != "simple":
            failures.append(f"[{rule_id}] engine 불일치: {rule.engine} (기대: simple)")
        if rule.source_types != ("aws_waf",):
            failures.append(f"[{rule_id}] source_types 불일치: {rule.source_types} (기대: ('aws_waf',))")
        if rule.on_missing != "skip":
            failures.append(f"[{rule_id}] on_missing 불일치: {rule.on_missing} (기대: skip)")
        if rule.priority != expected_priority:
            failures.append(f"[{rule_id}] 등급 불일치: {rule.priority} (기대: {expected_priority})")
        if rule.group_by != "src_ip":
            failures.append(f"[{rule_id}] group_by 불일치: {rule.group_by} (기대: src_ip)")

        try:
            validate_condition_tree(rule.condition)
        except Exception as exc:
            failures.append(f"[{rule_id}] condition 문법 오류: {exc}")
            continue

        leaves = iter_leaf_conditions(rule.condition)
        fields = {leaf["field"] for leaf in leaves}
        if "rule_labels" in fields:
            failures.append(f"[{rule_id}] AWS WAF 관리형 공격 라벨(rule_labels) 조건 사용 금지")
        if any(
            leaf["field"] == "action" and leaf["op"] == "equal" and leaf["value"] == "allow"
            for leaf in leaves
        ):
            failures.append(f"[{rule_id}] action=allow 제한 추가 금지")

    for src_file, ids in source_files.items():
        if len(ids) > 1:
            failures.append(f"[파일 분리] {src_file.name}에 여러 규칙이 섞여 있음: {ids}")

    if failures:
        pytest.fail(
            f"G-17a 시드 규칙 메타데이터 검증 실패 ({len(failures)}건):\n"
            + "\n".join(f"  - {msg}" for msg in failures)
        )


def test_detect_web_attack_expected_rule(fixtures_dir: Path) -> None:
    """G17a-T-002: R-006~R-024(R-010 제외) 전체 규칙을 끝까지 순회하며 실패 규칙을 모두 보고한다."""
    rules = load_seed_rules(SEED_SQL_PATH)

    ndjson_path = fixtures_dir / "g17a" / "expected_attacks.ndjson"
    cases_path = fixtures_dir / "g17a" / "expected_cases.json"

    events_by_id: dict[str, dict] = {}
    for line in ndjson_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        events_by_id[event["event_id"]] = event

    cases = json.loads(cases_path.read_text(encoding="utf-8"))
    failures: list[str] = []

    if len(cases) != len(EXPECTED_RULE_PRIORITIES):
        failures.append(
            f"[전체] 테스트 케이스 수 불일치: {len(cases)}개 (기대: {len(EXPECTED_RULE_PRIORITIES)}개)"
        )

    for case in cases:
        event_id = case["event_id"]
        expected_rule_id = case["expected_rule_id"]
        expected_priority = case["expected_priority"]
        expected_group = case["expected_group"]

        if event_id not in events_by_id:
            failures.append(f"[{expected_rule_id}] 견본 이벤트 없음: event_id={event_id}")
            continue

        result = evaluate_event(rules, events_by_id[event_id])

        if result["errors"]:
            failures.append(f"[{expected_rule_id}] 평가 오류 발생: {result['errors']}")

        matched_by_id = {m["rule_id"]: m for m in result["matched_rules"]}
        if expected_rule_id not in matched_by_id:
            failures.append(
                f"[{expected_rule_id}] 미탐지 (실제 matched_rules={list(matched_by_id.keys())})"
            )
            continue

        matched_item = matched_by_id[expected_rule_id]
        if matched_item["priority"] != expected_priority:
            failures.append(
                f"[{expected_rule_id}] 등급 불일치: 실제={matched_item['priority']}, 기대={expected_priority}"
            )
        if matched_item["group"] != expected_group:
            failures.append(
                f"[{expected_rule_id}] 그룹 키 불일치: 실제={matched_item['group']}, 기대={expected_group}"
            )

    if failures:
        pytest.fail(
            f"G-17a 기대 규칙 검증 실패 — 총 {len(failures)}건 (전체 {len(cases)}개 규칙 끝까지 검증 완료):\n"
            + "\n".join(f"  - {msg}" for msg in failures)
        )
