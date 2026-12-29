"""G-17a: URL 인코딩된 공격 변형은 기대 규칙에 걸리고, 비슷한 정상 검색어는 걸리지 않는지 확인한다.

[추가] 2026-12-23 G-18 GoTestWAF 대응. 견본은 fixtures/g17a/encoded_variants.json에 있다.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from rule_harness import evaluate_event, load_seed_rules, resolve_seed_sql_path  # noqa: E402

SEED_SQL_PATH = resolve_seed_sql_path()

# 인코딩 보완 · 오탐 수정 회귀 검증 대상 규칙
CHANGED_RULES = {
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


def _matched_rule_ids(rules: list, case: dict) -> set[str]:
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
    result = evaluate_event(rules, event)
    assert not result["errors"], f"{case['name']}: 평가 오류 {result['errors']}"
    return {item["rule_id"] for item in result["matched_rules"]}


def _load_cases(fixtures_dir: Path, kind: str) -> list[dict]:
    path = fixtures_dir / "g17a" / "encoded_variants.json"
    return json.loads(path.read_text(encoding="utf-8"))[kind]


def test_detect_web_encoded_attack_variants(fixtures_dir: Path) -> None:
    """인코딩된 공격 변형이 기대 규칙에 걸린다."""
    rules = load_seed_rules(SEED_SQL_PATH)
    cases = _load_cases(fixtures_dir, "attacks")
    assert {case["expected_rule_id"] for case in cases} == CHANGED_RULES

    missed = [
        f"{case['expected_rule_id']} {case['name']}"
        for case in cases
        if case["expected_rule_id"] not in _matched_rule_ids(rules, case)
    ]
    assert not missed, f"놓친 공격: {missed}"


def test_detect_web_similar_normal_requests(fixtures_dir: Path) -> None:
    """공격과 비슷하게 생긴 정상 검색어는 보완한 규칙에 걸리지 않는다."""
    rules = load_seed_rules(SEED_SQL_PATH)
    false_positives = {
        case["name"]: sorted(_matched_rule_ids(rules, case) & CHANGED_RULES)
        for case in _load_cases(fixtures_dir, "normals")
        if _matched_rule_ids(rules, case) & CHANGED_RULES
    }
    assert not false_positives, f"오탐: {false_positives}"
