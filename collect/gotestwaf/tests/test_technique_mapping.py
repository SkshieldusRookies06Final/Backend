"""G18-T-003: 공격 유형별 기대 규칙 및 개발/검증 70:30 분리 매핑 단위 테스트."""

from __future__ import annotations

import pytest

from gotestwaf.mapping import (
    MappingError,
    get_patterns_for_purpose,
    load_technique_map,
    parse_technique_map,
    resolve_expected_rules,
)


def test_load_default_technique_map_covers_g17_rules_and_70_30_split() -> None:
    """기본 매핑 JSON이 G-17 R-006~R-024(R-010 제외)를 포함하고 70:30·비중복 조건을 만족한다."""
    rule_map = load_technique_map()
    assert rule_map.dev_ratio == 70
    assert rule_map.eval_ratio == 30
    assert rule_map.demo_blocklist_rule == "R-010"

    expected_g17_ids = {f"R-{n:03d}" for n in range(6, 25) if n != 10}
    mapped_ids = {rule_id for item in rule_map.mappings.values() for rule_id in item.expected_rules}
    assert expected_g17_ids == mapped_ids

    for item in rule_map.mappings.values():
        assert len(item.dev_patterns) == 7
        assert len(item.eval_patterns) == 3
        assert set(item.dev_patterns).isdisjoint(set(item.eval_patterns))


def test_required_mappings_enforce_at_least_three_repeats() -> None:
    """G-17a 확정 기준에 따라 전체 18개 규칙이 모두 active·required·3회 반복이어야 한다."""
    rule_map = load_technique_map()
    required = rule_map.required_mappings()
    assert len(required) == 18
    assert all(item.status == "active" for item in required)
    assert all(item.required is True for item in required)
    assert all(item.repeat_count >= 3 for item in required)


@pytest.mark.parametrize(
    ("technique", "purpose", "expected"),
    [
        ("sqli", "eval", ["R-006"]),
        ("xss", "dev", ["R-007"]),
        ("cmdi", "eval", ["R-011"]),
        ("log4j", "eval", ["R-012"]),
        ("nosqli", "eval", ["R-023"]),
        ("sqli", "demo", ["R-010"]),
    ],
)
def test_resolve_expected_rules_by_technique_and_purpose(
    technique: str,
    purpose: str,
    expected: list[str],
) -> None:
    """eval/dev는 기법별 기대 규칙을, demo는 차단 재접근 규칙 R-010을 반환한다."""
    assert resolve_expected_rules(technique, purpose) == expected


def test_resolve_expected_rules_rejects_unknown_technique_or_purpose() -> None:
    """미등록 기법이나 잘못된 용도는 MappingError를 발생시킨다."""
    with pytest.raises(MappingError):
        resolve_expected_rules("unknown-attack", "eval")
    with pytest.raises(MappingError):
        resolve_expected_rules("sqli", "prod")


def test_get_patterns_for_purpose_returns_disjoint_sets() -> None:
    """dev와 eval에 반환되는 패턴은 서로 겹치지 않는다."""
    dev = get_patterns_for_purpose("sqli", "dev")
    eval_ = get_patterns_for_purpose("sqli", "eval")
    assert len(dev) == 7
    assert len(eval_) == 3
    assert set(dev).isdisjoint(set(eval_))


def test_parse_technique_map_rejects_overlapping_dev_and_eval_patterns() -> None:
    """같은 패턴을 dev와 eval 양쪽에 넣으면 MappingError가 발생한다."""
    bad_data = {
        "version": "1.0.0",
        "split_ratio": {"dev": 70, "eval": 30},
        "demo_blocklist_rule": "R-010",
        "mappings": [
            {
                "technique": "sqli",
                "expected_rules": ["R-006"],
                "name": "SQL Injection",
                "priority": "P2",
                "inspect_targets": ["URI"],
                "required": True,
                "repeat_count": 3,
                "status": "active",
                "dev_patterns": ["p1", "p2", "p3", "p4", "p5", "p6", "shared-pattern"],
                "eval_patterns": ["shared-pattern", "e2", "e3"],
            }
        ],
    }
    with pytest.raises(MappingError):
        parse_technique_map(bad_data)
