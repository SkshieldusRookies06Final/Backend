"""G18-T-003: GoTestWAF 공격 기법과 기대 규칙(R-006~R-024, R-010) 및 70:30 분리 매핑 로더."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re

DEFAULT_MAP_PATH = Path(__file__).with_name("technique_rule_map.json")
_RULE_ID_RE = re.compile(r"^R-\d{3}$")
_ALLOWED_PRIORITIES = frozenset({"P1", "P2", "P3"})
_ALLOWED_STATUSES = frozenset({"active", "candidate", "deferred"})
_ALLOWED_PURPOSES = frozenset({"dev", "eval", "demo"})


class MappingError(ValueError):
    """기법-기대규칙 매핑 데이터 또는 분리 정책 위반 예외."""


@dataclass(frozen=True)
class TechniqueMapping:
    """단일 공격 기법과 기대 규칙·패턴 분리 매핑."""

    technique: str
    expected_rules: tuple[str, ...]
    name: str
    priority: str
    inspect_targets: tuple[str, ...]
    required: bool
    repeat_count: int
    status: str
    dev_patterns: tuple[str, ...]
    eval_patterns: tuple[str, ...]
    # GoTestWAF 0.5.11의 testcases/<test_set>/<test_case>.yml. 맞는 시험이 없는 기법은 빈 문자열이다.
    test_set: str = ""
    test_case: str = ""


@dataclass(frozen=True)
class TechniqueRuleMap:
    """전체 기법-기대규칙 매핑 테이블."""

    version: str
    dev_ratio: int
    eval_ratio: int
    demo_blocklist_rule: str
    mappings: dict[str, TechniqueMapping]

    def get(self, technique: str) -> TechniqueMapping:
        """기법 이름으로 매핑 항목을 조회한다."""
        key = (technique or "").strip()
        if key not in self.mappings:
            raise MappingError(f"등록되지 않은 공격 기법입니다: {technique!r}")
        return self.mappings[key]

    def required_mappings(self) -> list[TechniqueMapping]:
        """필수 시험 사례(required=True) 목록을 반환한다."""
        return [item for item in self.mappings.values() if item.required]

    def supported_required_mappings(self) -> list[TechniqueMapping]:
        """GoTestWAF 0.5.11에 대응 시험(test_case)이 있는 필수 시험 사례만 반환한다."""
        return [item for item in self.mappings.values() if item.required and bool(item.test_case)]


def _validate_rule_id(rule_id: str) -> str:
    cleaned = (rule_id or "").strip()
    if not _RULE_ID_RE.match(cleaned):
        raise MappingError(f"규칙 ID 형식이 올바르지 않습니다(R-XXX): {rule_id!r}")
    return cleaned


def _parse_patterns(raw_patterns: object, label: str, technique: str) -> tuple[str, ...]:
    if not isinstance(raw_patterns, list) or not raw_patterns:
        raise MappingError(f"{technique}: {label}은 비어 있지 않은 리스트여야 합니다.")
    cleaned = [str(item).strip() for item in raw_patterns]
    if any(not item for item in cleaned):
        raise MappingError(f"{technique}: {label}에 빈 패턴이 있습니다.")
    if len(set(cleaned)) != len(cleaned):
        raise MappingError(f"{technique}: {label} 내부에 중복 패턴이 있습니다.")
    return tuple(cleaned)


def parse_technique_map(data: dict) -> TechniqueRuleMap:
    """매핑 딕셔너리를 검증하고 TechniqueRuleMap으로 변환한다."""
    if not isinstance(data, dict):
        raise MappingError("매핑 데이터는 JSON 객체여야 합니다.")

    split_ratio = data.get("split_ratio")
    if not isinstance(split_ratio, dict):
        raise MappingError("split_ratio 설정이 누락되었습니다.")
    dev_ratio = int(split_ratio.get("dev", 0))
    eval_ratio = int(split_ratio.get("eval", 0))
    if dev_ratio <= 0 or eval_ratio <= 0 or dev_ratio + eval_ratio != 100:
        raise MappingError(f"split_ratio 합계는 100이어야 합니다: dev={dev_ratio}, eval={eval_ratio}")

    demo_rule = _validate_rule_id(str(data.get("demo_blocklist_rule", "")))
    raw_mappings = data.get("mappings")
    if not isinstance(raw_mappings, list) or not raw_mappings:
        raise MappingError("mappings 목록이 비어 있습니다.")

    parsed: dict[str, TechniqueMapping] = {}
    total_dev = 0
    total_eval = 0

    for entry in raw_mappings:
        if not isinstance(entry, dict):
            raise MappingError("mappings 항목은 객체여야 합니다.")
        technique = str(entry.get("technique", "")).strip()
        if not technique:
            raise MappingError("technique 이름이 비어 있습니다.")
        if technique in parsed:
            raise MappingError(f"중복된 technique입니다: {technique!r}")

        raw_rules = entry.get("expected_rules")
        if not isinstance(raw_rules, list) or not raw_rules:
            raise MappingError(f"{technique}: expected_rules가 비어 있습니다.")
        expected_rules = tuple(_validate_rule_id(str(r)) for r in raw_rules)

        priority = str(entry.get("priority", "")).strip()
        if priority not in _ALLOWED_PRIORITIES:
            raise MappingError(f"{technique}: 허용되지 않은 priority입니다: {priority!r}")

        status = str(entry.get("status", "")).strip()
        if status not in _ALLOWED_STATUSES:
            raise MappingError(f"{technique}: 허용되지 않은 status입니다: {status!r}")

        required = bool(entry.get("required", False))
        repeat_count = int(entry.get("repeat_count", 1))
        if required and repeat_count < 3:
            raise MappingError(f"{technique}: 필수 사례는 최소 3회 반복이어야 합니다(현재 {repeat_count}).")

        dev_patterns = _parse_patterns(entry.get("dev_patterns"), "dev_patterns", technique)
        eval_patterns = _parse_patterns(entry.get("eval_patterns"), "eval_patterns", technique)

        # 같은 패턴을 dev와 eval 양쪽에 나누어 넣지 않는다.
        overlap = set(dev_patterns) & set(eval_patterns)
        if overlap:
            raise MappingError(f"{technique}: dev와 eval에 동일 패턴이 중복되었습니다: {sorted(overlap)}")

        total_dev += len(dev_patterns)
        total_eval += len(eval_patterns)

        raw_case = entry.get("gotestwaf") or {}
        if not isinstance(raw_case, dict):
            raise MappingError(f"{technique}: gotestwaf는 객체여야 합니다.")
        test_set = str(raw_case.get("test_set", "")).strip()
        test_case = str(raw_case.get("test_case", "")).strip()
        if bool(test_set) != bool(test_case):
            raise MappingError(f"{technique}: gotestwaf의 test_set과 test_case는 함께 있어야 합니다.")

        raw_targets = entry.get("inspect_targets") or []
        parsed[technique] = TechniqueMapping(
            technique=technique,
            expected_rules=expected_rules,
            name=str(entry.get("name", "")).strip(),
            priority=priority,
            inspect_targets=tuple(str(t).strip() for t in raw_targets),
            required=required,
            repeat_count=repeat_count,
            status=status,
            dev_patterns=dev_patterns,
            eval_patterns=eval_patterns,
            test_set=test_set,
            test_case=test_case,
        )

    total_patterns = total_dev + total_eval
    actual_dev_pct = (total_dev * 100) / total_patterns
    if abs(actual_dev_pct - dev_ratio) > 5:
        raise MappingError(
            f"전체 dev/eval 비율이 기준({dev_ratio}:{eval_ratio})에서 벗어났습니다: "
            f"dev={total_dev}, eval={total_eval} ({actual_dev_pct:.1f}%)"
        )

    return TechniqueRuleMap(
        version=str(data.get("version", "0.0.0")),
        dev_ratio=dev_ratio,
        eval_ratio=eval_ratio,
        demo_blocklist_rule=demo_rule,
        mappings=parsed,
    )


def load_technique_map(path: Path | None = None) -> TechniqueRuleMap:
    """JSON 파일에서 기법-기대규칙 매핑을 읽어 검증한 뒤 반환한다."""
    target = path or DEFAULT_MAP_PATH
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise MappingError(f"매핑 파일을 읽을 수 없습니다({target}): {exc}") from exc
    return parse_technique_map(raw)


def resolve_expected_rules(
    technique: str,
    purpose: str,
    rule_map: TechniqueRuleMap | None = None,
) -> list[str]:
    """G18-T-003: 실행 용도와 기법에 맞는 기대 규칙 목록을 반환한다."""
    cleaned_purpose = (purpose or "").strip()
    if cleaned_purpose not in _ALLOWED_PURPOSES:
        raise MappingError(f"허용되지 않은 용도입니다: {purpose!r}")

    loaded = rule_map or load_technique_map()
    if cleaned_purpose == "demo":
        return [loaded.demo_blocklist_rule]
    return list(loaded.get(technique).expected_rules)


def get_patterns_for_purpose(
    technique: str,
    purpose: str,
    rule_map: TechniqueRuleMap | None = None,
) -> tuple[str, ...]:
    """용도(dev/eval)에 해당하는 비중복 패턴 목록을 반환한다."""
    cleaned_purpose = (purpose or "").strip()
    if cleaned_purpose not in _ALLOWED_PURPOSES:
        raise MappingError(f"허용되지 않은 용도입니다: {purpose!r}")

    loaded = rule_map or load_technique_map()
    item = loaded.get(technique)
    if cleaned_purpose == "dev":
        return item.dev_patterns
    return item.eval_patterns
