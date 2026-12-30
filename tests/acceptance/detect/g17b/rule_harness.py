r"""G-17b 시드 SQL 파서 및 G-06 조건 평가기(테스트 하네스).

`data/postgres-init/95_seed_rules.sql`과 `\ir`로 연결된 규칙별 SQL 파일을 읽어
G-06a(`ConditionEvaluator.scala`: all/any, equal, in, not_in, contains, prefix, regex, not_regex,
on_missing=skip, 타입 불일치 RULE_ERROR) 계약대로 평가한다.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PRIORITY_RANK = {"P1": 0, "P2": 1, "P3": 2}
SUPPORTED_OPS = {"equal", "in", "contains", "prefix", "regex", "not_in", "not_regex"}

INCLUDE_DIRECTIVE_PATTERN = re.compile(r"^\s*\\ir\s+(?P<path>\S+)\s*$", re.MULTILINE)

SEED_ROW_PATTERN = re.compile(
    r"\(\s*"
    r"'(?P<id>R-\d{3})'\s*,\s*"
    r"'(?P<name>[^']+)'\s*,\s*"
    r"'(?P<engine>simple|threshold)'\s*,\s*"
    r"ARRAY\[(?P<source_types>[^\]]+)\]\s*,\s*"
    r"\$json\$(?P<condition>.*?)\$json\$::jsonb\s*,\s*"
    r"'(?P<on_missing>skip)'\s*,\s*"
    r"'(?P<priority>P[123])'\s*,\s*"
    r"'(?P<group_by>[^']+)'\s*,\s*"
    r"'(?P<description>[^']*)'\s*"
    r"\)",
    re.DOTALL,
)


@dataclass(frozen=True)
class SeedRule:
    id: str
    name: str
    engine: str
    source_types: tuple[str, ...]
    condition: dict[str, Any]
    on_missing: str
    priority: str
    group_by: str
    description: str
    source_file: Path


@dataclass(frozen=True)
class EvalResult:
    verdict: str  # "Matched" | "NotMatched" | "Missing" | "Failed"
    detail: str = ""


def _parse_rules_from_file(sql_path: Path) -> list[SeedRule]:
    sql_text = sql_path.read_text(encoding="utf-8")
    rules: list[SeedRule] = []
    for match in SEED_ROW_PATTERN.finditer(sql_text):
        raw_sources = match.group("source_types")
        source_types = tuple(
            item.strip().strip("'") for item in raw_sources.split(",") if item.strip()
        )
        condition = json.loads(match.group("condition"))
        rules.append(
            SeedRule(
                id=match.group("id"),
                name=match.group("name"),
                engine=match.group("engine"),
                source_types=source_types,
                condition=condition,
                on_missing=match.group("on_missing"),
                priority=match.group("priority"),
                group_by=match.group("group_by"),
                description=match.group("description"),
                source_file=sql_path,
            )
        )
    return rules


def resolve_seed_sql_path() -> Path:
    """로컬 저장소와 Docker 테스트 컨테이너(/data/postgres-init) 양쪽에서 95_seed_rules.sql을 찾는다."""
    env_path = os.environ.get("SEED_SQL_PATH")
    if env_path:
        return Path(env_path)

    container_path = Path("/data/postgres-init/95_seed_rules.sql")
    if container_path.exists():
        return container_path

    for parent in Path(__file__).resolve().parents:
        candidate = parent / "data" / "postgres-init" / "95_seed_rules.sql"
        if candidate.exists():
            return candidate

    return container_path


def resolve_g17b_fixtures_dir() -> Path:
    """tests/acceptance/fixtures/g17b 디렉터리를 찾는다."""
    return Path(__file__).resolve().parents[2] / "fixtures" / "g17b"


def load_seed_rules(entry_sql_path: Path, _visited: set[Path] | None = None) -> list[SeedRule]:
    """95_seed_rules.sql 및 \\ir로 포함된 하위 규칙 SQL 파일에서 모든 detect_rules 행을 파싱한다."""
    visited = _visited if _visited is not None else set()
    resolved = entry_sql_path.resolve()
    if resolved in visited:
        return []
    visited.add(resolved)

    if not resolved.exists():
        raise FileNotFoundError(f"규칙 SQL 파일 없음: {resolved}")

    sql_text = resolved.read_text(encoding="utf-8")
    rules = _parse_rules_from_file(resolved)

    for include_match in INCLUDE_DIRECTIVE_PATTERN.finditer(sql_text):
        rel_path = include_match.group("path")
        target_path = (resolved.parent / rel_path).resolve()
        rules.extend(load_seed_rules(target_path, visited))

    return rules


def iter_leaf_conditions(node: dict[str, Any]) -> list[dict[str, Any]]:
    """조건 트리에서 모든 단말 조건({field, op, value})을 반환한다."""
    if "all" in node:
        leaves: list[dict[str, Any]] = []
        for child in node["all"]:
            leaves.extend(iter_leaf_conditions(child))
        return leaves
    if "any" in node:
        leaves = []
        for child in node["any"]:
            leaves.extend(iter_leaf_conditions(child))
        return leaves
    return [node]


def validate_condition_tree(node: dict[str, Any]) -> None:
    """조건 JSON 문법 및 연산자 제약을 검증한다."""
    keys = set(node.keys())
    if keys == {"all"} or keys == {"any"}:
        group_key = next(iter(keys))
        items = node[group_key]
        if not isinstance(items, list) or not items:
            raise ValueError(f"'{group_key}'는 비어 있지 않은 배열이어야 한다")
        for item in items:
            if not isinstance(item, dict):
                raise ValueError(f"'{group_key}' 항목은 객체여야 한다")
            validate_condition_tree(item)
        return

    if keys != {"field", "op", "value"}:
        raise ValueError(f"조건 줄 키가 올바르지 않다: {sorted(keys)}")

    op = node["op"]
    value = node["value"]
    if op not in SUPPORTED_OPS:
        raise ValueError(f"지원하지 않는 연산자: {op}")

    if op in {"regex", "not_regex"}:
        if not isinstance(value, str) or not value:
            raise ValueError(f"{op}의 value는 비어 있지 않은 문자열이어야 한다")
        re.compile(value)
    elif op in {"in", "not_in"}:
        if not isinstance(value, list) or not value:
            raise ValueError(f"{op}의 value는 비어 있지 않은 배열이어야 한다")
    elif op in {"contains", "prefix"}:
        if not isinstance(value, str) or not value:
            raise ValueError(f"{op}의 value는 비어 있지 않은 문자열이어야 한다")


def _scalar_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        text = str(value)
        return text[:-2] if text.endswith(".0") else text
    return str(value)


def _eval_leaf(cond: dict[str, Any], event: dict[str, Any]) -> EvalResult:
    field = cond["field"]
    op = cond["op"]
    expected = cond["value"]

    if field not in event or event[field] is None:
        return EvalResult("Missing", field)

    actual = event[field]

    if op == "equal":
        if isinstance(actual, (dict, list)):
            return EvalResult("Failed", f"{field} 타입 오류(스칼라 필요)")
        return EvalResult("Matched" if _scalar_text(actual) == _scalar_text(expected) else "NotMatched")

    if op in {"in", "not_in"}:
        if isinstance(actual, (dict, list)):
            return EvalResult("Failed", f"{field} 타입 오류(스칼라 필요)")
        expected_set = {_scalar_text(v) for v in expected}
        hit = _scalar_text(actual) in expected_set
        if op == "not_in":
            hit = not hit
        return EvalResult("Matched" if hit else "NotMatched")

    if op == "contains":
        if not isinstance(actual, str):
            return EvalResult("Failed", f"{field} 타입 오류(문자열 필요)")
        return EvalResult("Matched" if expected in actual else "NotMatched")

    if op == "prefix":
        if not isinstance(actual, list):
            return EvalResult("Failed", f"{field} 타입 오류(문자열 목록 필요)")
        hit = False
        for item in actual:
            if item is None:
                continue
            if not isinstance(item, str):
                return EvalResult("Failed", f"{field} 타입 오류(문자열 목록 필요)")
            if item.startswith(expected):
                hit = True
        return EvalResult("Matched" if hit else "NotMatched")

    if op in {"regex", "not_regex"}:
        if not isinstance(actual, str):
            return EvalResult("Failed", f"{field} 타입 오류(문자열 필요)")
        hit = re.search(expected, actual) is not None
        if op == "not_regex":
            hit = not hit
        return EvalResult("Matched" if hit else "NotMatched")

    return EvalResult("Failed", f"알 수 없는 연산자: {op}")


def evaluate_condition(node: dict[str, Any], event: dict[str, Any]) -> EvalResult:
    """조건 트리(all / any / leaf)를 이벤트에 대조한다."""
    if "all" in node:
        for child in node["all"]:
            res = evaluate_condition(child, event)
            if res.verdict != "Matched":
                return res
        return EvalResult("Matched")

    if "any" in node:
        first_failed: EvalResult | None = None
        saw_not_matched = False
        first_missing: EvalResult | None = None
        for child in node["any"]:
            res = evaluate_condition(child, event)
            if res.verdict == "Matched":
                return res
            if res.verdict == "Failed" and first_failed is None:
                first_failed = res
            elif res.verdict == "NotMatched":
                saw_not_matched = True
            elif res.verdict == "Missing" and first_missing is None:
                first_missing = res
        if first_failed is not None:
            return first_failed
        if saw_not_matched:
            return EvalResult("NotMatched")
        return first_missing or EvalResult("Missing")

    return _eval_leaf(node, event)


def evaluate_event(rules: list[SeedRule], event: dict[str, Any]) -> dict[str, Any]:
    """모든 규칙에 이벤트를 대조해 G-06b 형식의 matched_rules·alert·skipped·errors를 돌려준다."""
    source_type = event.get("source_type")
    matched: list[dict[str, Any]] = []
    skipped: list[str] = []
    errors: list[tuple[str, str]] = []

    for rule in rules:
        if source_type not in rule.source_types:
            continue
        res = evaluate_condition(rule.condition, event)
        if res.verdict == "Matched":
            raw_group = event.get(rule.group_by)
            group_val = "" if raw_group is None or isinstance(raw_group, (dict, list)) else _scalar_text(raw_group)
            matched.append(
                {
                    "rule_id": rule.id,
                    "priority": rule.priority,
                    "group": {"name": rule.group_by, "value": group_val},
                }
            )
        elif res.verdict == "Missing":
            if rule.on_missing == "skip":
                skipped.append(rule.id)
            else:
                errors.append((rule.id, f"지원하지 않는 on_missing 정책: {rule.on_missing}"))
        elif res.verdict == "Failed":
            errors.append((rule.id, res.detail))

    matched.sort(key=lambda item: (PRIORITY_RANK[item["priority"]], item["rule_id"]))
    alert = None
    if matched:
        representative = matched[0]
        alert = {
            "rule_id": representative["rule_id"],
            "priority": representative["priority"],
            "group": representative["group"],
            "matched_rules": matched,
        }
    return {"alert": alert, "matched_rules": matched, "skipped": skipped, "errors": errors}
